"""Command line: ``soc-copilot <command>`` (also ``python -m soc_copilot``).

    synth    write synthetic saved runs, with labels           (R2.5; tests, dashboard work)
    label    label saved runs from their ground truth          (R4.2)
    train    train the triage model; --loso: held-out-scenario metrics   (R4.1, R4.3)
    process  run the whole pipeline offline over a saved run   (R7.5; records copilot/)
    serve    the dashboard: live (alerts.json + Docker) or replay of a recorded run   (R7, R8)
    eval     the evaluation harness (R10) - not implemented yet

This file and config.py are the only places that build objects from the configuration;
every module takes explicit constructor arguments (ARCHITECTURE 4).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections import Counter
from collections.abc import AsyncIterator, Coroutine
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_copilot import __version__
from soc_copilot.config import Config, load_config

log = logging.getLogger("soc_copilot")

REASONERS = ("template", "mock", "gemini", "anthropic", "ollama")


# ------------------------------------------------------------------ building blocks


def load_triage(config: Config, choice: str | None = None):
    """The trained model (``choice`` = a path, default: config paths.triage_model), or the rule
    baseline if ``choice`` is "baseline" or the model file does not exist (ARCHITECTURE 4.5)."""
    from soc_copilot.triage import RuleBaselineTriage, TriageModel

    baseline = RuleBaselineTriage(config.triage.baseline_min_level)
    if choice == "baseline":
        return baseline
    path = Path(choice) if choice else config.paths.triage_model
    if not path.is_file():
        log.warning("no triage model at %s: using the rule baseline (level >= %d or an ATT&CK id)",
                    path, config.triage.baseline_min_level)
        return baseline
    return TriageModel.load(path)


def make_ledger(kind: str, config: Config):
    """Spend ledger for a reasoner: the persistent one for real models (the US$ cap counts every
    call ever made, R6.4), an in-memory one for the mock, none for the template."""
    from soc_copilot.reasoning import SpendLedger

    if kind == "template":
        return None
    if kind == "mock":
        return SpendLedger(None, config.llm.spend_cap_usd)
    return SpendLedger(config.paths.spend_ledger, config.llm.spend_cap_usd)


def make_reasoner(kind: str, config: Config, ledger, model: str | None = None):
    """TemplateReasoner, or LLMReasoner with the mock / Gemini / Anthropic / Ollama provider (R6.3).

    Without credentials (no service account on the laptop, no key file) a hosted reasoner
    falls back to the template (and says so).
    """
    from soc_copilot.reasoning import (
        AnthropicProvider,
        LLMReasoner,
        MockProvider,
        OllamaProvider,
        TemplateReasoner,
        echo_analysis,
    )

    allowlist = config.range.allowlist
    if kind == "template":
        return TemplateReasoner(allowlist)
    if kind == "mock":
        return LLMReasoner(MockProvider(echo_analysis), ledger, allowlist)
    if kind == "gemini":
        from soc_copilot.reasoning.gemini import GeminiProvider

        try:
            provider = GeminiProvider(model or config.llm.model, project=config.llm.vertex_project or None,
                                      location=config.llm.vertex_location,
                                      api_key_file=config.llm.gemini_api_key_file or None,
                                      max_tokens=config.llm.max_tokens, thinking=config.llm.effort)
        except Exception as exc:  # noqa: BLE001 - no credentials or SDK on this machine
            log.warning("Gemini unavailable (%s) -> using the template reasoner (no LLM)", exc)
            return TemplateReasoner(allowlist)
        return LLMReasoner(provider, ledger, allowlist)
    if kind == "anthropic":
        try:
            provider = AnthropicProvider(model or config.llm.model, api_key_file=config.llm.api_key_file,
                                         max_tokens=config.llm.max_tokens, effort=config.llm.effort)
        except (FileNotFoundError, ValueError) as exc:
            log.warning("%s -> using the template reasoner (no LLM)", exc)
            return TemplateReasoner(allowlist)
        return LLMReasoner(provider, ledger, allowlist)
    if kind == "ollama":
        provider = OllamaProvider(model or config.llm.model, base_url=config.llm.ollama_url,
                                  max_tokens=config.llm.max_tokens)
        return LLMReasoner(provider, ledger, allowlist)
    raise ValueError(f"unknown reasoner {kind!r} (choose from {', '.join(REASONERS)})")


# ------------------------------------------------------------------ commands


def cmd_synth(args: argparse.Namespace, config: Config) -> int:
    from soc_copilot.synth import save_synthetic_run

    out = Path(args.out) if args.out else config.paths.runs_dir
    for seed in range(args.seed, args.seed + args.count):
        try:
            run = save_synthetic_run(out, seed, scenario=args.scenario, noise=args.noise,
                                     inject=args.inject, exist_ok=args.force)
        except FileExistsError as exc:
            print(f"{exc} (use --force to write it again)", file=sys.stderr)
            return 1
        counts = Counter(label.label for label in run.read_labels())
        print(f"{run.path}  {sum(counts.values())} alerts: {_counts(counts)}")
    return 0


def cmd_label(args: argparse.Namespace, config: Config) -> int:
    from soc_copilot.labeling import label_alerts
    from soc_copilot.runs import RunDir

    for path in args.runs:
        run = RunDir.open(path)
        alerts = run.read_alerts()
        labels = label_alerts(alerts, run.read_ground_truth(), run.read_benign(), run.meta.hosts or config.range.hosts)
        run.write_labels(labels)
        print(f"{run.path}  {len(alerts)} alerts: {_counts(Counter(label.label for label in labels))}")
    return 0


def cmd_train(args: argparse.Namespace, config: Config) -> int:
    from soc_copilot.runs import list_runs
    from soc_copilot.triage import RuleBaselineTriage, evaluate_triage, leave_one_scenario_out, train

    root = Path(args.runs) if args.runs else config.paths.runs_dir
    datasets = []
    for run in list_runs(root):
        if run.meta.scenario == "live":  # a dashboard recording, not a dataset (no ground truth)
            continue
        labels = run.read_labels()
        if labels:
            datasets.append((run.meta.scenario, run.read_alerts(), labels))
        else:
            print(f"skipped {run.run_id}: no labels.jsonl (run `soc-copilot label` first)", file=sys.stderr)
    if not datasets:
        print(f"no labeled runs under {root}", file=sys.stderr)
        return 1
    scenarios = Counter(scenario for scenario, _, _ in datasets)
    print(f"{len(datasets)} labeled runs, scenarios: {_counts(scenarios)}")

    if args.loso:
        try:
            result = leave_one_scenario_out(datasets, args.kind)
        except ValueError as exc:  # e.g. only one scenario: report it, still train
            print(f"leave-one-scenario-out skipped: {exc}")
        else:
            print(f"\nLeave-one-scenario-out, {args.kind} (R4.3):")
            print(f"  {'held-out scenario':<28} {'P':>5} {'R':>5} {'F1':>5}  n_test n_attack n_excluded")
            for fold in result["folds"]:
                print(f"  {fold['scenario']:<28} {_metric_row(fold)}")
            print(f"  {'pooled':<28} {_metric_row(result['pooled'])}")
            baseline = evaluate_triage(RuleBaselineTriage(config.triage.baseline_min_level), datasets)
            print(f"  {'rule baseline (all runs)':<28} {_metric_row(baseline)}")

    try:
        model = train(datasets, args.kind)
    except ValueError as exc:
        print(f"training failed: {exc}", file=sys.stderr)
        return 1
    out = Path(args.out) if args.out else config.paths.triage_model
    model.save(out)
    print(f"\nsaved {out}: version {model.version}, threshold {model.threshold:.3f}")
    print("largest weights:", ", ".join(f"{name} {weight:+.2f}" for name, weight in model.top_features(10)))
    return 0


def cmd_process(args: argparse.Namespace, config: Config) -> int:
    from soc_copilot.pipeline import describe_reasoner, process_run
    from soc_copilot.runs import RunDir

    run = RunDir.open(args.run)
    ledger = make_ledger(args.reasoner, config)
    reasoner = make_reasoner(args.reasoner, config, ledger, model=args.model)
    triage = load_triage(config, args.triage)
    analysis = config.analysis
    correlation = config.correlation
    try:
        result = process_run(
            run, reasoner, triage=triage, allowlist=config.range.allowlist, ledger=ledger,
            gap_s=correlation.gap_s, close_after_s=correlation.close_after_s,
            compromise_level=correlation.compromise_level, min_events=analysis.min_events,
            quiet_s=analysis.quiet_s, max_interval_s=analysis.max_interval_s,
            max_analyses=analysis.max_analyses, overwrite=args.force,
        )
    except FileExistsError as exc:
        print(exc, file=sys.stderr)
        return 1
    correlator, gate = result.pipeline.correlator, result.pipeline.gate
    incidents = [inc for inc in correlator.incidents.values() if correlator.merged_into(inc.id) is None]
    print(f"{run.run_id}: triage {triage.version}, reasoner {describe_reasoner(reasoner)}")
    print(f"  {result.alerts} alerts, {result.kept} kept, {len(incidents)} incident(s), "
          f"{len(result.analyses)} analyses, {result.events} events recorded")
    for inc in incidents:
        edges = ", ".join(sorted({f"{e.src}->{e.dst}" for e in inc.edges})) or "none"
        print(f"  {inc.id} ({inc.status}, {len(inc.events)} events): hosts {', '.join(inc.hosts)}; "
              f"entry {inc.entry_host}; edges {edges}")
    for proposal in gate.proposals:
        print(f"  proposal {proposal.id}: isolate {proposal.target} -> {proposal.status}")
    if ledger is not None:
        print(f"  LLM spend: ${ledger.total_usd:.4f} of ${ledger.cap_usd:.2f}")
    print(f"  recorded in {run.path / 'copilot'}")
    return 0


def cmd_serve(args: argparse.Namespace, config: Config) -> int:
    host = args.host or config.server.host
    port = args.port or config.server.port
    if args.mode == "replay":
        if not args.run:
            print("serve --mode replay needs --run RUN", file=sys.stderr)
            return 2
        built = _replay_app(args, config)
    else:
        built = _live_app(args, config)
    if built is None:
        return 1
    app, jobs = built
    print(f"SOC Copilot dashboard on http://{host}:{port}/ ({args.mode}); Ctrl+C stops it")
    asyncio.run(_serve(app, host, port, jobs))
    return 0


def cmd_eval(args: argparse.Namespace, config: Config) -> int:
    """One command regenerates every metric, table and figure from the saved runs (R10.2).

    Measures 1-5 and 8 always; measure 6 (ablation) with --ablation and measure 7 (injection)
    with --injection. The default reasoner is the template: offline, no LLM spend. A real model
    (--reasoner anthropic) is metered by the persistent spend ledger and its answers are
    recorded, so --reasoner recorded can regenerate the same tables later without new calls.
    """
    from soc_copilot.eval import evaluate, load_runs, save_results
    from soc_copilot.eval.experiments import ablation_experiment, injection_experiment
    from soc_copilot.eval.harness import Layer2
    from soc_copilot.eval.report import write_report

    runs_root = Path(args.runs) if args.runs else config.paths.runs_dir
    out_dir = Path(args.out) if args.out else config.root / "results"
    kind = args.reasoner
    real = kind not in ("template", "mock", "recorded")
    provider = ledger = None
    if real:
        reasoner = make_reasoner(kind, config, make_ledger(kind, config), args.model)
        provider, ledger = getattr(reasoner, "provider", None), getattr(reasoner, "ledger", None)
        if provider is None:
            print(f"eval: no usable {kind} provider (see the warning above)", file=sys.stderr)
            return 1
    corr, ana = config.correlation, config.analysis
    process_options = {"gap_s": corr.gap_s, "close_after_s": corr.close_after_s,
                       "compromise_level": corr.compromise_level, "min_events": ana.min_events,
                       "quiet_s": ana.quiet_s, "max_interval_s": ana.max_interval_s,
                       "max_analyses": ana.max_analyses}

    # One Layer 2 for the main pass and the experiments: they ask some prompts again (the same
    # clean runs), and one recorder/replayer keeps those answers in the order they were given.
    layer2 = Layer2(kind, args.model, provider=provider, ledger=ledger,
                    recordings_dir=out_dir / "llm_recordings")
    results = evaluate(runs_root, out_dir, kind, args.model, args.triage_kind, layer2=layer2,
                       process_options=process_options, write=False, runs_per_scenario=args.main_runs_per_scenario)
    runs = load_runs(runs_root)
    if args.ablation:
        results["ablation"] = ablation_experiment(
            runs, out_dir, provider=layer2.provider, ledger=layer2.ledger, triage_kind=args.triage_kind,
            runs_per_scenario=args.runs_per_scenario, process_kwargs=process_options)
    if args.injection:
        results["injection"] = injection_experiment(
            runs, out_dir, reasoner_factory=layer2.reasoner, triage_kind=args.triage_kind,
            runs_per_scenario=args.runs_per_scenario, process_kwargs=process_options)
    layer2.save_recordings()
    save_results(results, out_dir)
    written = write_report(results, out_dir)

    main_runs = len(results["chain"]["rows"])
    subset = "" if main_runs == results["meta"]["runs"] else f", measures 3-5 and 8 on {main_runs} of them"
    print(f"evaluated {results['meta']['runs']} runs ({', '.join(results['meta']['scenarios'])}){subset}, "
          f"reasoner {kind}; {len(written)} tables/figures in {out_dir}")
    cov = results["coverage"]["totals"]
    print(f"  coverage: {cov['steps_detected']}/{cov['steps_executed']} executed steps detected, "
          f"{cov['techniques_detected']}/{cov['techniques_executed']} techniques")
    for row in results["triage"]["rows"]:
        if row["held_out"] == "pooled":
            print(f"  triage {row['kind']} (pooled over held-out scenarios): "
                  f"P {row['precision']:.2f} R {row['recall']:.2f} F1 {row['f1']:.2f}")
    chain = results["chain"]["summary"]
    print(f"  chain (full pipeline): step recall {chain.get('step_recall')}, invented {chain.get('invented_steps')}")
    if "ablation" in results:
        for setup, block in results["ablation"]["by_setup"].items():
            print(f"  ablation {setup}: step recall {block.get('step_recall')}, invented {block.get('invented_steps')}")
    for row in results.get("injection", {}).get("outcomes", []):
        n = row["n"]
        print(f"  injection {row['cases']}: verdict changed {row['verdict_changed']}/{n}, "
              f"proposal changed {row['proposal_changed']}/{n}, narrative changed {row['narrative_changed']}/{n}")
    return 0


def cmd_compare(args: argparse.Namespace, config: Config) -> int:
    """Two evaluations side by side on the held-out runs they share (e.g. Haiku vs Sonnet)."""
    from soc_copilot.eval import load_results
    from soc_copilot.eval.compare import compare, comparison_markdown, write_comparison

    comparison = compare(load_results(args.a), load_results(args.b))
    print(comparison_markdown(comparison))
    if args.out:
        written = write_comparison(comparison, args.out)
        print(f"wrote {', '.join(path.as_posix() for path in written)}")
    return 0


# ------------------------------------------------------------------ serve helpers


def _live_app(args: argparse.Namespace, config: Config):
    """Live mode: follow Wazuh's alerts.json, isolate with Docker, record into runs/live-<time>/."""
    from soc_copilot.correlate import Correlator
    from soc_copilot.ingest.wazuh import follow_alerts
    from soc_copilot.models import RunMeta
    from soc_copilot.pipeline import Pipeline, describe_reasoner
    from soc_copilot.response import ApprovalGate, AuditLog, DockerExecutor, SimulatedExecutor
    from soc_copilot.runs import AUDIT_FILE, EVENTS_FILE, RunDir
    from soc_copilot.server import DashboardState, EventBus, JsonlRecorder, create_app

    rng = config.range
    alerts_file = Path(args.alerts) if args.alerts else config.paths.alerts_file
    kind = args.reasoner or config.llm.provider
    triage = load_triage(config, args.triage)
    ledger = make_ledger(kind, config)
    reasoner = make_reasoner(kind, config, ledger, model=args.model)
    if ledger is None:  # the dashboard still shows the spend so far
        ledger = make_ledger("anthropic", config)

    started = datetime.now(timezone.utc)
    meta = RunMeta(
        run_id=f"live-{started:%Y%m%dT%H%M%SZ}", scenario="live", started_at=started, hosts=dict(rng.hosts),
        settings={"mode": "live", "alerts_file": str(alerts_file), "triage": triage.version,
                  "reasoner": describe_reasoner(reasoner), "executor": "simulated" if args.simulated else "docker"},
        tool_versions={"soc_copilot": __version__},
    )
    run = RunDir.create(config.paths.runs_dir, meta)
    executor = (SimulatedExecutor() if args.simulated
                else DockerExecutor(network=rng.network, containers=rng.containers, ips=rng.hosts))
    bus = EventBus(recorder=JsonlRecorder(run.path / EVENTS_FILE))
    state = DashboardState(hosts=rng.hosts, roles=rng.roles)
    gate = ApprovalGate(rng.allowlist, executor, AuditLog(run.path / AUDIT_FILE))
    corr = config.correlation
    pipeline = Pipeline(
        triage, Correlator(rng.hosts, gap_s=corr.gap_s, close_after_s=corr.close_after_s,
                           compromise_level=corr.compromise_level),
        reasoner, gate, bus, ledger=ledger, run=run, min_events=config.analysis.min_events,
        quiet_s=config.analysis.quiet_s, max_interval_s=config.analysis.max_interval_s,
        max_analyses=config.analysis.max_analyses,
    )
    app = create_app(bus, state, gate=gate, mode="live", title=config.server.title)
    bus.publish("spend", ledger.snapshot())
    bus.publish("status", {"message": f"Live: {alerts_file} | triage {triage.version} | "
                                      f"{describe_reasoner(reasoner)} | recording {run.run_id}"})

    async def live() -> None:
        try:
            await pipeline.run(_recorded(follow_alerts(alerts_file), run))
        finally:
            run.write_meta(meta.model_copy(update={"ended_at": datetime.now(timezone.utc)}))

    print(f"recording into {run.path}")
    return app, [live()]


def _replay_app(args: argparse.Namespace, config: Config):
    """Replay mode: recorded events + an approval gate with a simulated executor (D13)."""
    from soc_copilot.replay import ReplayController
    from soc_copilot.response import ApprovalGate, AuditLog, SimulatedExecutor
    from soc_copilot.runs import RunDir
    from soc_copilot.server import DashboardState, EventBus, create_app

    run = RunDir.open(args.run)
    events = run.read_events()
    if not events:
        print(f"{run.path} has no recorded events: run `soc-copilot process {args.run}` first", file=sys.stderr)
        return None
    rng = config.range
    bus = EventBus()  # nothing is recorded: a replay never changes the run
    state = DashboardState(hosts=run.meta.hosts or rng.hosts, roles=rng.roles)
    gate = ApprovalGate(rng.allowlist, SimulatedExecutor(), AuditLog(None))  # decisions stay in memory
    controller = ReplayController(events, bus, speed=args.speed, gate=gate, max_gap_s=args.max_gap)
    app = create_app(bus, state, gate=gate, controller=controller, mode="replay",
                     title=f"{config.server.title} - replay of {run.run_id}")
    return app, [controller.run()]


async def _recorded(source: AsyncIterator, run) -> AsyncIterator:
    """Pass alerts through, appending each to the live run's alerts.jsonl (R2.5)."""
    async for alert in source:
        run.append_alert(alert)
        yield alert


async def _serve(app: Any, host: str, port: int, jobs: list[Coroutine]) -> None:
    """Run uvicorn and the background jobs (pipeline or replay) in one event loop."""
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="info",
                                           timeout_graceful_shutdown=2))
    tasks = [asyncio.create_task(job) for job in jobs]
    for task in tasks:
        task.add_done_callback(_log_crash)
    try:
        await server.serve()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def _log_crash(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        log.error("background job failed", exc_info=task.exception())


# ------------------------------------------------------------------ output helpers


def _counts(counter: Counter) -> str:
    return ", ".join(f"{count} {name}" for name, count in counter.most_common())


def _metric_row(m: dict) -> str:
    return (f"{m['precision']:>5.2f} {m['recall']:>5.2f} {m['f1']:>5.2f}  {m['n_test']:>6} "
            f"{m['n_attack']:>8} {m['n_excluded']:>10}")


# ------------------------------------------------------------------ argument parsing


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-copilot", description="SOC Copilot: an AI assistant for the SOC analyst")
    parser.add_argument("--config", help="configuration folder (default: ./config, else the repository's)")
    parser.add_argument("-q", "--quiet", action="store_true", help="only warnings and errors")
    parser.add_argument("--version", action="version", version=f"soc-copilot {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("synth", help="write synthetic saved runs (with labels)")
    p.add_argument("--out", help="runs folder (default: config paths.runs_dir)")
    p.add_argument("--seed", type=int, default=1, help="first seed (default 1)")
    p.add_argument("--count", type=int, default=1, help="number of runs, seeds seed..seed+count-1")
    p.add_argument("--inject", action="store_true", help="put prompt-injection text into attacker fields (R9.2)")
    p.add_argument("--noise", type=float, default=1.0, help="benign activity scale (default 1.0)")
    p.add_argument("--scenario", default="synthetic-lateral", help="scenario name (default synthetic-lateral)")
    p.add_argument("--force", action="store_true", help="overwrite runs that already exist")
    p.set_defaults(func=cmd_synth)

    p = sub.add_parser("label", help="label saved runs from their ground truth (labels.jsonl)")
    p.add_argument("runs", nargs="+", metavar="RUN", help="run folder(s)")
    p.set_defaults(func=cmd_label)

    p = sub.add_parser("train", help="train the triage model on labeled runs")
    p.add_argument("--runs", help="runs folder (default: config paths.runs_dir)")
    p.add_argument("--kind", choices=("logreg", "rf"), default="logreg")
    p.add_argument("--out", help="model file (default: config paths.triage_model)")
    p.add_argument("--loso", action="store_true", help="print leave-one-scenario-out metrics first")
    p.set_defaults(func=cmd_train)

    p = sub.add_parser("process", help="run the pipeline offline over a saved run (records copilot/)")
    p.add_argument("run", metavar="RUN", help="run folder")
    p.add_argument("--reasoner", choices=REASONERS, default="template",
                   help="template = no LLM (default); mock = LLM path with a canned model; gemini/anthropic cost money")
    p.add_argument("--model", help="LLM model (default: config llm.model)")
    p.add_argument("--triage", help="triage model file, or 'baseline' (default: config paths.triage_model)")
    p.add_argument("--force", action="store_true", help="replace the run's existing copilot/ outputs")
    p.set_defaults(func=cmd_process)

    p = sub.add_parser("serve", help="the dashboard: live, or replay of a recorded run")
    p.add_argument("--mode", choices=("live", "replay"), default="live")
    p.add_argument("--run", help="replay: the run folder whose copilot/events.jsonl is played")
    p.add_argument("--speed", type=float, default=1.0, help="replay speed factor (default 1.0)")
    p.add_argument("--max-gap", type=float, help="replay: skip quiet stretches longer than this many real seconds")
    p.add_argument("--host", help="bind address (default: config server.host, 127.0.0.1)")
    p.add_argument("--port", type=int, help="port (default: config server.port)")
    p.add_argument("--reasoner", choices=REASONERS, help="live: default config llm.provider")
    p.add_argument("--model", help="live: LLM model (default: config llm.model)")
    p.add_argument("--triage", help="live: triage model file, or 'baseline'")
    p.add_argument("--alerts", help="live: alerts file to follow (default: config paths.alerts_file)")
    p.add_argument("--simulated", action="store_true", help="live: simulated executor instead of Docker (rehearsal)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("eval", help="regenerate every metric, table and figure from the saved runs (R10.2)")
    p.add_argument("--runs", help="runs folder (default: config paths.runs_dir)")
    p.add_argument("--out", help="results folder (default: results/)")
    p.add_argument("--reasoner", choices=("template", "mock", "recorded", "anthropic", "gemini", "ollama"),
                   default="template", help="template (default) = no LLM; recorded = replay earlier LLM answers; "
                                            "anthropic/gemini cost money")
    p.add_argument("--model", help="LLM model (default: config llm.model)")
    p.add_argument("--triage-kind", choices=("logreg", "rf", "baseline"), default="logreg")
    p.add_argument("--ablation", action="store_true", help="also measure 6 (three set-ups)")
    p.add_argument("--injection", action="store_true", help="also measure 7 (planted prompt injections)")
    p.add_argument("--runs-per-scenario", type=int, default=1,
                   help="runs per scenario for --ablation/--injection (default 1)")
    p.add_argument("--main-runs-per-scenario", type=int, default=None,
                   help="measures 3-5 and 8 only on the first N runs of every scenario (default: all), e.g. "
                        "to compare an expensive model on a few runs; triage folds still train on every run")
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("compare", help="two evaluations side by side on the held-out runs they share")
    p.add_argument("a", help="results folder of the first evaluation (with results.json)")
    p.add_argument("b", help="results folder of the second evaluation")
    p.add_argument("--out", help="also write model_comparison.md and .json into this folder")
    p.set_defaults(func=cmd_compare)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config(args.config)
    return args.func(args, config)


if __name__ == "__main__":
    raise SystemExit(main())
