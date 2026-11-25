"""The evaluation harness: one call regenerates measures 1-5 and 8 from the saved runs (R10, R10.2).

    evaluate("runs", "results")                       # template reasoner: offline, free (default)
    evaluate("runs", "results", reasoner="mock")      # the LLM code path with a canned model, free
    evaluate("runs", "results", reasoner="recorded")  # replays answers recorded earlier, free
    evaluate("runs", "results", reasoner="anthropic") # a real model: costs money, only when asked

What it does - one plain leave-one-scenario-out loop (R4.3):

    for each scenario S:
        train the triage model on the runs of every OTHER scenario
        for each run of S (held out: Layer 1 has never seen this attack):
            run the whole pipeline offline over it (triage -> correlation -> reasoning ->
            approval gate) into <out>/work/full/<run_id>/copilot/  (the saved run is not touched)
            measure 3 chain reconstruction, 4 time to detect, 5 report rubric, 8 cost
    measure 1 detection coverage and 2 triage quality over all runs
    write <out>/results.json, <out>/tables/ and <out>/figures/ (report.py)

The reference reports for measure 5 are drafted into <out>/reference_reports/<run_id>.md the
first time and never overwritten afterwards (they are edited by hand, reference.py).

Recordings: an evaluation with a real model wraps it so every answer, with its metering
(tokens, US$, latency), is stored in <out>/llm_recordings/<model>.json. reasoner="recorded"
replays that file - same prompts, same answers, the original cost and latency in measure 8 - so
the final tables can be regenerated offline without spending anything (R10.2, R6.4). The tests
never call a real model.
"""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from soc_copilot import __version__
from soc_copilot.eval.datasets import (
    LoadedRun,
    detectable_steps,
    expected_steps,
    label_counts,
    load_runs,
    pick_runs,
    scenarios,
    triage_dataset,
)
from soc_copilot.eval.measures import (
    HUMAN_ITEMS,
    attack_analysis,
    chain_reconstruction,
    cost,
    coverage,
    mean,
    peak_memory_mb,
    report_rubric,
    time_to_detect,
    triage_quality,
)
from soc_copilot.eval.reference import load_reference
from soc_copilot.eval.report import rounded, write_report
from soc_copilot.models import IncidentAnalysis, LLMCall, StreamEvent
from soc_copilot.pipeline import Reasoner, Triager, process_run
from soc_copilot.reasoning import (
    AnthropicProvider,
    LLMProvider,
    LLMReasoner,
    MockProvider,
    OllamaProvider,
    RecordedProvider,
    RecordingProvider,
    SpendLedger,
    TemplateReasoner,
    echo_analysis,
    load_attack_techniques,
    prompt_key,
)
from soc_copilot.reasoning import gemini
from soc_copilot.runs import RunDir
from soc_copilot.triage import RuleBaselineTriage, train

log = logging.getLogger(__name__)

OFFLINE_REASONERS = ("template", "mock", "recorded")  # never call a model API
REAL_REASONERS = ("gemini", "anthropic", "ollama")  # only when asked
REASONERS = OFFLINE_REASONERS + REAL_REASONERS
DEFAULT_MODELS = {
    "gemini": gemini.DEFAULT_MODEL,
    "anthropic": "claude-haiku-5-5",
    "recorded": "claude-haiku-5-5",  # recordings are made with the default model (D18) unless told otherwise
    "mock": "mock",
}
#: The app-level cap (R6.4) when the caller passes no ledger. The CLI should pass the persistent
#: ledger (config paths.spend_ledger), so the cap also counts every earlier call.
DEFAULT_CAP_USD = 30.0
#: Format 2 keeps every answer of a prompt in order (format 1: one answer per prompt, still read).
RECORDINGS_FORMAT = "soc-copilot-llm-recordings/2"
_RECORDINGS_FORMAT_V1 = "soc-copilot-llm-recordings/1"
_METERING = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens", "cost_usd", "latency_s")
TRIAGE_KINDS = ("logreg", "rf", "baseline")
RESULTS_FILE = "results.json"


# ------------------------------------------------------------------- recorded LLM answers


class _Recorder(RecordingProvider):
    """A real provider whose successful answers are kept (``sequences``: every answer of a
    prompt, in order) together with their metering (``calls``, in the same order), for
    ``_Replayer``."""

    def __init__(self, inner: LLMProvider) -> None:
        super().__init__(inner)
        self.calls: dict[str, list[LLMCall]] = {}

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        output, call = super().complete(system, user, schema, purpose)
        if call.ok:
            self.calls.setdefault(prompt_key(system, user), []).append(call)
        return output, call


class _Replayer(RecordedProvider):
    """RecordedProvider that hands out a prompt's recorded answers in the order they were given
    and reports each one's original tokens, cost and latency (measure 8) instead of zeros.
    Nothing is spent: the numbers describe the original calls."""

    def __init__(self, answers: dict[str, list[dict]], calls: Mapping[str, list[LLMCall | None]],
                 model: str) -> None:
        super().__init__({key: outputs[-1] for key, outputs in answers.items() if outputs}, model=model,
                         sequences=answers)
        self.calls = {key: list(value) for key, value in calls.items()}

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        key = prompt_key(system, user)
        index = self.next_index(key)
        output, call = super().complete(system, user, schema, purpose)
        originals = self.calls.get(key) or []
        original = originals[min(index, len(originals) - 1)] if originals else None
        if call.ok and original is not None:
            call = call.model_copy(update={name: getattr(original, name) for name in _METERING})
        return output, call


def read_recordings(path: str | Path) -> tuple[dict[str, list[dict]], dict[str, list[LLMCall | None]], str | None]:
    """(answers by prompt key, original calls by prompt key, model) from a recordings file; each
    prompt's answers and calls in the order given (a format-1 file has one answer per prompt)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    version = data.get("format")
    if version not in (RECORDINGS_FORMAT, _RECORDINGS_FORMAT_V1):
        raise ValueError(f"{path} is not a SOC Copilot LLM recordings file")
    answers: dict[str, list[dict]] = {}
    calls: dict[str, list[LLMCall | None]] = {}
    for key, item in data.get("records", {}).items():
        entries = item["answers"] if version == RECORDINGS_FORMAT else [item]
        answers[key] = [entry["output"] for entry in entries]
        calls[key] = [LLMCall.model_validate(entry["call"]) if entry.get("call") else None for entry in entries]
    return answers, calls, data.get("model")


def write_recordings(path: str | Path, recorder: _Recorder, model: str | None) -> Path:
    """Write the recorder's answers, every answer of a prompt in the order given. Prompts this
    recorder never saw keep their answers from an existing file (a format-1 file is converted)."""
    path = Path(path)
    items: dict[str, Any] = {}

    def entries(outputs: Sequence[dict], calls: Sequence[LLMCall | None]) -> dict[str, Any]:
        return {"answers": [{"output": output,
                             "call": calls[i].model_dump(mode="json") if i < len(calls) and calls[i] else None}
                            for i, output in enumerate(outputs)]}

    if path.is_file():
        old_answers, old_calls, _ = read_recordings(path)
        items = {key: entries(outputs, old_calls.get(key, [])) for key, outputs in old_answers.items()}
    for key, outputs in recorder.sequences.items():
        items[key] = entries(outputs, recorder.calls.get(key, []))
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"format": RECORDINGS_FORMAT, "model": model, "records": items}
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8", newline="\n")
    return path


def _real_provider(kind: str, model: str | None) -> LLMProvider:
    """A hosted/local model with its default settings (the CLI passes a configured one instead)."""
    if kind == "gemini":
        return gemini.GeminiProvider(model or gemini.DEFAULT_MODEL)
    if kind == "anthropic":
        return AnthropicProvider(model or DEFAULT_MODELS["anthropic"])
    if not model:
        raise ValueError("reasoner 'ollama' needs provider_model (the local model's name)")
    return OllamaProvider(model)


class Layer2:
    """The Layer 2 set-up of one evaluation, shared by every held-out run: the provider (None
    for the template reasoner), its spend ledger, and the recordings file (``recordings``, by
    default ``<recordings_dir>/<model>.json``) that a real model's answers go to and that
    reasoner "recorded" replays."""

    def __init__(self, kind: str = "template", model: str | None = None, *, provider: LLMProvider | None = None,
                 ledger: SpendLedger | None = None, recordings: str | Path | None = None,
                 recordings_dir: str | Path = "llm_recordings") -> None:
        if kind not in REASONERS:
            raise ValueError(f"unknown reasoner {kind!r} (choose from {', '.join(REASONERS)})")
        self.kind = kind
        self.model = model or getattr(provider, "model", None) or DEFAULT_MODELS.get(kind)
        self.recordings = (Path(recordings) if recordings is not None
                           else Path(recordings_dir) / f"{_safe_name(self.model or kind)}.json")
        self.provider: LLMProvider | None = None
        self.ledger: SpendLedger | None = None
        if kind == "template":
            return
        if kind == "mock":
            self.provider = provider or MockProvider(echo_analysis)
        elif kind == "recorded":
            if not self.recordings.is_file():
                raise FileNotFoundError(
                    f"no LLM recordings at {self.recordings}: evaluate once with a real model "
                    "(e.g. reasoner='anthropic'), which records every answer there")
            answers, calls, recorded_model = read_recordings(self.recordings)
            self.model = recorded_model or self.model
            self.provider = _Replayer(answers, calls, self.model or "recorded")
        else:  # a real model (a hosted one costs money): used only when asked
            self.provider = _Recorder(provider or _real_provider(kind, self.model))
        # Offline nothing is spent, so no cap. A real model uses the caller's ledger (R6.4).
        cap = math.inf if kind in OFFLINE_REASONERS else DEFAULT_CAP_USD
        self.ledger = ledger if ledger is not None else SpendLedger(None, cap_usd=cap)

    def reasoner(self, hosts: Iterable[str]) -> Reasoner:
        """The reasoner for one run (allowlist = the run's hosts, as ``soc-copilot process``)."""
        allowlist = sorted(hosts)
        if self.provider is None:
            return TemplateReasoner(allowlist)
        return LLMReasoner(self.provider, self.ledger, allowlist)

    @property
    def uses_recordings(self) -> bool:
        """True when answers are replayed from, or recorded into, ``recordings``."""
        return isinstance(self.provider, (_Recorder, _Replayer))

    def save_recordings(self) -> Path | None:
        """Write what a real model answered (nothing for the offline reasoners)."""
        if isinstance(self.provider, _Recorder) and self.provider.sequences:
            return write_recordings(self.recordings, self.provider, self.model)
        return None


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._") or "model"


# --------------------------------------------------------------------- one held-out run


@dataclass
class Processed:
    """One held-out run after offline processing (what the measures need)."""

    run: LoadedRun
    work_dir: Path
    triage_version: str
    events: list[StreamEvent]
    analyses: list[IncidentAnalysis]
    llm_calls: list[LLMCall]


def fold_triage(runs: Sequence[LoadedRun], held_out: str, kind: str = "logreg") -> tuple[Triager, list[str]]:
    """Layer 1 for one fold: (triager, ids of the runs it was trained on).

    Trained only on the runs of the OTHER scenarios (R4.3), so the held-out attack is new to it.
    The rule baseline if ``kind`` is "baseline", or if nothing can be trained (no other scenario,
    or no attack alerts there) - the results say which triage each fold used.
    """
    if kind == "baseline":
        return RuleBaselineTriage(), []
    train_runs = [run for run in runs if run.scenario != held_out]
    try:
        model = train([triage_dataset(run) for run in train_runs], kind, version=f"{kind}-loso-{held_out}")
    except ValueError as exc:
        log.warning("fold %s: cannot train a %s model (%s); using the rule baseline", held_out, kind, exc)
        return RuleBaselineTriage(), []
    return model, [run.run_id for run in train_runs]


def process_held_out(run: LoadedRun, reasoner: Reasoner, triage: Triager, work_dir: str | Path, *,
                     ledger: SpendLedger | None = None, options: Mapping[str, Any] | None = None) -> Processed:
    """Run the whole pipeline offline over one run; outputs go to ``<work_dir>/copilot/``.

    ``options``: extra ``process_run`` keywords (gap_s, close_after_s, compromise_level,
    min_events, quiet_s, max_interval_s), e.g. from the configuration.
    """
    result = process_run(run.run, reasoner, triage=triage, ledger=ledger, overwrite=True,
                         out_dir=work_dir, **dict(options or {}))
    outputs = RunDir(work_dir)
    return Processed(run=run, work_dir=Path(work_dir), triage_version=triage.version,
                     events=outputs.read_events(), analyses=result.analyses, llm_calls=outputs.read_llm_calls())


def measure_run(processed: Processed, reference: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """One row per measure (3, 4, 5, 8) for one processed run."""
    run = processed.run
    incident_id, analysis = attack_analysis(run, processed.events)
    row = {"run_id": run.run_id, "scenario": run.scenario}
    analysed = {analysis_.incident_id for analysis_ in processed.analyses}
    return {
        "chain": {**row, "incident_id": incident_id, "triage": processed.triage_version,
                  **chain_reconstruction(run, analysis)},
        "time_to_detect": {**row, **time_to_detect(run, processed.events)},
        "report_rubric": {**row, **report_rubric(run, analysis, reference)},
        "cost": {**row, **cost(processed.llm_calls, len(analysed)), "analyses": len(processed.analyses),
                 "peak_memory_mb": peak_memory_mb(run.meta)},
    }


def dataset_row(run: LoadedRun) -> dict[str, Any]:
    """What one saved run holds (the dataset table of the report)."""
    return {
        "run_id": run.run_id,
        "scenario": run.scenario,
        "seed": run.meta.settings.get("seed"),
        "noise": run.meta.settings.get("noise"),
        "alerts": len(run.alerts),
        **label_counts(run),
        "labels_source": run.labels_source,
        "steps": len(run.steps),
        "expected_steps": len(expected_steps(run)),
        "detectable_steps": len(detectable_steps(run)),
    }


# --------------------------------------------------------------------------- the harness


def evaluate(
    runs_root: str | Path,
    out_dir: str | Path,
    reasoner: str = "template",
    provider_model: str | None = None,
    triage_kind: str = "logreg",
    *,
    provider: LLMProvider | None = None,
    ledger: SpendLedger | None = None,
    recordings: str | Path | None = None,
    reference_dir: str | Path | None = None,
    triage_kinds: Sequence[str] = TRIAGE_KINDS,
    process_options: Mapping[str, Any] | None = None,
    relabel: bool = False,
    write: bool = True,
    runs_per_scenario: int | None = None,
    layer2: Layer2 | None = None,
) -> dict[str, Any]:
    """Measures 1-5 and 8 over every saved run under ``runs_root``; returns the results dict.

    ``reasoner``: "template" (default), "mock", "recorded", or a real model ("gemini",
    "anthropic", "ollama"; ``provider`` = a configured provider, else one with default
    settings; ``ledger`` = the persistent spend ledger). ``provider_model`` names the model
    (and the recordings file). ``triage_kind``: the Layer 1 model trained per fold ("logreg",
    "rf", or "baseline" for the rule baseline); ``triage_kinds``: the kinds compared in measure 2.
    ``write``: also write results.json, the tables and the figures into ``out_dir``.
    ``runs_per_scenario``: measures 3-5 and 8 only on the first N runs of every scenario (all if
    None), e.g. to compare an expensive model on a few runs; every fold still trains on all the
    runs of the other scenarios, so the picked runs get the same triage as in a full evaluation.
    ``layer2``: a Layer 2 set-up the caller shares with later experiments (``provider``,
    ``ledger`` and ``recordings`` are then ignored, and the caller saves the recordings). One
    recorder or replayer for the whole evaluation keeps a prompt's answers in one order.
    """
    runs_root, out_dir = Path(runs_root), Path(out_dir)
    runs = load_runs(runs_root, relabel=relabel)
    if not runs:
        raise ValueError(f"no saved runs under {runs_root}")
    techniques = load_attack_techniques()
    reference_dir = Path(reference_dir) if reference_dir is not None else out_dir / "reference_reports"
    shared = layer2 is not None
    if layer2 is None:
        layer2 = Layer2(reasoner, provider_model, provider=provider, ledger=ledger, recordings=recordings,
                        recordings_dir=out_dir / "llm_recordings")

    folds: list[dict[str, Any]] = []
    rows: dict[str, list[dict[str, Any]]] = {"chain": [], "time_to_detect": [], "report_rubric": [], "cost": []}
    all_calls: list[LLMCall] = []
    incidents_analysed = 0
    picked = {run.run_id for run in pick_runs(runs, runs_per_scenario)}
    for held_out in scenarios(runs):
        # Layer 1 for this fold never saw the held-out scenario (R4.3).
        triage, train_runs = fold_triage(runs, held_out, triage_kind)
        folds.append({"held_out": held_out, "triage": triage.version, "threshold": triage.threshold,
                      "train_runs": train_runs})
        for run in (run for run in runs if run.scenario == held_out and run.run_id in picked):
            work_dir = out_dir / "work" / "full" / run.run_id
            processed = process_held_out(run, layer2.reasoner(run.hosts), triage, work_dir,
                                         ledger=layer2.ledger, options=process_options)
            reference = load_reference(run, reference_dir, techniques)
            measured = measure_run(processed, reference)
            for measure, row in measured.items():
                rows[measure].append(row)
            all_calls += processed.llm_calls
            incidents_analysed += measured["cost"]["incidents"]
    if not shared:
        layer2.save_recordings()

    by_scenario = sorted(runs, key=lambda run: run.scenario)  # stable: time order within a scenario
    memory = [row["peak_memory_mb"] for row in rows["cost"] if row["peak_memory_mb"] is not None]
    results: dict[str, Any] = {
        "meta": {
            "tool": "soc_copilot.eval",
            "version": __version__,
            "reasoner": reasoner,
            "model": layer2.model if layer2.provider is not None else None,
            "triage_kind": triage_kind,
            "runs_root": runs_root.as_posix(),
            "runs": len(runs),
            "runs_per_scenario": runs_per_scenario,  # measures 3-5 and 8 (None = every run)
            "scenarios": scenarios(runs),
            "folds": folds,
            "reference_dir": reference_dir.as_posix(),
            "recordings": layer2.recordings.as_posix() if layer2.uses_recordings else None,
        },
        "dataset": {"title": "Saved runs", "rows": [dataset_row(run) for run in by_scenario]},
        "coverage": coverage(runs, techniques),
        "triage": triage_quality(runs, triage_kinds),
        "chain": {"rows": rows["chain"],
                  "summary": _summary(rows["chain"], means=CHAIN_MEANS, sums=CHAIN_SUMS)},
        "time_to_detect": {"rows": rows["time_to_detect"], "by_scenario": _ttd_by_scenario(rows["time_to_detect"])},
        "report_rubric": {
            "rows": rows["report_rubric"],
            "summary": _summary(rows["report_rubric"], means=RUBRIC_MEANS),
            "note": (f"{' and '.join(HUMAN_ITEMS)} are scored by hand against the reference reports in "
                     f"{reference_dir.as_posix()}/ (left empty here)"),
        },
        "cost": {
            "rows": rows["cost"],
            "totals": {**cost(all_calls, incidents_analysed),
                       "peak_memory_mb_max": max(memory) if memory else None,
                       "peak_memory_mb_mean": mean(memory)},
        },
    }
    if write:
        save_results(results, out_dir)
        write_report(results, out_dir)
    return results


#: What the summary line of a table averages or adds up over the held-out runs.
CHAIN_MEANS = ("step_recall", "detectable_recall", "host_accuracy", "order_tau")
CHAIN_SUMS = ("narrative_steps", "invented_steps", "dropped_claims")
RUBRIC_MEANS = ("entry_point_correct", "hosts_jaccard", "technique_precision", "technique_recall", "order_tau")


def _summary(rows: list[dict[str, Any]], means: Sequence[str] = (), sums: Sequence[str] = ()) -> dict[str, Any]:
    """Means (None values left out; a boolean's mean is the share of True) and sums over the rows."""
    return {**{key: mean(row[key] for row in rows) for key in means},
            **{key: sum(row[key] for row in rows) for key in sums}}


def _ttd_by_scenario(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Measure 4 per scenario: mean seconds over its runs (runs where it never happened left out)."""
    summary = []
    for scenario in sorted({row["scenario"] for row in rows}):
        mine = [row for row in rows if row["scenario"] == scenario]
        summary.append({
            "scenario": scenario,
            "runs": len(mine),
            "incidents_raised": sum(row["to_incident_s"] is not None for row in mine),
            "proposals": sum(row["to_proposal_s"] is not None for row in mine),
            **{key: mean(row[key] for row in mine) for key in ("to_first_alert_s", "to_incident_s", "to_proposal_s")},
        })
    return summary


# ------------------------------------------------------------------------- results.json


def save_results(results: Mapping[str, Any], out_dir: str | Path) -> Path:
    """Write ``<out_dir>/results.json``: sorted keys, floats rounded to 4 decimals (stable across
    machines), so the same runs and settings always give the same file."""
    path = Path(out_dir) / RESULTS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rounded(results), indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n",
                    encoding="utf-8", newline="\n")
    return path


def load_results(out_dir: str | Path) -> dict[str, Any]:
    """Read ``<out_dir>/results.json`` back (to redraw tables and figures without re-running)."""
    return json.loads((Path(out_dir) / RESULTS_FILE).read_text(encoding="utf-8"))
