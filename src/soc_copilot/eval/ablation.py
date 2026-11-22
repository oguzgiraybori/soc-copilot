"""Measure 6 - ablation: the same run through three set-ups (brief §9 measure 6; R10).

    no-llm    Layer 1 only: triage + correlation, and the chain is read straight from the
              correlation rules (TemplateReasoner).
    full      both layers: triage + correlation + LLMReasoner - the real system.
    llm-only  no Layer 1: the LLM gets the run's UNTRIAGED alerts (LLMOnlyAnalyzer).

Why: "no-llm" vs "full" shows what the LLM adds on identical incidents (same triage model,
same correlation settings, same analysis schedule); "llm-only" vs "full" shows what triage and
correlation add. eval.measures compares the set-ups on measures 1-4 from what ``run_ablation``
returns: the final analysis of the main attack incident (chain reconstruction) and the recorded
event stream (time to detect) of every set-up.

Each set-up works on its own copy of the run, out_root/<setup>/<run_id>/ (meta, alerts, ground
truth, benign actions, labels, copilot/ outputs, analysis.json). The original run - which may
hold a recorded live session in its copilot/ folder - is never touched, and running the
evaluation again replaces the copies (R10.2).

Simplification for "llm-only": ONE model call on all alerts of the run (at most the 300 most
recent: LLMOnlyAnalyzer's cap on prompt size and cost), made at the time of the last alert. A
live LLM-only system would have to call the model again and again while alerts arrive, paying
for every call. The single call is the cheapest version and gives the model the complete
evidence, so it favours LLM-only on chain reconstruction; and it can raise the incident only at
the end of the alert stream, so its time to detect is an upper bound. Its small event stream
("incident" - only if the model found an attack -, "analysis", "proposal") is stamped with that
time, so measure 4 reads it exactly like the pipeline's streams.

Offline by default (brief §11): without a ``provider`` the LLM set-ups use
MockProvider(echo_analysis) - no network, no cost. A real provider is used only when the caller
passes one (with the persistent spend ledger, so the US$ cap counts these calls too, R6.4).

The helpers at the bottom (copy_run, run_labels, final_analyses, main_analysis, ...) are shared
with eval.injection.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic_core import to_jsonable_python

from soc_copilot.labeling import label_alerts
from soc_copilot.models import Alert, AlertLabel, GroundTruthStep, IncidentAnalysis, LLMCall, StreamEvent
from soc_copilot.pipeline import Reasoner, process_run
from soc_copilot.reasoning import (
    LLMOnlyAnalyzer,
    LLMProvider,
    LLMReasoner,
    MockProvider,
    SpendLedger,
    TemplateReasoner,
    echo_analysis,
)
from soc_copilot.reasoning.engine import pseudo_incident
from soc_copilot.runs import AUDIT_FILE, EVENTS_FILE, LLM_CALLS_FILE, RunDir
from soc_copilot.server.bus import EventBus, JsonlRecorder

log = logging.getLogger(__name__)

#: The three set-ups of brief §9, measure 6.
SETUPS: tuple[str, ...] = ("llm-only", "no-llm", "full")
DEFAULT_OUT = Path("results") / "ablation"
#: Alerts the LLM-only call sees at most (LLMOnlyAnalyzer's default; bounds prompt size and cost).
LLM_ONLY_MAX_ALERTS = 300
#: Providers that never cost money (used for the "real provider without a ledger" warning).
_FREE_PROVIDERS = {"mock", "recorded", "ollama"}


@dataclass
class SetupResult:
    """What one set-up produced for one run: the input of measures 1-4 and 8."""

    setup: str  # "llm-only", "no-llm" or "full"
    run_id: str
    out_dir: Path  # the set-up's copy of the run (copilot/events.jsonl, analysis.json)
    analysis: IncidentAnalysis | None  # final analysis of the main attack incident (measure 3)
    analyses: list[IncidentAnalysis]  # every analysis, in time order
    events: list[StreamEvent]  # recorded event stream (measure 4, time to detect)
    kept_alert_ids: list[str]  # alerts that reached Layer 2 (llm-only: every alert sent to the model)
    llm_calls: list[LLMCall]  # metered model calls (measure 8)

    @property
    def engine(self) -> str:
        """Who wrote the main analysis: "template", "llm:gemini/...", "template (llm failed: ...)", ..."""
        return self.analysis.engine if self.analysis is not None else "none (nothing analyzed)"


# --------------------------------------------------------------------------- ablation


def run_ablation(
    run: RunDir | str | Path,
    triage_model: Any,
    setups: Sequence[str] = SETUPS,
    provider: LLMProvider | None = None,
    ledger: SpendLedger | None = None,
    out_root: str | Path = DEFAULT_OUT,
    *,
    process_kwargs: Mapping[str, Any] | None = None,
    max_alerts: int = LLM_ONLY_MAX_ALERTS,
) -> dict[str, SetupResult]:
    """Run one saved run through the chosen set-ups; returns {setup: SetupResult} in ``setups`` order.

    ``triage_model``: Layer 1 of "no-llm" and "full" (a TriageModel trained without this run's
    scenario, or RuleBaselineTriage; None = the rule baseline). ``provider`` / ``ledger``: the
    model of "full" and "llm-only" (default: MockProvider(echo_analysis) and an in-memory
    ledger, i.e. offline). ``process_kwargs``: further pipeline.process_run settings from the
    configuration (allowlist, gap_s, close_after_s, compromise_level, min_events, quiet_s,
    max_interval_s); the allowlist also goes to the reasoners.
    """
    unknown = [setup for setup in setups if setup not in SETUPS]
    if unknown:
        raise ValueError(f"unknown set-up(s) {unknown}: choose from {', '.join(SETUPS)}")
    source = open_run(run)
    settings = dict(process_kwargs or {})
    allowlist = sorted(settings.get("allowlist") or settings.get("hosts") or source.meta.hosts)
    if provider is None and any(setup != "no-llm" for setup in setups):
        log.info("no LLM provider given: the LLM set-ups use MockProvider(echo_analysis) (offline, no cost)")
        provider = MockProvider(echo_analysis)
    if ledger is None:
        if provider is not None and provider.name not in _FREE_PROVIDERS:
            log.warning("%s without the persistent spend ledger: these calls are capped, but not counted "
                        "in the application's spend ledger", provider.name)
        ledger = SpendLedger(None)
    alerts = source.read_alerts()
    labels = run_labels(source, alerts)

    results: dict[str, SetupResult] = {}
    for setup in setups:
        work = copy_run(source, Path(out_root) / setup / source.run_id, alerts=alerts, labels=labels)
        if setup == "llm-only":
            result = _llm_only(work, source.run_id, alerts, provider, ledger, allowlist, max_alerts)
        elif setup == "no-llm":
            result = _pipeline(work, setup, source.run_id, TemplateReasoner(allowlist), triage_model, labels,
                               None, settings)
        else:  # "full"
            result = _pipeline(work, setup, source.run_id, LLMReasoner(provider, ledger, allowlist), triage_model,
                               labels, ledger, settings)
        write_json(work.path / "analysis.json", result.analysis)
        results[setup] = result
    return results


def _pipeline(work: RunDir, setup: str, run_id: str, reasoner: Reasoner, triage_model: Any,
              labels: list[AlertLabel], ledger: SpendLedger | None, settings: dict[str, Any]) -> SetupResult:
    """"no-llm" and "full": the real offline pipeline on the set-up's copy of the run."""
    result = process_run(work, reasoner, triage=triage_model, ledger=ledger, overwrite=True, **settings)
    correlator = result.pipeline.correlator
    if ledger is not None and result.analyses and not any(a.engine.startswith("llm") for a in result.analyses):
        log.warning("%s %s: no analysis came from the model, all fell back to the template (%s)",
                    setup, run_id, result.analyses[-1].engine)
    finals = final_analyses(result.analyses, correlator.merged_into)
    members = {incident_id: incident.alert_ids for incident_id, incident in correlator.incidents.items()}
    events = work.read_events()
    kept = [event.data["alert"]["id"] for event in events if event.type == "alert" and event.data.get("kept")]
    return SetupResult(setup=setup, run_id=run_id, out_dir=work.path,
                       analysis=main_analysis(finals, members, attack_alert_ids(labels)),
                       analyses=list(result.analyses), events=events, kept_alert_ids=kept,
                       llm_calls=work.read_llm_calls())


def _llm_only(work: RunDir, run_id: str, alerts: list[Alert], provider: LLMProvider, ledger: SpendLedger,
              allowlist: list[str], max_alerts: int) -> SetupResult:
    """"llm-only": one call on the untriaged alerts at the end of the alert stream (module docstring)."""
    ordered = sorted(alerts, key=lambda alert: alert.ts)  # stable, like process_run and the analyzer
    sent = ordered[-max_alerts:] if max_alerts > 0 else []
    at: datetime = ordered[-1].ts if ordered else work.meta.started_at  # the end of the alert stream
    analysis = LLMOnlyAnalyzer(provider, ledger, allowlist, max_alerts=max_alerts).analyze_raw(alerts)
    # The analyzer stamps the wall clock; the evaluation uses the run's own (simulated) time.
    proposal = analysis.proposal.model_copy(update={"created_at": at}) if analysis.proposal else None
    analysis = analysis.model_copy(update={"created_at": at, "proposal": proposal})
    calls = [call for call in ledger.calls if call.id in analysis.llm_call_ids]

    for name in (EVENTS_FILE, LLM_CALLS_FILE, AUDIT_FILE):  # outputs of an earlier evaluation
        (work.path / name).unlink(missing_ok=True)
    recorder = JsonlRecorder(work.path / EVENTS_FILE)
    bus = EventBus(recorder=recorder, clock=lambda: at)  # same event format as process_run
    try:
        bus.publish("status", {"message": f"LLM-only ablation of {run_id}: one analysis of {len(sent)} "
                                          "untriaged alerts at the end of the alert stream"})
        if analysis.narrative:  # the model found an attack: this is when LLM-only raises its incident
            bus.publish("incident", pseudo_incident(sent))
        bus.publish("analysis", analysis)
        if proposal is not None:
            bus.publish("proposal", proposal)
        bus.publish("spend", ledger.snapshot())
    finally:
        recorder.close()
    work.write_llm_calls(calls)
    return SetupResult(setup="llm-only", run_id=run_id, out_dir=work.path, analysis=analysis,
                       analyses=[analysis], events=work.read_events(),
                       kept_alert_ids=[alert.id for alert in sent], llm_calls=calls)


def ablation_rows(results: Mapping[str, SetupResult]) -> list[dict[str, Any]]:
    """One JSON-friendly row per set-up for the report (eval.measures adds measures 1-4).

    Latency is left out on purpose: it is wall-clock time and would make the row differ from run
    to run; measure 8 reads it from ``llm_calls``.
    """
    rows = []
    for setup, result in results.items():
        analysis = result.analysis
        rows.append({
            "run_id": result.run_id,
            "setup": setup,
            "engine": result.engine,
            "analyses": len(result.analyses),
            "kept_alerts": len(result.kept_alert_ids),
            "narrative_steps": len(analysis.narrative) if analysis else 0,
            "proposal": analysis.proposal.target if analysis and analysis.proposal else None,
            "llm_calls": len(result.llm_calls),
            "input_tokens": sum(call.input_tokens for call in result.llm_calls),
            "output_tokens": sum(call.output_tokens for call in result.llm_calls),
            "cost_usd": round(sum(call.cost_usd for call in result.llm_calls), 6),
        })
    return rows


# --------------------------------------------------------------- shared helpers


def open_run(run: RunDir | str | Path) -> RunDir:
    return run if isinstance(run, RunDir) else RunDir.open(run)


def run_labels(run: RunDir, alerts: list[Alert] | None = None) -> list[AlertLabel]:
    """The run's labels.jsonl, or - if it has none yet - the labeler's labels from its ground truth (R4.2)."""
    labels = run.read_labels()
    if labels:
        return labels
    alerts = run.read_alerts() if alerts is None else alerts
    return label_alerts(alerts, run.read_ground_truth(), run.read_benign(), run.meta.hosts)


def attack_alert_ids(labels: Iterable[AlertLabel]) -> set[str]:
    return {label.alert_id for label in labels if label.label == "attack"}


def scenario_steps(steps: Iterable[GroundTruthStep]) -> set[str]:
    """Ids of the scenario's steps. Caldera's end-of-operation cleanup (tactic "cleanup") is
    attacker activity but not a step of the scenario, so it is never expected in a chain."""
    return {step.step_id for step in steps if step.tactic != "cleanup"}


def copy_run(run: RunDir, dest: str | Path, alerts: list[Alert] | None = None,
             labels: list[AlertLabel] | None = None) -> RunDir:
    """A working copy of ``run`` at ``dest``: meta, alerts, ground truth, benign actions, labels.

    The pipeline then writes its copilot/ outputs into the copy, never into the original run.
    ``alerts`` replaces the run's alerts (eval.injection passes alerts with planted payloads).
    """
    dest = Path(dest)
    if dest.resolve() == run.path.resolve():
        raise ValueError(f"refusing to copy the run {run.path} onto itself")
    work = RunDir(dest)
    work.write_meta(run.meta)
    work.write_alerts(run.read_alerts() if alerts is None else alerts)
    work.write_ground_truth(run.read_ground_truth())
    work.write_benign(run.read_benign())
    work.write_labels(run_labels(run) if labels is None else labels)
    return work


def final_analyses(analyses: Iterable[IncidentAnalysis],
                   merged_into: Callable[[str], str | None] | None = None) -> list[IncidentAnalysis]:
    """The last analysis of every incident that was not merged into another one, by incident id.

    ``merged_into``: Correlator.merged_into (a merged-away incident lives on in its survivor,
    whose own final analysis covers its alerts).
    """
    last: dict[str, IncidentAnalysis] = {}
    for analysis in analyses:  # time order: a later analysis replaces an earlier one
        last[analysis.incident_id] = analysis
    return [last[incident_id] for incident_id in sorted(last)
            if merged_into is None or merged_into(incident_id) is None]


def main_analysis(finals: Iterable[IncidentAnalysis], incident_alerts: Mapping[str, Collection[str]],
                  attack_ids: Collection[str]) -> IncidentAnalysis | None:
    """The final analysis of the incident holding the most attack-labelled alerts; ties go to the
    lower id, i.e. the incident opened first (the same choice as measures.attack_analysis).
    None if nothing was analyzed."""
    attack = set(attack_ids)

    def rank(analysis: IncidentAnalysis) -> tuple[int, str]:
        return -len(attack.intersection(incident_alerts.get(analysis.incident_id, ()))), analysis.incident_id

    return min(finals, key=rank, default=None)


def write_json(path: str | Path, data: Any) -> None:
    """Pretty, sorted-key JSON (UTF-8, LF), so two evaluations of the same runs diff cleanly."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(to_jsonable_python(data), indent=2, sort_keys=True, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8", newline="\n")
