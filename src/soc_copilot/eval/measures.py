"""Evaluation measures 1-5 and 8 of the brief (section 9), as pure functions (R10).

Each function takes loaded runs (``datasets.LoadedRun``) and what the Copilot produced
(``StreamEvent``s, ``IncidentAnalysis``, ``LLMCall``s) and returns plain dicts of numbers for
results.json and the tables. No file or network access, so each one is tested on a small
hand-checked case.

  1 coverage              which executed techniques produced at least one attack alert
  2 triage_quality        precision / recall / F1 of Layer 1, leave-one-scenario-out (R4.2, R4.3)
  3 chain_reconstruction  steps recovered, on the right hosts, in the right order; invented steps
  4 time_to_detect        first attack step -> incident raised, -> containment proposal
  5 report_rubric         automatic rubric items vs the reference report (impact and
                          recommendations are scored by a human, so they stay None here)
  6 setup_detection       measures 1 and 2 for one set-up of the ablation (with 3 and 4 above)
  8 cost                  LLM calls, tokens, US$ and latency per incident; peak memory (lab runner)

How an analysis is tied to the ground truth: narrative steps cite Wazuh alert ids, and the
automatic labels (R4.2) say which attack step each alert belongs to. A ground-truth step is
"recovered" when a narrative step cites an alert labelled "attack" for it. Nothing is matched on
wording, so the template and an LLM are judged the same way.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from soc_copilot.eval.datasets import (
    LoadedRun,
    attack_alerts,
    detectable_steps,
    expected_steps,
    triage_dataset,
)
from soc_copilot.models import IncidentAnalysis, LLMCall, RunMeta, StreamEvent
from soc_copilot.reasoning.verify import load_attack_techniques
from soc_copilot.triage import RuleBaselineTriage, evaluate_triage, leave_one_scenario_out

# ------------------------------------------------------------------------------ helpers


def _utc(ts: datetime) -> datetime:
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _seconds(later: datetime | None, earlier: datetime) -> float | None:
    """Seconds from ``earlier`` to ``later`` (None if ``later`` is None)."""
    return None if later is None else round((_utc(later) - _utc(earlier)).total_seconds(), 3)


def _ratio(part: float, whole: float) -> float | None:
    """part / whole, or None when the denominator is 0 (the measure is undefined, not 0)."""
    return part / whole if whole else None


def mean(values: Iterable[float | None]) -> float | None:
    """Mean of the values that are not None (None if there are none)."""
    present = [float(v) for v in values if v is not None]
    return sum(present) / len(present) if present else None


def percentile(values: Iterable[float], p: float) -> float | None:
    """Nearest-rank percentile (the smallest value with at least p % of the values <= it)."""
    ordered = sorted(values)
    if not ordered:
        return None
    rank = max(1, math.ceil(p / 100 * len(ordered)))
    return ordered[rank - 1]


def kendall_tau(x: Sequence[float], y: Sequence[float]) -> float | None:
    """Kendall's tau-b between two rankings of the same items (1 = same order, -1 = reversed).

    Every pair of items is concordant (both rankings put them the same way round), discordant,
    or tied in one ranking; tau-b = (C - D) / sqrt((C + D + ties only in y) * (C + D + ties only
    in x)). None with fewer than two items or when one ranking ties everything.
    """
    concordant = discordant = ties_x = ties_y = 0
    for i in range(len(x)):
        for j in range(i + 1, len(x)):
            dx = (x[i] > x[j]) - (x[i] < x[j])
            dy = (y[i] > y[j]) - (y[i] < y[j])
            if dx == 0 and dy == 0:
                continue  # tied in both rankings: counts nowhere
            if dx == 0:
                ties_x += 1
            elif dy == 0:
                ties_y += 1
            elif dx == dy:
                concordant += 1
            else:
                discordant += 1
    denominator = math.sqrt((concordant + discordant + ties_x) * (concordant + discordant + ties_y))
    return (concordant - discordant) / denominator if denominator else None


def base_technique(technique_id: str) -> str:
    """T1021.004 -> T1021."""
    return technique_id.split(".")[0]


def techniques_match(a: str, b: str) -> bool:
    """Same technique, or one is the parent of the other (T1021 vs T1021.004). Sibling
    sub-techniques (T1552.003 vs T1552.004) differ. Same rule as the verifier (verify.py)."""
    return a == b or base_technique(a) == b or base_technique(b) == a


def technique_name(technique_id: str, techniques: Mapping[str, dict], fallback: str = "") -> str:
    """ATT&CK name, "Parent: Sub" for sub-techniques (data/attack_techniques.json)."""
    entry = techniques.get(technique_id)
    if entry is None:
        return fallback
    parent = techniques.get(base_technique(technique_id)) if "." in technique_id else None
    return f"{parent['name']}: {entry['name']}" if parent else entry["name"]


def peak_memory_mb(meta: RunMeta) -> float | None:
    """Peak memory of the lab stack during the run (MiB), sampled by the lab runner with
    ``docker stats`` (meta.settings["peak_memory_mb"]["total"]); None for older runs."""
    value = meta.settings.get("peak_memory_mb")
    if isinstance(value, dict):
        value = value.get("total")
    return float(value) if isinstance(value, (int, float)) else None


# ------------------------------------------------------------------ measure 1: coverage


def coverage(runs: Sequence[LoadedRun], techniques: Mapping[str, dict] | None = None) -> dict[str, Any]:
    """Measure 1 - detection coverage against the ground truth.

    Per ATT&CK technique: how many expected steps used it (``executed``, over all runs) and how
    many of those produced at least one alert labelled "attack" for that step (``detected``).
    Totals: the same counted per step and per technique (a technique is covered when at least
    one of its steps was detected).
    """
    techniques = load_attack_techniques() if techniques is None else techniques
    per_technique: dict[str, dict[str, Any]] = {}
    for run in runs:
        found = attack_alerts(run)
        for step in expected_steps(run):
            technique_id = step.technique_id or "(none)"
            row = per_technique.setdefault(technique_id, {
                "technique_id": technique_id,
                "name": technique_name(technique_id, techniques, step.technique_name),
                "executed": 0,
                "detected": 0,
            })
            row["executed"] += 1
            row["detected"] += int(step.step_id in found)
    rows = [{**row, "detection_rate": row["detected"] / row["executed"]}
            for _, row in sorted(per_technique.items())]
    executed = sum(row["executed"] for row in rows)
    detected = sum(row["detected"] for row in rows)
    covered = sum(1 for row in rows if row["detected"])
    totals = {
        "steps_executed": executed,
        "steps_detected": detected,
        "step_detection_rate": _ratio(detected, executed),
        "techniques_executed": len(rows),
        "techniques_detected": covered,
        "technique_coverage": _ratio(covered, len(rows)),
    }
    return {"rows": rows, "totals": totals}


# ------------------------------------------------------------- measure 2: triage quality

_TRIAGE_KEYS = ("precision", "recall", "f1", "n_test", "n_attack", "n_excluded", "tp", "fp", "fn", "tn")


def triage_quality(runs: Sequence[LoadedRun], kinds: Sequence[str] = ("logreg", "rf", "baseline"),
                   baseline_min_level: int = 7) -> dict[str, Any]:
    """Measure 2 - Layer 1 precision / recall / F1, "attack" vs "benign", on held-out scenarios.

    Trained kinds ("logreg", "rf") use ``triage.leave_one_scenario_out``: for each scenario a
    model is trained on the runs of every OTHER scenario and tested on that one (R4.3). The rule
    baseline needs no training; it is scored on the same folds. Ambiguous alerts are not scored
    (``n_excluded``). ``pooled`` adds up the counts of all folds. A kind that cannot be
    evaluated (e.g. runs of only one scenario) gets an ``error`` instead of folds.
    """
    ordered = sorted(runs, key=lambda run: run.scenario)  # stable: folds in scenario order
    datasets = [triage_dataset(run) for run in ordered]
    held_out = list(dict.fromkeys(run.scenario for run in ordered))
    by_kind: dict[str, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []
    for kind in kinds:
        if kind == "baseline":
            baseline = RuleBaselineTriage(baseline_min_level)
            folds = [{"scenario": scenario, "threshold": baseline.threshold,
                      **evaluate_triage(baseline, [d for d in datasets if d[0] == scenario])}
                     for scenario in held_out]
            result: dict[str, Any] = {"kind": kind, "folds": folds,
                                      "pooled": evaluate_triage(baseline, datasets)}
        else:
            try:
                result = leave_one_scenario_out(datasets, kind)
            except ValueError as exc:  # fewer than two scenarios, or a fold without attacks
                result = {"kind": kind, "folds": [], "pooled": None, "error": str(exc)}
        by_kind[kind] = result
        for fold in result["folds"]:
            rows.append({"kind": kind, "held_out": fold["scenario"], "threshold": fold.get("threshold"),
                         **{key: fold[key] for key in _TRIAGE_KEYS}})
        if result["pooled"] is not None:
            rows.append({"kind": kind, "held_out": "pooled", "threshold": None,
                         **{key: result["pooled"][key] for key in _TRIAGE_KEYS}})
    return {"kinds": by_kind, "rows": rows}


# ------------------------------------------------------- choosing the analysis to judge


def attack_analysis(run: LoadedRun, events: Iterable[StreamEvent]) -> tuple[str | None, IncidentAnalysis | None]:
    """(incident id, analysis) that measures 3 and 5 judge.

    "The attack incident" is the incident whose final snapshot holds the most alerts labelled
    "attack" (ties: the earlier opened one, which is also the survivor of a merge). Its LAST
    analysis is judged: the most complete picture the analyst got. (None, None) if no incident
    holds an attack alert; (id, None) if that incident was never analysed.
    """
    events = sorted(events, key=lambda event: event.seq)
    final: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.type == "incident":
            final[event.data["id"]] = event.data
    best: tuple[int, str, str] | None = None
    for incident_id, data in final.items():
        hits = sum(1 for e in data.get("events", []) if _is_attack(run, e.get("alert_id")))
        key = (-hits, str(data.get("opened_at", "")), incident_id)
        if hits and (best is None or key < best):
            best = key
    if best is None:
        return None, None
    incident_id = best[2]
    analyses = [event.data for event in events
                if event.type == "analysis" and event.data.get("incident_id") == incident_id]
    return incident_id, (IncidentAnalysis.model_validate(analyses[-1]) if analyses else None)


def _is_attack(run: LoadedRun, alert_id: str | None) -> bool:
    label = run.label_of.get(alert_id or "")
    return label is not None and label.label == "attack"


# ------------------------------------------------------- measure 3: chain reconstruction


def chain_reconstruction(run: LoadedRun, analysis: IncidentAnalysis | None) -> dict[str, Any]:
    """Measure 3 - how much of the real attack chain the narrative recovered.

    Each narrative step's cited alerts are mapped through the labels to ground-truth steps.
      step_recall        recovered / expected steps
      detectable_recall  recovered / detectable steps (expected steps with >= 1 attack alert:
                         a step without any alert cannot be cited by any narrative)
      host_accuracy      share of recovered steps whose first citing narrative step names a host
                         the step ran on or reached (its host or a target host: a lateral
                         movement shows on both ends)
      order_tau          Kendall tau-b between the ground-truth order and the order in which the
                         narrative first cites each recovered step
      invented_steps     narrative steps that cite only benign-labelled alerts, or nothing valid
      dropped_claims     claims the verifier dropped (R6.2)
    """
    expected = expected_steps(run)
    position_of = {step.step_id: i for i, step in enumerate(expected)}  # ground-truth order
    step_of = {step.step_id: step for step in expected}
    detectable = {step.step_id for step in detectable_steps(run)}
    narrative = sorted(analysis.narrative, key=lambda s: s.step) if analysis is not None else []

    first_cited: dict[str, int] = {}  # step id -> narrative position of its first citation
    host_ok: dict[str, bool] = {}
    invented = 0
    for position, claim in enumerate(narrative):
        labels = [run.label_of[a] for a in claim.alert_ids if a in run.label_of]
        if not labels or all(label.label == "benign" for label in labels):
            invented += 1
            continue
        for label in labels:
            if label.label != "attack":
                continue
            for step_id in label.step_ids:
                if step_id in step_of and step_id not in first_cited:
                    first_cited[step_id] = position
                    step = step_of[step_id]
                    ends = {run.host_name(step.host), *(run.host_name(t) for t in step.target_hosts)}
                    host_ok[step_id] = run.host_name(claim.host or "") in ends

    recovered = sorted(first_cited, key=position_of.__getitem__)
    return {
        "engine": analysis.engine if analysis is not None else None,
        "narrative_steps": len(narrative),
        "expected_steps": len(expected),
        "detectable_steps": len(detectable),
        "recovered_steps": len(recovered),
        "step_recall": _ratio(len(recovered), len(expected)),
        "detectable_recall": _ratio(len(recovered), len(detectable)),  # recovered is a subset
        "host_accuracy": mean(host_ok.values()),
        "order_tau": kendall_tau([position_of[s] for s in recovered], [first_cited[s] for s in recovered]),
        "invented_steps": invented,
        "dropped_claims": len(analysis.dropped_claims) if analysis is not None else 0,
        "recovered": recovered,
        "missed_detectable": sorted(detectable - set(recovered), key=position_of.__getitem__),
    }


# --------------------------------------------------------------- measure 4: time to detect


def time_to_detect(run: LoadedRun, events: Iterable[StreamEvent]) -> dict[str, Any]:
    """Measure 4 - seconds from the first attack step (the foothold in lab runs) to

      to_first_alert_s  the first alert labelled "attack" (Wazuh's own delay, for context)
      to_incident_s     the first "incident" event that holds an attack-labelled alert
      to_proposal_s     the first moment such an incident has a containment proposal (not
                        refused) waiting for the analyst: the later of "the incident holds an
                        attack alert" and "a proposal was made for it"

    A proposal made while the incident still looked benign counts from the moment an attack
    alert joins it: the approval gate never asks twice about the same host, so no second
    "proposal" event follows. For the same reason an analysis can hand an incident the pending
    proposal of another incident (same host): its "analysis" event carries that proposal.

    Event times are the recorded ones: offline processing stamps events with the simulated
    alert-time clock, so an analysis takes no time there and the LLM latency (measure 8) is
    not included. Offline nobody approves or rejects anything. None = never happened.
    """
    expected = expected_steps(run)
    result: dict[str, Any] = {"first_step_ts": None, "to_first_alert_s": None,
                              "to_incident_s": None, "to_proposal_s": None}
    if not expected:
        return result
    start = min(_utc(step.ts_start) for step in expected)
    first_alert = min((alert.ts for alert in run.alerts if _is_attack(run, alert.id)), default=None)
    attack_since: dict[str, datetime] = {}  # incident id -> first time it held an attack alert
    proposed_since: dict[str, datetime] = {}  # incident id -> first proposal (not refused) for it
    for event in sorted(events, key=lambda e: e.seq):
        data = event.data
        if event.type == "incident":
            if any(_is_attack(run, e.get("alert_id")) for e in data.get("events", [])):
                attack_since.setdefault(data["id"], event.ts)
        elif event.type == "proposal" and data.get("status") != "refused":
            proposed_since.setdefault(data.get("incident_id"), event.ts)
        elif event.type == "analysis" and (data.get("proposal") or {}).get("status") not in (None, "refused"):
            proposed_since.setdefault(data.get("incident_id"), event.ts)
    incident_ts = min(attack_since.values(), default=None)
    proposal_ts = min((max(attack_since[incident_id], ts) for incident_id, ts in proposed_since.items()
                       if incident_id in attack_since), default=None)
    result.update(first_step_ts=start.isoformat().replace("+00:00", "Z"),
                  to_first_alert_s=_seconds(first_alert, start),
                  to_incident_s=_seconds(incident_ts, start),
                  to_proposal_s=_seconds(proposal_ts, start))
    return result


# ---------------------------------------------------------------- measure 5: report rubric

#: Rubric items a person scores against the reference report (not computable).
HUMAN_ITEMS = ("impact", "recommendations")


def report_rubric(run: LoadedRun, analysis: IncidentAnalysis | None, reference: Mapping[str, Any]) -> dict[str, Any]:
    """Measure 5 - the automatic items of the report rubric, against the reference report.

    ``reference`` is ``reference.parse_reference_report`` output (entry_host, hosts,
    techniques, steps), written from ground truth and possibly corrected by hand.
      entry_point_correct  the report's entry point host == the reference's
      hosts_jaccard        |named & reference| / |named | reference| over host names
      technique_precision  share of the ATT&CK ids the analysis names that the reference has
      technique_recall     share of the reference's ids that the analysis names
                           (an id matches itself and its parent / sub-techniques)
      order_tau            "tag order": Kendall tau-b between the reference step order and the order
                           in which the narrative first tags each (host, technique) pair. It moves
                           with where a model attaches ATT&CK tags (several per step, a lateral
                           movement tagged on its target), not only with the chronology, so it is
                           not used to compare models (decisions log F9)
    ``impact`` and ``recommendations`` are scored by a human against the reference report's last
    two sections, so they are always None here. A missing analysis scores 0 / False.
    """
    entry = _entry_host(run, analysis)
    named_hosts = _named_hosts(run, analysis)
    named_techniques = _named_techniques(analysis)
    ref_hosts = set(reference.get("hosts", []))
    ref_techniques = set(reference.get("techniques", []))
    both = named_hosts | ref_hosts
    result: dict[str, Any] = {
        "engine": analysis.engine if analysis is not None else None,
        "entry_point": entry,
        "entry_point_correct": entry is not None and entry == reference.get("entry_host"),
        "hosts_jaccard": _ratio(len(named_hosts & ref_hosts), len(both)),
        "technique_precision": _ratio(sum(any(techniques_match(t, r) for r in ref_techniques)
                                          for t in named_techniques), len(named_techniques)),
        "technique_recall": _ratio(sum(any(techniques_match(t, r) for t in named_techniques)
                                       for r in ref_techniques), len(ref_techniques)),
        "order_tau": _report_order_tau(run, analysis, reference.get("steps", [])),
    }
    result.update({item: None for item in HUMAN_ITEMS})
    return result


def _claims(analysis: IncidentAnalysis) -> list:
    return [claim for section in analysis.report.sections for claim in section.claims]


def _cited_hosts(run: LoadedRun, alert_ids: Iterable[str]) -> list[str]:
    """Hosts of the cited alerts, earliest alert first."""
    alerts = sorted((run.alert_of[a] for a in alert_ids if a in run.alert_of), key=lambda a: a.ts)
    return list(dict.fromkeys(alert.host for alert in alerts))


def _entry_host(run: LoadedRun, analysis: IncidentAnalysis | None) -> str | None:
    """The report's "Entry point" section (its first claim's host, else the host of its earliest
    cited alert); without that section, the host of the first narrative step."""
    if analysis is None:
        return None
    for section in analysis.report.sections:
        if "entry" in section.title.lower():
            for claim in section.claims:
                host = claim.host or next(iter(_cited_hosts(run, claim.alert_ids)), None)
                if host:
                    return run.host_name(host)
    narrative = sorted(analysis.narrative, key=lambda s: s.step)
    return run.host_name(narrative[0].host) if narrative and narrative[0].host else None


def _named_hosts(run: LoadedRun, analysis: IncidentAnalysis | None) -> set[str]:
    """Hosts the analysis puts in the chain or the report: narrative step hosts, and each report
    claim's host (an LLM claim has none: then the hosts of the alerts it cites)."""
    if analysis is None:
        return set()
    hosts = {step.host for step in analysis.narrative if step.host}
    for claim in _claims(analysis):
        hosts |= {claim.host} if claim.host else set(_cited_hosts(run, claim.alert_ids))
    return {run.host_name(host) for host in hosts}


def _named_techniques(analysis: IncidentAnalysis | None) -> set[str]:
    """ATT&CK ids in the narrative and the report's claims."""
    if analysis is None:
        return set()
    claims = [*analysis.narrative, *_claims(analysis)]
    return {technique for claim in claims for technique in claim.technique_ids}


def _report_order_tau(run: LoadedRun, analysis: IncidentAnalysis | None, steps: Sequence[Mapping[str, str]]) -> float | None:
    """Kendall tau-b over the (host, base technique) pairs that both the reference steps and the
    narrative contain, each at the position where it first appears."""
    if analysis is None:
        return None
    reference_first: dict[tuple[str, str], int] = {}
    for position, step in enumerate(steps):
        reference_first.setdefault((step["host"], base_technique(step["technique_id"])), position)
    narrative_first: dict[tuple[str, str], int] = {}
    for position, claim in enumerate(sorted(analysis.narrative, key=lambda s: s.step)):
        for technique in claim.technique_ids:
            narrative_first.setdefault((run.host_name(claim.host or ""), base_technique(technique)), position)
    common = [key for key in reference_first if key in narrative_first]
    return kendall_tau([reference_first[k] for k in common], [narrative_first[k] for k in common])


# ------------------------------------------- measure 6: measures 1 and 2 for one set-up


def setup_detection(run: LoadedRun, events: Iterable[StreamEvent]) -> dict[str, Any]:
    """Measures 1 and 2 for one set-up of the ablation (measure 6), read from its event stream.

    An alert counts as flagged when it is part of an incident the set-up raised: in the
    pipeline every alert triage kept (each one joins an incident); in LLM-only every alert sent
    to the model, if the model found an attack (its one pseudo-incident). Then, as measures 1
    and 2 do for the whole evaluation:
      coverage              share of expected steps with at least one flagged attack alert
      precision, recall, f1 flagged vs the labels, attack = positive class, ambiguous alerts
                            not scored, 0.0 where undefined (as triage.evaluate_triage)
    """
    flagged = {e.get("alert_id") for event in events if event.type == "incident"
               for e in event.data.get("events", [])}
    found = attack_alerts(run)
    expected = expected_steps(run)
    detected = sum(1 for step in expected if flagged.intersection(found.get(step.step_id, ())))
    tp = sum(1 for label in run.labels if label.label == "attack" and label.alert_id in flagged)
    fp = sum(1 for label in run.labels if label.label == "benign" and label.alert_id in flagged)
    fn = sum(1 for label in run.labels if label.label == "attack" and label.alert_id not in flagged)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "flagged_alerts": len(flagged),
        "steps_detected": detected,
        "coverage": _ratio(detected, len(expected)),
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
    }


# ------------------------------------------------------------------------ measure 8: cost


def cost(llm_calls: Sequence[LLMCall], incidents: int) -> dict[str, Any]:
    """Measure 8 - LLM calls, tokens, US$ and latency (``incidents`` = incidents analysed).

    Tokens and cost count every call (a failed call can still be billed); latency is over the
    successful calls only, because a failed call gives the analyst no LLM answer (the template
    fallback is shown instead). Latency p95 is the nearest-rank 95th percentile.
    """
    succeeded = [call for call in llm_calls if call.ok]
    total = sum(call.cost_usd for call in llm_calls)
    return {
        "calls": len(llm_calls),
        "calls_failed": len(llm_calls) - len(succeeded),
        "input_tokens": sum(call.input_tokens for call in llm_calls),
        "output_tokens": sum(call.output_tokens for call in llm_calls),
        "cost_usd": round(total, 6),
        "incidents": incidents,
        "cost_per_incident_usd": _ratio(total, incidents),
        "latency_mean_s": mean(call.latency_s for call in succeeded),
        "latency_p95_s": percentile((call.latency_s for call in succeeded), 95),
    }
