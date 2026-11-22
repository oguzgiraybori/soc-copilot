"""Evaluation measures 1-5 and 8 (soc_copilot.eval.measures) on small hand-checked runs.

The story used by most tests (times in seconds after T0; every number below is worked out by
hand in the test that uses it):

    s0  t=0   web-01            T1105      foothold                  alert a0 (attack)
    s1  t=10  web-01            T1033                                alert a1 (attack)
    s2  t=20  web-01 -> db-01   T1021.004  lateral movement          a2 on web-01, a3 on db-01 (attack)
    s3  t=30  db-01             T1005                                a5 (attack), a6 (ambiguous)
    s4  t=40  db-01             T1070.003  no alert at all           -> expected, not detectable
    s5  t=50  db-01             T1552.003  outcome "failed"          a8 (attack) -> not expected
    s6  t=60  web-01            T1021.004  Caldera cleanup           a7 (attack) -> not expected
    a4  t=25  ws-01             benign noise
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc_copilot.eval.datasets import LoadedRun, detectable_steps, expected_steps
from soc_copilot.eval.measures import (
    attack_analysis,
    chain_reconstruction,
    cost,
    coverage,
    kendall_tau,
    peak_memory_mb,
    percentile,
    report_rubric,
    techniques_match,
    time_to_detect,
    triage_quality,
)
from soc_copilot.labeling import label_alerts
from soc_copilot.models import (
    Alert,
    AlertLabel,
    Claim,
    GroundTruthStep,
    IncidentAnalysis,
    IncidentReport,
    LLMCall,
    NarrativeStep,
    ReportSection,
    RunMeta,
    StreamEvent,
)
from soc_copilot.reasoning import load_attack_techniques
from soc_copilot.runs import RunDir
from soc_copilot.synth import make_synthetic_run

T0 = datetime(2026, 11, 22, 10, 0, tzinfo=timezone.utc)
HOSTS = {"web-01": "10.10.0.11", "db-01": "10.10.0.12", "ws-01": "10.10.0.13", "sink-01": "10.10.0.99"}


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def alert(alert_id: str, t: float, host: str) -> Alert:
    return Alert(id=alert_id, ts=at(t), host=host, rule_id="100200", rule_level=5, rule_description="command")


def step(step_id: str, order: int, t: float, host: str, technique: str, *, targets=(), outcome="success",
         tactic="discovery") -> GroundTruthStep:
    return GroundTruthStep(step_id=step_id, order=order, ts_start=at(t), ts_end=at(t + 1), host=host,
                           target_hosts=list(targets), technique_id=technique, tactic=tactic, outcome=outcome,
                           ability_name=f"ability {step_id}")


def label(alert_id: str, kind: str, *step_ids: str) -> AlertLabel:
    return AlertLabel(alert_id=alert_id, label=kind, step_ids=list(step_ids))


def loaded(steps, alerts, labels, *, run_id="run-a", scenario="s-test", settings=None) -> LoadedRun:
    meta = RunMeta(run_id=run_id, scenario=scenario, started_at=T0, hosts=HOSTS, settings=settings or {})
    return LoadedRun(run=RunDir(Path(run_id)), meta=meta, alerts=sorted(alerts, key=lambda a: a.ts),
                     steps=steps, benign=[], labels=labels)


@pytest.fixture
def story() -> LoadedRun:
    steps = [
        step("s0", 0, 0, "web-01", "T1105", tactic="command-and-control"),
        step("s1", 1, 10, "web-01", "T1033"),
        step("s2", 2, 20, "web-01", "T1021.004", targets=["db-01"], tactic="lateral-movement"),
        step("s3", 3, 30, "db-01", "T1005", tactic="collection"),
        step("s4", 4, 40, "db-01", "T1070.003", tactic="defense-evasion"),
        step("s5", 5, 50, "db-01", "T1552.003", outcome="failed", tactic="credential-access"),
        step("s6", 6, 60, "web-01", "T1021.004", tactic="cleanup"),
    ]
    alerts = [alert("a0", 0.5, "web-01"), alert("a1", 10.5, "web-01"), alert("a2", 20.5, "web-01"),
              alert("a3", 21, "db-01"), alert("a4", 25, "ws-01"), alert("a5", 30.5, "db-01"),
              alert("a6", 31, "db-01"), alert("a8", 51, "db-01"), alert("a7", 60.5, "web-01")]
    labels = [label("a0", "attack", "s0"), label("a1", "attack", "s1"), label("a2", "attack", "s2"),
              label("a3", "attack", "s2"), label("a4", "benign"), label("a5", "attack", "s3"),
              label("a6", "ambiguous", "s3"), label("a8", "attack", "s5"), label("a7", "attack", "s6")]
    return loaded(steps, alerts, labels)


def narrative_step(n: int, host: str, alert_ids, techniques=()) -> NarrativeStep:
    return NarrativeStep(step=n, text=f"step {n}", alert_ids=list(alert_ids), technique_ids=list(techniques),
                         host=host, verified=True)


def make_analysis(narrative, sections=(), dropped=(), incident_id="INC-0002", version=1,
                  engine="template") -> IncidentAnalysis:
    return IncidentAnalysis(
        incident_id=incident_id, incident_version=version, created_at=T0, engine=engine,
        narrative=list(narrative),
        report=IncidentReport(title="t", severity="high", sections=list(sections)),
        dropped_claims=list(dropped),
    )


def event(seq: int, t: float, kind: str, data: dict) -> StreamEvent:
    return StreamEvent(seq=seq, ts=at(t), type=kind, data=data)


def incident_event(seq: int, t: float, incident_id: str, alert_ids, opened: float = 0) -> StreamEvent:
    return event(seq, t, "incident", {"id": incident_id, "opened_at": at(opened).isoformat(),
                                      "events": [{"alert_id": a} for a in alert_ids]})


def proposal_event(seq: int, t: float, incident_id: str, status: str = "pending") -> StreamEvent:
    return event(seq, t, "proposal", {"id": f"PRP-{seq}", "incident_id": incident_id, "status": status})


# ------------------------------------------------------------------------- the datasets


def test_expected_steps_leave_out_failed_and_cleanup_steps(story):
    assert [s.step_id for s in expected_steps(story)] == ["s0", "s1", "s2", "s3", "s4"]
    assert [s.step_id for s in detectable_steps(story)] == ["s0", "s1", "s2", "s3"]  # s4 has no alert


# ------------------------------------------------------------------------- measure 1


def test_coverage_counts_executed_and_detected_steps_per_technique(story):
    result = coverage([story], load_attack_techniques())
    rows = {row["technique_id"]: row for row in result["rows"]}
    assert list(rows) == ["T1005", "T1021.004", "T1033", "T1070.003", "T1105"]  # sorted; no T1552.003
    assert rows["T1021.004"] == {"technique_id": "T1021.004", "name": "Remote Services: SSH",
                                 "executed": 1, "detected": 1, "detection_rate": 1.0}  # cleanup s6 not counted
    assert (rows["T1070.003"]["executed"], rows["T1070.003"]["detected"]) == (1, 0)
    assert rows["T1070.003"]["name"] == "Indicator Removal: Clear Command History"
    assert result["totals"] == {"steps_executed": 5, "steps_detected": 4, "step_detection_rate": 0.8,
                                "techniques_executed": 5, "techniques_detected": 4, "technique_coverage": 0.8}


def test_coverage_needs_an_attack_label_not_just_an_alert(story):
    # a1 (the only alert of s1) becomes ambiguous: s1 is no longer detected.
    labels = [label("a1", "ambiguous", "s1") if lab.alert_id == "a1" else lab for lab in story.labels]
    rows = {row["technique_id"]: row for row in coverage([replace(story, labels=labels)], {})["rows"]}
    assert rows["T1033"]["detected"] == 0
    assert rows["T1033"]["name"] == ""  # no technique list given, no name in the step


# ------------------------------------------------------------------------- measure 2


def _synthetic(seed: int, scenario: str) -> LoadedRun:
    meta, alerts, steps, benign = make_synthetic_run(seed, scenario=scenario)
    alerts = sorted(alerts, key=lambda a: a.ts)
    return LoadedRun(run=RunDir(Path(meta.run_id)), meta=meta, alerts=alerts, steps=steps, benign=benign,
                     labels=label_alerts(alerts, steps, benign, meta.hosts))


def test_triage_quality_tests_each_fold_on_its_held_out_scenario_only():
    runs = [_synthetic(1, "syn-b"), _synthetic(2, "syn-a"), _synthetic(3, "syn-b")]
    result = triage_quality(runs, kinds=("logreg", "baseline"))

    for kind in ("logreg", "baseline"):
        folds = result["kinds"][kind]["folds"]
        assert [fold["scenario"] for fold in folds] == ["syn-a", "syn-b"]  # sorted scenario order
        for fold in folds:
            held_out = [run for run in runs if run.scenario == fold["scenario"]]
            # Scored + left out (ambiguous) = exactly the alerts of the held-out runs.
            assert fold["n_test"] + fold["n_excluded"] == sum(len(run.alerts) for run in held_out)
            assert fold["n_attack"] == sum(1 for run in held_out for lab in run.labels if lab.label == "attack")
        pooled = result["kinds"][kind]["pooled"]
        assert pooled["n_test"] == sum(fold["n_test"] for fold in folds)
        assert pooled["tp"] == sum(fold["tp"] for fold in folds)

    assert [(row["kind"], row["held_out"]) for row in result["rows"]] == [
        ("logreg", "syn-a"), ("logreg", "syn-b"), ("logreg", "pooled"),
        ("baseline", "syn-a"), ("baseline", "syn-b"), ("baseline", "pooled")]
    assert result["kinds"]["logreg"]["folds"][0]["recall"] > 0.5  # it learned something


def test_triage_quality_reports_an_error_with_a_single_scenario():
    result = triage_quality([_synthetic(1, "only")], kinds=("logreg", "baseline"))
    assert "at least two scenarios" in result["kinds"]["logreg"]["error"]
    assert [row["kind"] for row in result["rows"]] == ["baseline", "baseline"]  # its fold + pooled


# ------------------------------------------------------------------------- measure 3


def test_chain_reconstruction_on_a_hand_checked_narrative(story):
    analysis = make_analysis(
        [
            narrative_step(1, "web-01", ["a0"]),          # s0 at position 0, right host
            narrative_step(2, "db-01", ["a3"]),           # s2 at 1: db-01 is s2's target host -> right
            narrative_step(3, "web-01", ["a1"]),          # s1 at 2
            narrative_step(4, "ws-01", ["a4"]),           # only a benign alert -> invented
            narrative_step(5, "web-01", ["no-such-id"]),  # nothing valid -> invented
            narrative_step(6, "ws-01", ["a5", "a4"]),     # s3 at 5, wrong host (ws-01)
            narrative_step(7, "db-01", ["a6"]),           # ambiguous only: not invented, recovers nothing
        ],
        dropped=[Claim(text="cites nothing")],
    )
    result = chain_reconstruction(story, analysis)

    assert result["recovered"] == ["s0", "s1", "s2", "s3"]  # ground-truth order
    assert (result["expected_steps"], result["detectable_steps"], result["recovered_steps"]) == (5, 4, 4)
    assert result["step_recall"] == pytest.approx(4 / 5)
    assert result["detectable_recall"] == pytest.approx(1.0)
    assert result["host_accuracy"] == pytest.approx(3 / 4)
    # truth order 0,1,2,3 vs first citation 0,2,1,5: one discordant pair (s1, s2) of six.
    assert result["order_tau"] == pytest.approx((5 - 1) / 6)
    assert result["invented_steps"] == 2
    assert result["narrative_steps"] == 7
    assert result["dropped_claims"] == 1
    assert result["missed_detectable"] == []


def test_chain_reconstruction_without_an_analysis(story):
    result = chain_reconstruction(story, None)
    assert result["step_recall"] == 0.0 and result["detectable_recall"] == 0.0
    assert result["host_accuracy"] is None and result["order_tau"] is None
    assert result["missed_detectable"] == ["s0", "s1", "s2", "s3"]


def test_attack_analysis_picks_the_incident_with_most_attack_alerts_and_its_last_analysis(story):
    first = make_analysis([narrative_step(1, "web-01", ["a0"])], incident_id="INC-0002", version=1)
    last = make_analysis([narrative_step(1, "web-01", ["a2"])], incident_id="INC-0002", version=2)
    other = make_analysis([narrative_step(1, "web-01", ["a1"])], incident_id="INC-0001", version=3)
    events = [
        incident_event(1, 10, "INC-0001", ["a1", "a4"]),             # 1 attack alert
        incident_event(2, 21, "INC-0002", ["a0", "a2", "a3"], opened=1),  # 3 attack alerts
        event(3, 22, "analysis", first.model_dump(mode="json")),
        event(4, 23, "analysis", other.model_dump(mode="json")),
        event(5, 24, "analysis", last.model_dump(mode="json")),
    ]
    incident_id, analysis = attack_analysis(story, events)
    assert incident_id == "INC-0002"
    assert analysis.incident_version == 2

    assert attack_analysis(story, events[:2]) == ("INC-0002", None)  # never analysed
    assert attack_analysis(story, [incident_event(1, 5, "INC-0009", ["a4"])]) == (None, None)


# ------------------------------------------------------------------------- measure 4


def test_time_to_detect_from_the_first_step_to_incident_and_proposal(story):
    events = [
        incident_event(1, 5, "INC-0001", ["a4"]),         # benign only: not the attack
        proposal_event(2, 6, "INC-0001"),                 # proposal for a benign incident: ignored
        incident_event(3, 10.5, "INC-0002", ["a1"]),      # first incident with an attack alert
        proposal_event(4, 12, "INC-0002", "refused"),     # refused by the gate: ignored
        proposal_event(5, 20, "INC-0002"),                # first real containment proposal
        proposal_event(6, 30, "INC-0002"),
    ]
    result = time_to_detect(story, events)
    assert result["first_step_ts"] == "2026-11-22T10:00:00Z"
    assert result["to_first_alert_s"] == 0.5
    assert result["to_incident_s"] == 10.5
    assert result["to_proposal_s"] == 20.0

    never = time_to_detect(story, events[:2])
    assert (never["to_incident_s"], never["to_proposal_s"]) == (None, None)


# ------------------------------------------------------------------------- measure 5

REFERENCE = {
    "entry_host": "web-01",
    "hosts": ["web-01", "db-01"],
    "techniques": ["T1105", "T1033", "T1021.004", "T1005"],
    "steps": [{"host": "web-01", "technique_id": "T1105"}, {"host": "web-01", "technique_id": "T1033"},
              {"host": "web-01", "technique_id": "T1021.004"}, {"host": "db-01", "technique_id": "T1005"}],
}


def test_report_rubric_on_a_hand_checked_report(story):
    analysis = make_analysis(
        [narrative_step(1, "web-01", ["a1"], ["T1033"]),
         narrative_step(2, "db-01", ["a3"], ["T1021"]),
         narrative_step(3, "web-01", ["a0"], ["T1105"]),
         narrative_step(4, "db-01", ["a5"], ["T1005", "T1083"])],
        sections=[
            # An LLM claim has no host: the entry point is the host of its earliest cited alert.
            ReportSection(title="Entry point", claims=[Claim(text="It started on web-01.", alert_ids=["a1"])]),
            ReportSection(title="Affected hosts", claims=[Claim(text="ws-01 too", alert_ids=["a4"], host="ws-01")]),
        ],
    )
    result = report_rubric(story, analysis, REFERENCE)
    assert result["entry_point"] == "web-01" and result["entry_point_correct"] is True
    assert result["hosts_jaccard"] == pytest.approx(2 / 3)  # {web, db, ws} vs {web, db}
    assert result["technique_precision"] == pytest.approx(4 / 5)  # T1083 is not in the reference
    assert result["technique_recall"] == pytest.approx(1.0)  # T1021 counts for T1021.004
    # Shared (host, technique) pairs: web-01/T1105 (ref 0, narrative 2), web-01/T1033 (1, 0),
    # db-01/T1005 (3, 3): one discordant pair of three.
    assert result["order_tau"] == pytest.approx(1 / 3)
    assert result["impact"] is None and result["recommendations"] is None  # scored by a human


def test_report_rubric_without_an_analysis_scores_nothing(story):
    result = report_rubric(story, None, REFERENCE)
    assert result["entry_point_correct"] is False
    assert result["hosts_jaccard"] == 0.0 and result["technique_recall"] == 0.0
    assert result["technique_precision"] is None and result["order_tau"] is None


def test_technique_match_rule():
    assert techniques_match("T1021", "T1021.004") and techniques_match("T1059.004", "T1059")
    assert techniques_match("T1033", "T1033")
    assert not techniques_match("T1552.003", "T1552.004")
    assert not techniques_match("T1021", "T1033")


# ------------------------------------------------------------------------- measure 8


def call(ok=True, tokens=(0, 0), cost_usd=0.0, latency=0.0) -> LLMCall:
    return LLMCall(id="c", ts=T0, provider="mock", model="m", purpose="incident_analysis", ok=ok,
                   input_tokens=tokens[0], output_tokens=tokens[1], cost_usd=cost_usd, latency_s=latency)


def test_cost_per_incident_and_latency():
    calls = [call(tokens=(100, 50), cost_usd=0.01, latency=1.0),
             call(tokens=(200, 100), cost_usd=0.02, latency=3.0),
             call(ok=False, latency=0.1)]
    result = cost(calls, incidents=2)
    assert result["calls"] == 3 and result["calls_failed"] == 1
    assert (result["input_tokens"], result["output_tokens"]) == (300, 150)
    assert result["cost_usd"] == pytest.approx(0.03)
    assert result["cost_per_incident_usd"] == pytest.approx(0.015)
    assert result["latency_mean_s"] == pytest.approx(2.0)  # successful calls only
    assert result["latency_p95_s"] == 3.0

    empty = cost([], incidents=0)
    assert empty["cost_per_incident_usd"] is None and empty["latency_mean_s"] is None


def test_percentile_is_nearest_rank():
    assert percentile(range(1, 21), 95) == 19
    assert percentile([5.0], 95) == 5.0
    assert percentile([], 95) is None


def test_peak_memory_from_the_lab_runner():
    def meta(settings):
        return RunMeta(run_id="r", scenario="s", started_at=T0, settings=settings)

    assert peak_memory_mb(meta({"peak_memory_mb": {"total": 5123.4, "per_container": {}}})) == 5123.4
    assert peak_memory_mb(meta({"peak_memory_mb": 800})) == 800.0
    assert peak_memory_mb(meta({})) is None


# ------------------------------------------------------------------------- Kendall tau


def test_kendall_tau_b():
    assert kendall_tau([1, 2, 3], [10, 20, 30]) == pytest.approx(1.0)
    assert kendall_tau([1, 2, 3], [3, 2, 1]) == pytest.approx(-1.0)
    # One pair tied in y: 5 concordant pairs, tau-b = 5 / sqrt(5 * 6).
    assert kendall_tau([1, 2, 3, 4], [1, 1, 2, 3]) == pytest.approx(5 / 30 ** 0.5)
    assert kendall_tau([1], [1]) is None
    assert kendall_tau([1, 2, 3], [7, 7, 7]) is None  # one ranking ties everything


def test_kendall_tau_b_agrees_with_scipy():
    stats = pytest.importorskip("scipy.stats")
    x, y = [0, 1, 2, 3, 4, 5, 6], [0, 2, 1, 2, 5, 4, 4]
    assert kendall_tau(x, y) == pytest.approx(stats.kendalltau(x, y)[0])  # scipy's default is tau-b
