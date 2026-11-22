"""Measure 6 (eval.ablation): the same run through LLM-only, no-LLM and full. Offline only:
TemplateReasoner and MockProvider(echo_analysis) - never a network call or a paid API."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from soc_copilot.eval.ablation import (
    SETUPS,
    ablation_rows,
    copy_run,
    final_analyses,
    main_analysis,
    run_ablation,
    run_labels,
    scenario_steps,
)
from soc_copilot.labeling import label_alerts
from soc_copilot.models import GroundTruthStep, IncidentAnalysis, IncidentReport
from soc_copilot.reasoning import MockProvider, echo_analysis
from soc_copilot.runs import RunDir
from soc_copilot.synth import make_synthetic_run, save_synthetic_run
from soc_copilot.triage import train

T0 = datetime(2026, 11, 22, 10, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def triage_model():
    """A triage model trained on other seeds than the runs evaluated below (held-out runs)."""
    datasets = []
    for seed in range(20, 23):
        meta, alerts, steps, benign = make_synthetic_run(seed, noise=0.5)
        datasets.append((meta.scenario, alerts, label_alerts(alerts, steps, benign, meta.hosts)))
    return train(datasets, "logreg", version="test-model")


def test_ablation_returns_the_three_setups(tmp_path, triage_model):
    run = save_synthetic_run(tmp_path / "runs", 3, noise=0.5)
    results = run_ablation(run, triage_model, out_root=tmp_path / "ablation")  # no provider: the mock

    assert list(results) == list(SETUPS) == ["llm-only", "no-llm", "full"]
    for setup, result in results.items():
        assert result.setup == setup and result.run_id == run.run_id
        assert result.out_dir == tmp_path / "ablation" / setup / run.run_id
        assert result.analysis is not None and result.analysis.narrative and result.events
        saved = json.loads((result.out_dir / "analysis.json").read_text(encoding="utf-8"))
        assert saved == result.analysis.model_dump(mode="json")
    assert results["no-llm"].engine == "template"
    assert results["full"].engine == "llm:mock/mock"  # the mock answered: no template fallback
    assert results["llm-only"].engine == "llm-only:mock/mock"
    # The main analysis is about the attack: it cites attack alerts of the synthetic truth.
    attack = set(run.meta.settings["attack_alert_ids"])
    for result in results.values():
        assert attack & {alert_id for step in result.analysis.narrative for alert_id in step.alert_ids}
    # The original run is never touched; each set-up has its own complete copy.
    assert not (run.path / "copilot" / "events.jsonl").exists()
    assert all(len(r.out_dir.joinpath("alerts.jsonl").read_text(encoding="utf-8").splitlines())
               == len(run.read_alerts()) for r in results.values())

    rows = ablation_rows(results)
    assert [row["setup"] for row in rows] == list(SETUPS)
    by_setup = {row["setup"]: row for row in rows}
    assert by_setup["no-llm"]["llm_calls"] == 0 and by_setup["llm-only"]["llm_calls"] == 1
    assert by_setup["full"]["llm_calls"] == by_setup["full"]["analyses"]


def test_no_llm_and_full_explain_the_same_incidents(tmp_path, triage_model):
    run = save_synthetic_run(tmp_path / "runs", 4, noise=0.5)
    results = run_ablation(run, triage_model, setups=("no-llm", "full"), out_root=tmp_path / "ablation")
    assert list(results) == ["no-llm", "full"]
    no_llm, full = results["no-llm"], results["full"]
    # Same Layer 1 (triage + correlation) and the same analysis schedule: only Layer 2 differs.
    assert no_llm.kept_alert_ids == full.kept_alert_ids
    assert [(a.incident_id, a.incident_version) for a in no_llm.analyses] == \
        [(a.incident_id, a.incident_version) for a in full.analyses]
    assert no_llm.analysis.incident_id == full.analysis.incident_id
    assert no_llm.llm_calls == [] and len(full.llm_calls) == len(full.analyses)
    assert {call.purpose for call in full.llm_calls} == {"incident_analysis"}
    # The event streams are the pipeline's own recordings (time to detect reads them).
    for result in (no_llm, full):
        assert result.events == RunDir.open(result.out_dir).read_events()
        assert [e.seq for e in result.events] == list(range(1, len(result.events) + 1))


def test_llm_only_is_one_call_on_the_untriaged_alerts_at_the_end(tmp_path):
    run = save_synthetic_run(tmp_path / "runs", 5, noise=0.5)
    provider = MockProvider(echo_analysis)
    result = run_ablation(run, None, setups=("llm-only",), provider=provider, out_root=tmp_path / "ablation")["llm-only"]

    alerts = sorted(run.read_alerts(), key=lambda alert: alert.ts)
    end = alerts[-1].ts
    assert len(provider.requests) == 1 and provider.requests[0]["purpose"] == "ablation_llm_only"
    assert result.kept_alert_ids == [alert.id for alert in alerts]  # every alert, untriaged (< 300)
    assert [call.purpose for call in result.llm_calls] == ["ablation_llm_only"]
    assert result.out_dir.joinpath("copilot", "llm_calls.jsonl").is_file()
    # One analysis, stamped with the end of the alert stream, as its own small event stream.
    assert result.analyses == [result.analysis] and result.analysis.created_at == end
    assert [e.type for e in result.events] == ["status", "incident", "analysis", "spend"]
    assert all(e.ts == end for e in result.events)
    assert result.events[1].data["id"] == "LLM-ONLY" and len(result.events[1].data["events"]) == len(alerts)

    capped = run_ablation(run, None, setups=("llm-only",), out_root=tmp_path / "capped", max_alerts=10)["llm-only"]
    assert capped.kept_alert_ids == [alert.id for alert in alerts[-10:]]  # the most recent ones


def test_llm_only_without_an_attack_raises_no_incident(tmp_path):
    """If the model finds nothing (empty narrative), LLM-only raises no incident (time to detect: never)."""
    run = save_synthetic_run(tmp_path / "runs", 6, noise=0.5)
    nothing = {"narrative": [], "report": {"title": "No attack", "severity": "low", "sections": [],
                                           "recommendations": []},
               "proposal": {"action": "none", "target": "", "rationale": "", "citations": []}}
    result = run_ablation(run, None, setups=("llm-only",), provider=MockProvider(nothing),
                          out_root=tmp_path / "ablation")["llm-only"]
    assert [e.type for e in result.events] == ["status", "analysis", "spend"]
    assert result.analysis.narrative == [] and result.analysis.proposal is None


def test_running_again_replaces_the_outputs(tmp_path):
    run = save_synthetic_run(tmp_path / "runs", 7, noise=0.5)
    first = run_ablation(run, None, out_root=tmp_path / "ablation")
    again = run_ablation(run, None, out_root=tmp_path / "ablation")
    for setup in SETUPS:  # replaced, not appended (R10.2: one command regenerates everything)
        assert [e.type for e in again[setup].events] == [e.type for e in first[setup].events]
        assert len(again[setup].llm_calls) == len(first[setup].llm_calls)


def test_unknown_setup_is_refused(tmp_path):
    run = save_synthetic_run(tmp_path, 8, noise=0.5)
    with pytest.raises(ValueError, match="gpt-only"):
        run_ablation(run, None, setups=("llm-only", "gpt-only"), out_root=tmp_path / "out")
    with pytest.raises(ValueError):
        copy_run(run, run.path)  # a working copy never overwrites the run itself


# --------------------------------------------------------------------------- helpers


def analysis(incident_id: str, version: int) -> IncidentAnalysis:
    return IncidentAnalysis(incident_id=incident_id, incident_version=version, created_at=T0, engine="template",
                            narrative=[], report=IncidentReport(title="t", severity="low", sections=[]))


def test_final_and_main_analysis():
    analyses = [analysis("INC-0002", 1), analysis("INC-0001", 1), analysis("INC-0001", 2), analysis("INC-0003", 4)]
    finals = final_analyses(analyses, {"INC-0003": "INC-0001"}.get)  # INC-0003 was merged into INC-0001
    assert [(a.incident_id, a.incident_version) for a in finals] == [("INC-0001", 2), ("INC-0002", 1)]

    members = {"INC-0001": ["a1", "b1"], "INC-0002": ["a3", "a4", "b2", "b3"]}
    assert main_analysis(finals, members, {"a1", "a3", "a4"}).incident_id == "INC-0002"  # more attack alerts
    assert main_analysis(finals, members, {"a1", "a3"}).incident_id == "INC-0001"  # tie: opened first
    assert main_analysis([], members, {"a1"}) is None


def test_scenario_steps_leave_out_the_cleanup():
    steps = [GroundTruthStep(step_id="s0", order=0, ts_start=T0, host="web-01", tactic="command-and-control"),
             GroundTruthStep(step_id="s1", order=1, ts_start=T0, host="web-01", tactic="discovery"),
             GroundTruthStep(step_id="s2", order=2, ts_start=T0, host="web-01", tactic="cleanup")]
    assert scenario_steps(steps) == {"s0", "s1"}


def test_run_labels_fall_back_to_the_labeler(tmp_path):
    run = save_synthetic_run(tmp_path, 9, noise=0.5)
    saved = run.read_labels()
    (run.path / "labels.jsonl").unlink()
    assert run_labels(run) == saved  # what `soc-copilot label` would write
