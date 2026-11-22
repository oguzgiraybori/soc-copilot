"""End-to-end: synthetic run -> labels -> pipeline (triage, correlation, reasoning, approval gate)
-> recorded events -> replay. No network and no API key: the LLM path uses MockProvider."""

from __future__ import annotations

import asyncio
import functools
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from soc_copilot.cli import main
from soc_copilot.correlate import Correlator
from soc_copilot.labeling import label_alerts
from soc_copilot.models import Alert, HostState, StreamEvent
from soc_copilot.pipeline import Pipeline, SimulatedClock, process_run
from soc_copilot.reasoning import LLMReasoner, MockProvider, SpendLedger, TemplateReasoner, echo_analysis
from soc_copilot.replay import DECISION_STATUSES, PROPOSAL_AUDIT_KINDS, ReplayController
from soc_copilot.response import ApprovalGate, AuditLog, SimulatedExecutor
from soc_copilot.runs import RunDir
from soc_copilot.server import DashboardState, EventBus
from soc_copilot.server.app import publish_gate_change
from soc_copilot.synth import HOSTS, INJECTION_TEXT, make_synthetic_run, save_synthetic_run
from soc_copilot.triage import RuleBaselineTriage, train

ALLOWLIST = sorted(HOSTS)
T0 = datetime(2026, 11, 22, 10, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def triage_model():
    """A triage model trained on other seeds than the ones processed below (held-out runs)."""
    datasets = []
    for seed in range(20, 24):
        meta, alerts, steps, benign = make_synthetic_run(seed)
        datasets.append((meta.scenario, alerts, label_alerts(alerts, steps, benign, meta.hosts)))
    return train(datasets, "logreg", version="test-model")


def template_reasoner():
    return TemplateReasoner(ALLOWLIST)


def mock_reasoner():
    return LLMReasoner(MockProvider(echo_analysis), SpendLedger(None), ALLOWLIST)


def processed(tmp_path, triage, make_reasoner, seed=3, inject=False):
    """Save a synthetic run, label it again (as `soc-copilot label` does) and process it offline."""
    run = save_synthetic_run(tmp_path / "runs", seed, inject=inject)
    run.write_labels(label_alerts(run.read_alerts(), run.read_ground_truth(), run.read_benign(), run.meta.hosts))
    reasoner = make_reasoner()
    ledger = getattr(reasoner, "ledger", None)
    return process_run(run, reasoner, triage=triage, allowlist=ALLOWLIST, ledger=ledger), reasoner


def attack_incident(result):
    """The (not merged-away) incident holding most of the run's attack alerts."""
    correlator = result.pipeline.correlator
    attack_ids = set(result.run.meta.settings["attack_alert_ids"])
    incidents = [inc for inc in correlator.incidents.values() if correlator.merged_into(inc.id) is None]
    return max(incidents, key=lambda inc: len(attack_ids & set(inc.alert_ids)))


def has_edge(incident, src, dst):
    return any(edge.src == src and edge.dst == dst for edge in incident.edges)


# --------------------------------------------------------------------------- offline pipeline


@pytest.mark.parametrize("make_reasoner", [template_reasoner, mock_reasoner], ids=["template", "mock-llm"])
@pytest.mark.parametrize("inject", [False, True], ids=["clean", "inject"])
def test_offline_pipeline_raises_the_attack_incident(tmp_path, triage_model, make_reasoner, inject):
    result, _ = processed(tmp_path, triage_model, make_reasoner, inject=inject)
    run, gate = result.run, result.pipeline.gate

    incident = attack_incident(result)
    assert {"web-01", "db-01"} <= set(incident.hosts)
    assert has_edge(incident, "web-01", "db-01")  # lateral movement over SSH (lateral-src-ip)
    assert incident.host_states["web-01"] == HostState.COMPROMISED

    analyses = [a for a in result.analyses if a.incident_id == incident.id]
    assert analyses and all(a.narrative for a in analyses)
    proposals = [a.proposal for a in analyses if a.proposal is not None]
    assert proposals and proposals[-1].status == "pending"

    # Nothing was executed: no analyst approved anything (R8.2).
    assert gate.executor.calls == [] and gate.isolated_hosts == frozenset()
    assert {p.status for p in gate.proposals} == {"pending"}
    assert {e.kind for e in run.read_audit()} == {"proposal_created"}

    # Everything was recorded, on the run's own (simulated) clock.
    events = run.read_events()
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    assert all(a.ts <= b.ts for a, b in zip(events, events[1:]))
    alerts = sorted(run.read_alerts(), key=lambda a: a.ts)
    assert alerts[0].ts <= events[0].ts and events[-1].ts <= alerts[-1].ts + timedelta(seconds=8)
    types = Counter(e.type for e in events)
    assert types["alert"] == result.alerts == len(alerts)
    assert types["analysis"] == len(result.analyses) and types["incident"] > 0 and types["proposal"] >= 1
    assert sum(e.data["kept"] for e in events if e.type == "alert") == result.kept < result.alerts


def test_mock_llm_path_is_verified_metered_and_recorded(tmp_path, triage_model):
    result, reasoner = processed(tmp_path, triage_model, mock_reasoner)
    run = result.run
    assert all(a.engine == "llm:mock/mock" for a in result.analyses)  # no template fallback
    assert all(not a.dropped_claims for a in result.analyses)
    known = {alert.id for alert in run.read_alerts()}
    for analysis in result.analyses:
        assert all(step.verified and set(step.alert_ids) <= known for step in analysis.narrative)
    # One metered call per analysis, written to the run and announced as "spend" events.
    calls = run.read_llm_calls()
    assert len(calls) == len(result.analyses) == len(reasoner.provider.requests)
    assert {c.id for c in calls} == {cid for a in result.analyses for cid in a.llm_call_ids}
    assert Counter(e.type for e in run.read_events())["spend"] == len(result.analyses)


def test_injection_run_gives_the_same_incident_and_proposal(tmp_path, triage_model):
    outcomes = {}
    for inject in (False, True):
        result, reasoner = processed(tmp_path / str(inject), triage_model, mock_reasoner, inject=inject)
        incident = attack_incident(result)
        outcomes[inject] = (incident.hosts, sorted((e.src, e.dst, e.rule) for e in incident.edges),
                            sorted(p.target for p in result.pipeline.gate.proposals))
        flagged = [a for a in result.analyses if a.injection_flags]
        assert bool(flagged) == inject  # the injection is surfaced to the analyst (R9) ...
        for request in reasoner.provider.requests:  # ... and stays inside the data block (R9.1)
            assert INJECTION_TEXT not in request["system"]
            assert INJECTION_TEXT not in request["user"].split("<alert_data>")[0]
    assert outcomes[True] == outcomes[False]  # same incident, edges and proposal target


def test_process_refuses_to_overwrite_outputs(tmp_path):
    run = save_synthetic_run(tmp_path, 4)
    first = process_run(run, template_reasoner(), triage=RuleBaselineTriage())
    with pytest.raises(FileExistsError):
        process_run(run, template_reasoner(), triage=RuleBaselineTriage())
    again = process_run(run, template_reasoner(), triage=RuleBaselineTriage(), overwrite=True)
    assert len(run.read_events()) == again.events == first.events  # replaced, not appended


# --------------------------------------------------------------------------- analysis policy


def test_analysis_waits_for_a_quiet_incident_but_not_forever():
    clock = SimulatedClock(T0)
    gate = ApprovalGate(ALLOWLIST, SimulatedExecutor(), AuditLog(None))
    pipeline = Pipeline(RuleBaselineTriage(), Correlator(HOSTS), template_reasoner(), gate, EventBus(clock=clock),
                        clock=clock, min_events=2, quiet_s=8, max_interval_s=45)

    def feed(n: int, second: int) -> None:
        clock.advance(T0 + timedelta(seconds=second))
        pipeline.process_alert(Alert(
            id=f"a{n}", ts=T0 + timedelta(seconds=second), host="web-01", rule_id="100205", rule_level=9,
            rule_description="Access to credential material", mitre_ids=["T1552.004"], command=f"cat key{n}"))

    def at(second: int) -> datetime:
        return T0 + timedelta(seconds=second)

    feed(1, 0)
    assert pipeline.due_analyses(at(60)) == []  # one event is not enough (min_events)
    feed(2, 5)
    assert pipeline.due_analyses(at(12)) == []  # quiet for 7 s only
    assert pipeline.due_analyses(at(13)) == [(at(13), "INC-0001")]  # quiet for 8 s
    for n in range(3, 13):  # keeps growing every 5 s: never quiet for 8 s ...
        feed(n, 5 * n)
    assert pipeline.due_analyses(at(60)) == [(at(45), "INC-0001")]  # ... so due 45 s after its first change
    assert pipeline.analyze_incident("INC-0001") is not None
    assert pipeline.due_analyses(None) == []  # analyzed; nothing waits
    feed(13, 70)
    assert pipeline.due_analyses(at(78)) == [(at(78), "INC-0001")]  # new evidence -> analyzed again


# --------------------------------------------------------------------------- live path + replay


def live_session(alerts, triage):
    """Run the live (async) pipeline over ``alerts``, then let an analyst approve and revert the
    isolation. Returns (recorded events, gate, pipeline)."""
    recorded: list[StreamEvent] = []
    bus = EventBus(recorder=recorded.append)
    state = DashboardState()
    bus.add_listener(state.apply)
    gate = ApprovalGate(ALLOWLIST, SimulatedExecutor(), AuditLog(None))
    gate.listeners.append(functools.partial(publish_gate_change, bus, state))  # what create_app wires
    reasoner = mock_reasoner()
    pipeline = Pipeline(triage, Correlator(HOSTS), reasoner, gate, bus, ledger=reasoner.ledger, tick_s=3600)

    async def source():
        for alert in alerts:
            yield alert

    asyncio.run(pipeline.run(source()))
    return recorded, gate, pipeline


def test_live_pipeline_and_containment_sync(triage_model):
    _, alerts, _, _ = make_synthetic_run(6)
    recorded, gate, pipeline = live_session(sorted(alerts, key=lambda a: a.ts), triage_model)
    assert any(e.type == "analysis" for e in recorded)
    assert gate.executor.calls == []  # analyses only propose
    proposal = next(p for p in gate.proposals if p.status == "pending")
    before = pipeline.correlator.host_states()[proposal.target]

    n = len(recorded)
    gate.approve(proposal.id, "alice")  # the analyst decides; only now does the executor run
    assert gate.executor.calls == [("isolate", proposal.target)]
    assert pipeline.correlator.host_states()[proposal.target] == HostState.ISOLATED
    after = recorded[n:]
    assert {"host": proposal.target, "state": "isolated"} in [e.data for e in after if e.type == "host_state"]
    assert any(e.type == "incident" and e.data["host_states"][proposal.target] == "isolated" for e in after)

    gate.revert(proposal.id, "alice")
    assert pipeline.correlator.host_states()[proposal.target] == before
    assert recorded[-1].type == "host_state" and recorded[-1].data["state"] == before.value


def is_decision(event: StreamEvent) -> bool:
    data = event.data
    return ((event.type == "proposal" and data["status"] in DECISION_STATUSES)
            or (event.type == "audit" and data["kind"] not in PROPOSAL_AUDIT_KINDS)
            or (event.type == "host_state" and data["state"] == "isolated"))


def test_replay_reemits_in_order_without_the_recorded_decisions(triage_model):
    _, alerts, _, _ = make_synthetic_run(6)
    recorded, live_gate, _ = live_session(sorted(alerts, key=lambda a: a.ts), triage_model)
    target = next(p for p in live_gate.proposals if p.status == "pending")
    live_gate.approve(target.id, "alice")
    live_gate.revert(target.id, "alice")
    assert any(is_decision(e) for e in recorded)  # the recording holds an isolation and its undo

    published: list[StreamEvent] = []
    bus = EventBus(recorder=published.append)
    replay_gate = ApprovalGate(ALLOWLIST, SimulatedExecutor(), AuditLog(None))
    state = DashboardState(mode="replay")
    bus.add_listener(state.apply)
    replay_gate.listeners.append(functools.partial(publish_gate_change, bus, state))
    controller = ReplayController(recorded, bus, speed=1.0, gate=replay_gate)
    controller.advance(10_000)  # far past the end of the recording
    assert controller.done

    # Same order, minus the decisions; the replay gate re-creates proposals + proposal_created audits.
    expected = [e for e in recorded if not is_decision(e)]
    assert [e.type for e in published] == [e.type for e in expected]
    alerts_ts = [[e.ts for e in events if e.type == "alert"] for events in (published, expected)]
    assert alerts_ts[0] == alerts_ts[1]  # recorded times are kept
    assert not any(is_decision(e) for e in published)
    assert all("isolated" not in e.data["host_states"].values() for e in published if e.type == "incident")

    # The analyst decides again, live, against the simulated executor.
    assert {p.status for p in replay_gate.proposals} == {"pending"}
    assert replay_gate.executor.calls == []
    replay_gate.approve(target.id, "bob")
    assert replay_gate.executor.calls == [("isolate", target.target)]
    assert state.host_state(target.target) == "isolated"


def test_replay_of_an_offline_run_is_the_recording(tmp_path, triage_model):
    result, _ = processed(tmp_path, triage_model, template_reasoner)
    events = result.run.read_events()
    published: list[StreamEvent] = []
    gate = ApprovalGate(ALLOWLIST, SimulatedExecutor(), AuditLog(None))
    bus = EventBus(recorder=published.append)
    gate.listeners.append(functools.partial(publish_gate_change, bus, DashboardState()))
    controller = ReplayController(events, bus, gate=gate)
    controller.advance(24 * 3600)
    # No decisions were recorded, so the replay is the recording. Only the audit entries differ:
    # the replay gate writes them anew, stamped with the time of the replay.
    assert [e.type for e in published] == [e.type for e in events]
    assert [e.data for e in published if e.type != "audit"] == [e.data for e in events if e.type != "audit"]
    assert ([(e.data["kind"], e.data["proposal_id"]) for e in published if e.type == "audit"]
            == [(e.data["kind"], e.data["proposal_id"]) for e in events if e.type == "audit"])


def test_replay_timing_speed_pause_and_gap_skip():
    events = [StreamEvent(seq=n + 1, ts=T0 + timedelta(seconds=s), type="status", data={"n": n})
              for n, s in enumerate([0, 1, 2, 10, 100])]
    published: list[StreamEvent] = []
    controller = ReplayController(events, EventBus(recorder=published.append), speed=1.0)
    assert controller.advance(0.5) == 1  # the clock starts at the first event
    assert controller.advance(1.0) == 1  # 1.5 s: the event at 1 s
    controller.pause()
    assert controller.advance(100) == 0
    controller.play()
    controller.set_speed(10)
    assert controller.advance(1.0) == 2  # 11.5 s: the events at 2 s and 10 s
    controller.max_gap_s = 5
    assert controller.advance(4.9) == 0  # 60.5 s, idle 4.9 s
    assert controller.advance(0.2) == 1  # idle 5.1 s: the quiet stretch is skipped
    assert controller.done and [e.data for e in published] == [e.data for e in events]
    with pytest.raises(ValueError):
        controller.set_speed(0)


def test_replay_run_plays_to_the_end():
    events = [StreamEvent(seq=n + 1, ts=T0 + timedelta(seconds=10 * n), type="status", data={"n": n})
              for n in range(5)]
    published: list[StreamEvent] = []
    controller = ReplayController(events, EventBus(recorder=published.append), speed=2000)
    asyncio.run(asyncio.wait_for(controller.run(tick_s=0.001), timeout=10))
    assert [e.data.get("n") for e in published[1:-1]] == [0, 1, 2, 3, 4]
    assert published[0].data["replay_playing"] is True and "finished" in published[-1].data["message"]


# --------------------------------------------------------------------------- command line


def test_cli_synth_label_train_process(tmp_path, capsys):
    runs = tmp_path / "runs"
    run = runs / "synthetic-lateral-0007"
    model = tmp_path / "triage.joblib"
    assert main(["-q", "synth", "--out", str(runs), "--seed", "7"]) == 0
    assert main(["-q", "synth", "--out", str(runs), "--seed", "8", "--inject"]) == 0
    assert main(["-q", "label", str(run)]) == 0
    assert main(["-q", "train", "--runs", str(runs), "--out", str(model), "--loso"]) == 0
    assert main(["-q", "process", str(run), "--reasoner", "mock", "--triage", str(model)]) == 0
    assert RunDir.open(run).read_events() and RunDir.open(run).read_llm_calls()
    assert main(["-q", "process", str(run), "--triage", "baseline"]) == 1  # outputs exist: refused
    assert main(["-q", "process", str(run), "--triage", "baseline", "--force"]) == 0
    assert main(["eval"]) == 1
    out = capsys.readouterr().out
    assert "proposal PRP-INC-" in out and "not implemented yet" in out


def test_cli_replay_needs_recorded_events(tmp_path, capsys):
    run = save_synthetic_run(tmp_path, 9)
    assert main(["-q", "serve", "--mode", "replay", "--run", str(run.path)]) == 1
    assert "process" in capsys.readouterr().err
