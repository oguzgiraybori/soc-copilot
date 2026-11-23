"""The pipeline stays bounded in long sessions (problem P6 in docs/DECISIONS.md):

* a growing incident is not re-published in full for every kept alert (the recording would
  grow with the square of the incident size), but graph changes are shown at once and the
  latest version is always recorded in the end;
* an incident is analyzed at most ``max_analyses`` times automatically, plus one last time
  when a finite input ends.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from soc_copilot.correlate import Correlator
from soc_copilot.models import Alert
from soc_copilot.pipeline import Pipeline, SimulatedClock
from soc_copilot.reasoning import TemplateReasoner
from soc_copilot.response import ApprovalGate, AuditLog, SimulatedExecutor
from soc_copilot.server import EventBus
from soc_copilot.triage import RuleBaselineTriage

HOSTS = {"web-01": "10.10.0.11", "db-01": "10.10.0.12", "ws-01": "10.10.0.13", "sink-01": "10.10.0.99"}
T0 = datetime(2026, 11, 23, 10, 0, tzinfo=timezone.utc)


def kept_alert(i: int, sec: float, host: str = "web-01", **fields) -> Alert:
    # level 8 -> kept by the rule baseline (level >= 7)
    return Alert(id=f"a{i}", ts=T0 + timedelta(seconds=sec), host=host, rule_id="100209", rule_level=8,
                 rule_description="Data transfer to another host", **fields)


def make_pipeline(max_analyses: int = 20):
    clock = SimulatedClock(T0)
    bus = EventBus(clock=clock)
    events = []
    bus.add_listener(events.append)
    gate = ApprovalGate(sorted(HOSTS), SimulatedExecutor(), AuditLog(None))
    pipeline = Pipeline(RuleBaselineTriage(), Correlator(HOSTS), TemplateReasoner(sorted(HOSTS)), gate, bus,
                        clock=clock, max_analyses=max_analyses)
    return pipeline, clock, events


def feed(pipeline, clock, alerts):
    for alert in alerts:
        clock.advance(alert.ts)
        pipeline.process_alert(alert)
        pipeline.flush_incidents(alert.ts)


def incident_events(events):
    return [e for e in events if e.type == "incident"]


def test_growing_incident_snapshots_are_throttled_but_the_last_version_is_published():
    pipeline, clock, events = make_pipeline()
    # 1,000 kept alerts on one host, 10 per second: one incident that keeps growing.
    feed(pipeline, clock, [kept_alert(i, i / 10) for i in range(1000)])
    pipeline.flush_incidents(None)
    snapshots = incident_events(events)
    assert len(snapshots) < 150  # instead of 1,000 full snapshots
    assert len(snapshots[-1].data["events"]) == 1000  # the latest version is never lost


def test_graph_changes_are_published_at_once():
    pipeline, clock, events = make_pipeline()
    feed(pipeline, clock, [kept_alert(i, i / 10) for i in range(300)])
    before = len(incident_events(events))
    # SSH login on db-01 from web-01: a new host and a movement edge -> published immediately.
    feed(pipeline, clock, [kept_alert(300, 30.05, host="db-01", src_ip="10.10.0.11")])
    snapshots = incident_events(events)
    assert len(snapshots) == before + 1
    assert snapshots[-1].data["hosts"] == ["web-01", "db-01"]


def test_automatic_analyses_stop_at_the_cap_but_the_input_end_gets_one_more():
    pipeline, clock, events = make_pipeline(max_analyses=3)
    analyses = 0
    for step in range(10):  # ten bursts, each followed by a quiet period
        feed(pipeline, clock, [kept_alert(step * 100 + i, step * 60 + i) for i in range(3)])
        clock.advance(T0 + timedelta(seconds=step * 60 + 30))
        for _, incident_id in pipeline.due_analyses(clock()):
            analyses += pipeline.analyze_incident(incident_id) is not None
    assert analyses == 3
    assert any(e.type == "status" and "analysis limit" in e.data.get("message", "") for e in events)
    # End of a finite input (offline): one last analysis still happens.
    final = [pipeline.analyze_incident(incident_id) for _, incident_id in pipeline.due_analyses(None)]
    assert len(final) == 1 and final[0] is not None
