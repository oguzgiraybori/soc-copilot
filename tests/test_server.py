"""Tests for the dashboard server (R7): event bus, dashboard state, SSE, HTTP approval flow."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from soc_copilot.dashboard import STATIC_DIR
from soc_copilot.models import (
    Alert,
    ContainmentProposal,
    Incident,
    IncidentEvent,
    MovementEdge,
    StreamEvent,
    TriagedAlert,
)
from soc_copilot.response import ApprovalGate, AuditLog, SimulatedExecutor
from soc_copilot.server import DashboardState, EventBus, JsonlRecorder, create_app, sse_frames

T0 = datetime(2026, 11, 22, 14, 0, tzinfo=timezone.utc)
BASE_URL = "http://127.0.0.1:8000"  # the Host header the dashboard is reached with (SSH tunnel)


# ------------------------------------------------------------------- test data


def make_alert(aid: str, host: str = "web-01", level: int = 3, kept: bool = False, score: float = 0.1) -> TriagedAlert:
    alert = Alert(
        id=aid,
        ts=T0 + timedelta(seconds=len(aid)),
        host=host,
        rule_id="100200",
        rule_level=level,
        rule_description="Command executed",
        command="whoami",
        user="root",
        full_log="user=root uid=0 sid=812 ppid=811 tty=(none) cwd=/root filename=/usr/bin/whoami: whoami",
        raw={"id": aid, "agent": {"name": host}, "full_log": "<script>alert(1)</script>"},
    )
    return TriagedAlert(alert=alert, score=score, kept=kept, model_version="test")


def make_incident(version: int = 1, states: dict | None = None, alert_ids: tuple[str, ...] = ("A-1",)) -> Incident:
    return Incident(
        id="INC-0001",
        version=version,
        opened_at=T0,
        updated_at=T0 + timedelta(minutes=version),
        hosts=["web-01", "db-01"],
        entry_host="web-01",
        events=[
            IncidentEvent(alert_id=a, ts=T0, host="web-01", rule_id="100200", rule_level=10, description="Command executed")
            for a in alert_ids
        ],
        edges=[MovementEdge(src="web-01", dst="db-01", first_ts=T0, alert_ids=list(alert_ids), rule="lateral-src-ip")],
        host_states=states if states is not None else {"web-01": "compromised", "db-01": "suspicious"},
        rule_trace=["same-host-window", "lateral-src-ip"],
    )


def make_proposal(pid: str = "PRP-0001", target: str = "web-01") -> ContainmentProposal:
    return ContainmentProposal(
        id=pid, incident_id="INC-0001", target=target, rationale="attacker shell on web-01", alert_ids=["A-1"], created_at=T0
    )


@pytest.fixture
def env():
    """A server with a simulated executor; `recorded` holds every published event."""
    recorded: list[StreamEvent] = []
    bus = EventBus(recorder=recorded.append)
    state = DashboardState()
    executor = SimulatedExecutor()
    gate = ApprovalGate({"web-01", "db-01", "ws-01", "sink-01"}, executor, AuditLog())
    app = create_app(bus, state, gate=gate)
    client = TestClient(app, base_url=BASE_URL)
    return SimpleNamespace(bus=bus, state=state, gate=gate, executor=executor, client=client, recorded=recorded)


def host_entry(snapshot: dict, name: str) -> dict:
    return next(h for h in snapshot["hosts"] if h["name"] == name)


# ------------------------------------------------------------------ /api/state


def test_state_endpoint_returns_snapshot(env):
    env.bus.publish("alert", make_alert("A-1", kept=True, score=0.93, level=10))
    env.bus.publish("alert", make_alert("A-22", score=0.02))
    env.bus.publish("alert", make_alert("A-333", host="ws-01", score=0.05))
    env.bus.publish("incident", make_incident())
    env.bus.publish("spend", {"total_usd": 0.42, "cap_usd": 30.0, "calls": 3})
    env.bus.publish("status", {"message": "pipeline running"})

    snap = env.client.get("/api/state").json()

    assert snap["mode"] == "live"
    assert snap["last_seq"] == env.bus.last_seq == 6
    assert snap["counters"] == {"received": 3, "kept": 1, "set_aside": 2}
    assert [t["alert"]["id"] for t in snap["alerts"]] == ["A-1", "A-22", "A-333"]
    assert all("raw" not in t["alert"] for t in snap["alerts"])  # kept small; detail has it
    assert snap["incidents"]["INC-0001"]["edges"][0]["dst"] == "db-01"
    assert host_entry(snap, "web-01") == {
        "name": "web-01", "ip": "10.10.0.11", "role": "web server", "state": "compromised", "isolated": False,
    }
    assert host_entry(snap, "db-01")["state"] == "suspicious"
    assert host_entry(snap, "ws-01")["state"] == "clean"
    assert snap["spend"]["total_usd"] == 0.42
    assert snap["status"]["message"] == "pipeline running"
    assert "user_agent" in snap["untrusted_fields"]
    json.dumps(snap)  # plain JSON types only


def test_alert_detail_endpoint(env):
    env.bus.publish("alert", make_alert("A-1"))
    detail = env.client.get("/api/alerts/A-1").json()
    assert detail["alert"]["command"] == "whoami"
    assert detail["alert"]["raw"]["full_log"] == "<script>alert(1)</script>"  # data, returned as-is
    assert env.client.get("/api/alerts/nope").status_code == 404


# ------------------------------------------------------- approval flow over HTTP


def test_approve_over_http_isolates_host_and_is_audited(env):
    env.bus.publish("incident", make_incident())
    env.gate.submit(make_proposal())  # the pipeline submits; nothing runs yet
    assert env.executor.calls == []

    res = env.client.post("/api/proposals/PRP-0001/approve", json={"analyst": "alice"})

    assert res.status_code == 200
    assert res.json()["status"] == "executed"
    assert res.json()["decided_by"] == "analyst:alice"
    assert env.executor.calls == [("isolate", "web-01")]
    snap = env.client.get("/api/state").json()
    assert host_entry(snap, "web-01")["state"] == "isolated"
    assert host_entry(snap, "web-01")["isolated"] is True
    assert snap["proposals"]["PRP-0001"]["status"] == "executed"
    assert [a["kind"] for a in snap["audit"]] == ["proposal_created", "approved", "executed"]
    # what the dashboard received over the stream, in order
    assert [e.type for e in env.recorded[1:]] == ["proposal", "audit", "proposal", "audit", "audit", "host_state"]
    assert env.recorded[-1].data == {"host": "web-01", "state": "isolated"}


def test_revert_over_http_restores_the_correlator_colour(env):
    env.bus.publish("incident", make_incident())
    env.gate.submit(make_proposal())
    env.client.post("/api/proposals/PRP-0001/approve", json={"analyst": "alice"})

    res = env.client.post("/api/proposals/PRP-0001/revert", json={"analyst": "alice"})

    assert res.status_code == 200 and res.json()["status"] == "reverted"
    assert env.executor.calls == [("isolate", "web-01"), ("reconnect", "web-01")]
    snap = env.client.get("/api/state").json()
    assert host_entry(snap, "web-01")["state"] == "compromised"
    assert env.recorded[-1].data == {"host": "web-01", "state": "compromised"}
    assert snap["audit"][-1]["kind"] == "reverted"


def test_reject_then_approve_is_409_and_unknown_is_404(env):
    env.gate.submit(make_proposal())
    res = env.client.post("/api/proposals/PRP-0001/reject", json={"analyst": "bob", "reason": "backup job"})
    assert res.status_code == 200 and res.json()["status"] == "rejected"

    assert env.client.post("/api/proposals/PRP-0001/approve", json={"analyst": "bob"}).status_code == 409
    assert env.client.post("/api/proposals/PRP-0001/revert", json={"analyst": "bob"}).status_code == 409
    assert env.client.post("/api/proposals/PRP-9999/approve", json={"analyst": "bob"}).status_code == 404
    assert env.executor.calls == []


def test_target_outside_the_range_cannot_be_approved_over_http(env):
    assert env.gate.submit(make_proposal(target="caldera")).status == "refused"
    res = env.client.post("/api/proposals/PRP-0001/approve", json={"analyst": "alice"})
    assert res.status_code == 409
    assert env.executor.calls == []
    assert env.client.get("/api/state").json()["proposals"]["PRP-0001"]["status"] == "refused"


def test_posts_must_be_json_from_the_dashboard_origin(env):
    env.gate.submit(make_proposal())
    url = "/api/proposals/PRP-0001/approve"

    # A cross-site form or no-cors fetch cannot send application/json without a preflight.
    plain = env.client.post(url, content='{"analyst": "x"}', headers={"Content-Type": "text/plain"})
    assert plain.status_code == 415
    evil = env.client.post(url, json={"analyst": "x"}, headers={"Origin": "http://evil.example"})
    assert evil.status_code == 403
    assert env.executor.calls == []

    ok = env.client.post(url, json={"analyst": "alice"}, headers={"Origin": BASE_URL})
    assert ok.status_code == 200 and env.executor.calls == [("isolate", "web-01")]


def test_host_header_must_be_localhost(env):
    rebinding = TestClient(env.client.app, base_url="http://evil.example")
    assert rebinding.get("/api/state").status_code == 400


def test_server_without_gate_answers_503():
    client = TestClient(create_app(EventBus(), DashboardState()), base_url=BASE_URL)
    assert client.post("/api/proposals/PRP-0001/approve", json={}).status_code == 503


# ------------------------------------------------------------------ replay controls


class FakeController:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def play(self) -> None:
        self.calls.append(("play",))

    def pause(self) -> None:
        self.calls.append(("pause",))

    def set_speed(self, speed: float) -> None:
        self.calls.append(("speed", speed))


def test_replay_controls_in_replay_mode():
    controller = FakeController()
    state = DashboardState()
    client = TestClient(create_app(EventBus(), state, controller=controller, mode="replay"), base_url=BASE_URL)

    assert client.post("/api/replay/play", json={}).status_code == 200
    assert client.post("/api/replay/speed", json={"speed": 20}).json() == {"speed": 20.0}
    assert client.post("/api/replay/pause", json={}).status_code == 200
    assert client.post("/api/replay/speed", json={"speed": 0}).status_code == 422

    assert controller.calls == [("play",), ("speed", 20.0), ("pause",)]
    snap = client.get("/api/state").json()
    assert snap["mode"] == "replay"
    assert snap["status"] == {"replay_playing": False, "replay_speed": 20.0}


def test_replay_controls_do_not_exist_in_live_mode():
    client = TestClient(create_app(EventBus(), DashboardState(), controller=FakeController()), base_url=BASE_URL)
    assert client.post("/api/replay/play", json={}).status_code == 404


# ---------------------------------------------------------------------------- SSE


def test_sse_route_is_registered(env):
    routes = {getattr(r, "path", None): r for r in env.client.app.routes}
    assert "/api/stream" in routes
    assert "GET" in routes["/api/stream"].methods


def test_sse_frames_format_and_keepalive():
    async def scenario():
        bus = EventBus()
        frames = sse_frames(bus, keepalive_s=0.05)
        assert (await frames.__anext__()).startswith("retry: ")  # subscription is now open
        assert bus.subscriber_count == 1

        bus.publish("status", {"message": "hello\nworld"})
        frame = await asyncio.wait_for(frames.__anext__(), 2)
        assert frame.startswith("data: ") and frame.endswith("\n\n")
        assert frame.count("\n") == 2  # one data line: JSON escapes newlines
        event = StreamEvent.model_validate_json(frame[len("data: "):])
        assert (event.seq, event.type, event.data) == (1, "status", {"message": "hello\nworld"})

        assert await asyncio.wait_for(frames.__anext__(), 2) == ": keep-alive\n\n"
        await frames.aclose()
        assert bus.subscriber_count == 0  # unsubscribed when the client goes away

    asyncio.run(scenario())


def test_publish_from_a_worker_thread_reaches_subscribers():
    async def scenario():
        bus = EventBus()
        stream = bus.subscribe()
        first = asyncio.ensure_future(stream.__anext__())
        await asyncio.sleep(0.01)  # let the generator subscribe
        await asyncio.to_thread(bus.publish, "status", {"from": "thread"})
        event = await asyncio.wait_for(first, 2)
        assert event.data == {"from": "thread"}
        await stream.aclose()

    asyncio.run(scenario())


def test_slow_subscriber_drops_oldest_events():
    async def scenario():
        bus = EventBus(max_queue=3)
        sub = bus.open_subscription()
        for i in range(5):
            bus.publish("status", {"i": i})
        await asyncio.sleep(0.01)  # deliveries run on the event loop
        seqs = [sub.queue.get_nowait().seq for _ in range(sub.queue.qsize())]
        assert seqs == [3, 4, 5] and sub.dropped == 2

    asyncio.run(scenario())


def test_publish_validates_type_without_leaving_a_seq_gap():
    bus = EventBus()
    with pytest.raises(ValidationError):
        bus.publish("not-a-type", {})
    assert bus.publish("status", {"ok": True}).seq == 1


def test_bus_clock_stamps_events_without_a_time():
    bus = EventBus(clock=lambda: T0)  # offline processing passes its simulated clock
    assert bus.publish("status", {}).ts == T0
    assert bus.publish("status", {}, ts=T0 + timedelta(seconds=5)).ts == T0 + timedelta(seconds=5)


def test_jsonl_recorder_writes_every_event(tmp_path):
    path = tmp_path / "copilot" / "events.jsonl"
    recorder = JsonlRecorder(path)
    bus = EventBus(recorder=recorder)
    bus.publish("alert", make_alert("A-1"))
    bus.publish("host_state", {"host": "web-01", "state": "isolated"})
    recorder.close()
    events = [StreamEvent.model_validate_json(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [(e.seq, e.type) for e in events] == [(1, "alert"), (2, "host_state")]
    assert events[0].data["alert"]["id"] == "A-1"


# ---------------------------------------------------------------- DashboardState


def event(seq: int, type_: str, data) -> StreamEvent:
    payload = data.model_dump(mode="json") if hasattr(data, "model_dump") else data
    return StreamEvent(seq=seq, ts=T0, type=type_, data=payload)


def test_state_applies_each_seq_once_and_ignores_stale_versions():
    state = DashboardState()
    e1 = event(1, "alert", make_alert("A-1", kept=True))
    state.apply(e1)
    state.apply(e1)  # e.g. listener registered twice
    assert state.snapshot()["counters"]["received"] == 1

    state.apply(event(2, "incident", make_incident(version=2)))
    state.apply(event(3, "incident", make_incident(version=1, states={"web-01": "clean"})))
    assert state.snapshot()["incidents"]["INC-0001"]["version"] == 2
    assert state.host_state("web-01") == "compromised"


def test_host_colour_rule_worst_incident_state_and_gate_isolation():
    state = DashboardState()
    inc2 = make_incident(states={"web-01": "suspicious", "db-01": "isolated"})
    inc2.id = "INC-0002"
    state.apply(event(1, "incident", inc2))
    assert state.host_state("web-01") == "suspicious"
    assert state.host_state("db-01") == "clean"  # an incident's "isolated" is not the gate's

    state.apply(event(2, "incident", make_incident()))  # INC-0001 says web-01 compromised
    assert state.host_state("web-01") == "compromised"  # the worst state wins

    state.apply(event(3, "host_state", {"host": "web-01", "state": "isolated"}))
    assert state.host_state("web-01") == "isolated"
    assert state.base_host_state("web-01") == "compromised"
    state.apply(event(4, "host_state", {"host": "web-01", "state": "compromised"}))
    assert state.host_state("web-01") == "compromised"


def test_alerts_cited_by_an_incident_survive_eviction():
    state = DashboardState(max_alerts=2)
    state.apply(event(1, "alert", make_alert("A-1", kept=True)))
    state.apply(event(2, "incident", make_incident(alert_ids=("A-1",))))
    for seq, aid in enumerate(["B-1", "B-22", "B-333"], start=3):
        state.apply(event(seq, "alert", make_alert(aid)))
    snap = state.snapshot()
    assert [t["alert"]["id"] for t in snap["alerts"]] == ["B-22", "B-333"]
    assert snap["counters"]["received"] == 4
    assert state.get_alert("A-1") is not None  # still available for its citation chip
    assert state.get_alert("B-1") is None


def test_unknown_hosts_from_incidents_are_added_to_the_graph():
    state = DashboardState()
    inc = make_incident()
    inc.hosts.append("db-02")
    state.apply(event(1, "incident", inc))
    names = [h["name"] for h in state.snapshot()["hosts"]]
    assert names == ["web-01", "db-01", "ws-01", "sink-01", "db-02"]


# ----------------------------------------------------------------- static dashboard


def test_index_is_served_with_only_local_files(env):
    res = env.client.get("/")
    assert res.status_code == 200 and res.headers["content-type"].startswith("text/html")
    assert 'src="/static/app.js"' in res.text
    assert 'href="/static/style.css"' in res.text
    assert "https://" not in res.text and "http://" not in res.text  # offline replay (R7.5)
    assert re.findall(r'<script src="([^"]+)"', res.text) == ["/static/app.js"]  # no third-party script

    js = env.client.get("/static/app.js")
    assert js.status_code == 200 and js.headers["cache-control"] == "no-cache"
    css = env.client.get("/static/style.css")
    assert css.status_code == 200
    assert "@import" not in css.text and "url(" not in css.text  # no web fonts or remote images


def test_dashboard_script_never_renders_data_as_html():
    """R9.1: untrusted alert text must be shown with textContent, never parsed as HTML."""
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    code = "\n".join(line for line in js.splitlines() if not line.lstrip().startswith(("*", "/*", "//")))
    assert not re.search(r"\.(innerHTML|outerHTML)\s*\+?=|insertAdjacentHTML|document\.write|\beval\(", code)
    assert "textContent" in code
