"""Web server for the analyst dashboard (R7) and the approval buttons (R8).

Routes
  GET  /                               the dashboard page (static files, no build step)
  GET  /static/...                     app.js, style.css and vendored Cytoscape.js (offline, R7.5)
  GET  /api/state                      full snapshot, so a page reload restores everything
  GET  /api/stream                     Server-Sent Events: one "data: <StreamEvent JSON>" per event
  GET  /api/alerts/{alert_id}          one alert with all its fields (citations, R7.3)
  POST /api/proposals/{id}/approve     analyst approves  -> ApprovalGate.approve()  (R8.2)
  POST /api/proposals/{id}/reject      analyst rejects   -> ApprovalGate.reject()
  POST /api/proposals/{id}/revert      reconnect a host  -> ApprovalGate.revert()   (R8.4)
  POST /api/replay/play|pause|speed    offline replay controls (replay mode only)

Every approval-gate transition (also ``submit()`` called by the pipeline) is published on
the event bus as "proposal" + "audit" events, plus a "host_state" event when a host is
isolated or reconnected, so every open dashboard updates within a second.

Security: the CLI binds the server to 127.0.0.1 and it is reached through an SSH tunnel
(R11.3). In addition, the Host header must be localhost (blocks DNS rebinding) and POSTs
must be JSON from the dashboard's own origin, so another web page open in the analyst's
browser cannot press "Approve" (CSRF). Decisions only happen in the dashboard (R8.2).
"""

from __future__ import annotations

import asyncio
import functools
from collections.abc import AsyncIterator, Sequence
from typing import Literal, Protocol

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from soc_copilot.dashboard import STATIC_DIR
from soc_copilot.models import AuditEvent, ContainmentProposal
from soc_copilot.response import ApprovalGate, IllegalTransition, ProposalNotFound
from soc_copilot.server.bus import EventBus
from soc_copilot.server.state import DashboardState


class RevalidatedStaticFiles(StaticFiles):
    """Static files with ``Cache-Control: no-cache``: the browser re-checks the ETag
    (a cheap 304) so an updated app.js is always picked up after a restart."""

    def file_response(self, *args, **kwargs):
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


class ReplayController(Protocol):
    """What the replay routes need from the offline replay player (R7.5)."""

    def play(self) -> None: ...

    def pause(self) -> None: ...

    def set_speed(self, speed: float) -> None: ...


class DecisionBody(BaseModel):
    """JSON body of approve / reject / revert."""

    analyst: str = Field("analyst", max_length=64)
    reason: str = Field("", max_length=500)  # used by reject


class SpeedBody(BaseModel):
    speed: float = Field(gt=0, le=100)  # 1x, 5x, 20x in the dashboard


# ------------------------------------------------------------ event publishing


def publish_gate_change(
    bus: EventBus, state: DashboardState, proposal: ContainmentProposal, audit_events: list[AuditEvent]
) -> None:
    """Turn one approval-gate transition into dashboard events (an ApprovalGate listener)."""
    bus.publish("proposal", proposal)
    for event in audit_events:
        bus.publish("audit", event)
    kinds = {event.kind for event in audit_events}
    if "executed" in kinds:
        bus.publish("host_state", {"host": proposal.target, "state": "isolated"})
    elif "reverted" in kinds:
        # Back to the colour the correlator's incidents give the host.
        bus.publish("host_state", {"host": proposal.target, "state": state.base_host_state(proposal.target)})


async def sse_frames(bus: EventBus, keepalive_s: float = 15.0) -> AsyncIterator[str]:
    """The SSE wire format for one client.

    Each event becomes ``data: <StreamEvent JSON>`` + blank line (JSON never contains a
    raw newline, so one line is enough). A ``: keep-alive`` comment is sent after
    ``keepalive_s`` seconds without events so the SSH tunnel and browser keep the
    connection open. The subscription is removed when the client goes away.
    """
    sub = bus.open_subscription()
    try:
        yield "retry: 2000\n\n"  # if the stream drops, the browser reconnects after 2 s
        while True:
            try:
                event = await asyncio.wait_for(sub.queue.get(), timeout=keepalive_s)
            except TimeoutError:
                yield ": keep-alive\n\n"
                continue
            yield f"data: {event.model_dump_json()}\n\n"
    finally:
        bus.close_subscription(sub)


def require_json_same_origin(request: Request) -> None:
    """Refuse state-changing requests that do not come from the dashboard itself.

    A JSON content type cannot be sent cross-site without a CORS preflight (which this
    server never allows), and a browser always sends Origin on cross-site POSTs.
    """
    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("application/json"):
        raise HTTPException(415, "send a JSON body (Content-Type: application/json)")
    origin = request.headers.get("origin")
    if origin is not None and origin.split("://", 1)[-1] != request.headers.get("host"):
        raise HTTPException(403, "cross-origin request refused")


# -------------------------------------------------------------------- the app


def create_app(
    bus: EventBus,
    state: DashboardState,
    gate: ApprovalGate | None = None,
    controller: ReplayController | None = None,
    mode: Literal["live", "replay"] = "live",
    title: str = "SOC Copilot",
    keepalive_s: float = 15.0,
    allowed_hosts: Sequence[str] = ("127.0.0.1", "localhost"),
) -> FastAPI:
    """Build the FastAPI app. The CLI runs it with uvicorn on 127.0.0.1 only.

    Wiring done here: ``state.apply`` becomes a bus listener (snapshot always current),
    and, if a gate is given, ``publish_gate_change`` becomes a gate listener.
    """
    state.mode, state.title = mode, title
    bus.add_listener(state.apply)
    if gate is not None:
        gate.listeners.append(functools.partial(publish_gate_change, bus, state))

    # No /docs: the Swagger UI loads scripts from a CDN, and replay must work offline.
    app = FastAPI(title=title, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))
    app.mount("/static", RevalidatedStaticFiles(directory=STATIC_DIR), name="static")
    post_guard = [Depends(require_json_same_origin)]

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    @app.get("/api/state")
    def get_state():
        return JSONResponse(state.snapshot())

    @app.get("/api/stream")
    async def stream():
        return StreamingResponse(
            sse_frames(bus, keepalive_s),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/alerts/{alert_id}")
    def get_alert(alert_id: str):
        alert = state.get_alert(alert_id)
        if alert is None:
            raise HTTPException(404, f"unknown alert {alert_id!r}")
        return JSONResponse(alert)

    # ---- approval-gated response (R8). Plain "def" routes: FastAPI runs them in a
    # worker thread, so a slow "docker network disconnect" never blocks the SSE stream.

    def call_gate(action):
        if gate is None:
            raise HTTPException(503, "this server has no approval gate")
        try:
            proposal = action(gate)
        except ProposalNotFound as exc:
            raise HTTPException(404, str(exc)) from None
        except IllegalTransition as exc:
            raise HTTPException(409, str(exc)) from None
        return JSONResponse(proposal.model_dump(mode="json"))

    @app.post("/api/proposals/{proposal_id}/approve", dependencies=post_guard)
    def approve(proposal_id: str, body: DecisionBody):
        return call_gate(lambda g: g.approve(proposal_id, body.analyst))

    @app.post("/api/proposals/{proposal_id}/reject", dependencies=post_guard)
    def reject(proposal_id: str, body: DecisionBody):
        return call_gate(lambda g: g.reject(proposal_id, body.analyst, body.reason))

    @app.post("/api/proposals/{proposal_id}/revert", dependencies=post_guard)
    def revert(proposal_id: str, body: DecisionBody):
        return call_gate(lambda g: g.revert(proposal_id, body.analyst))

    # ---- offline replay controls (R7.5)

    def replay_controller() -> ReplayController:
        if mode != "replay" or controller is None:
            raise HTTPException(404, "replay controls exist only in replay mode")
        return controller

    @app.post("/api/replay/play", dependencies=post_guard)
    def replay_play():
        replay_controller().play()
        bus.publish("status", {"replay_playing": True})
        return {"playing": True}

    @app.post("/api/replay/pause", dependencies=post_guard)
    def replay_pause():
        replay_controller().pause()
        bus.publish("status", {"replay_playing": False})
        return {"playing": False}

    @app.post("/api/replay/speed", dependencies=post_guard)
    def replay_speed(body: SpeedBody):
        replay_controller().set_speed(body.speed)
        bus.publish("status", {"replay_speed": body.speed})
        return {"speed": body.speed}

    return app
