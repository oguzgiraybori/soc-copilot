"""Offline replay (R7.5, decision D13): a recorded event stream re-published through the dashboard.

A run's copilot/events.jsonl (recorded live, or produced by ``soc-copilot process``) is played
back with its original relative timing, scaled by ``speed``. The dashboard cannot tell replay
from live: it gets the same events from the same server.

What is NOT replayed are the analyst's recorded decisions. In the replay the analyst decides
again, live, against an ApprovalGate with a SimulatedExecutor (nothing real is touched):

* "proposal": only the FIRST event of each proposal id is used - that is the Copilot's
  suggestion (status "pending", or "refused" by the allowlist). It is submitted to the replay
  gate, whose listener publishes the proposal and its "proposal_created" audit event. Every later
  event of that proposal (approved, rejected, executed, failed, reverted) is a recorded decision
  and is skipped.
* "audit": skipped; the replay gate writes its own audit trail. (Without a gate, only
  "proposal_created" / "proposal_refused" are re-published.)
* "host_state": "isolated" is a decision and is skipped; so is any other recorded state for a
  host the analyst has isolated in this replay (it would wrongly un-isolate it on the graph).
* "incident": a recorded snapshot taken after a live isolation says "isolated" for that host;
  the host gets back its last state before the isolation instead.
* "analysis": its proposal is replaced by the replay gate's copy (with the replay's status).

The replay clock advances ``speed`` x real time; every event whose recorded time has been
reached is published, in recorded order. ``max_gap_s`` optionally skips long quiet stretches.
``play``, ``pause`` and ``set_speed`` are called by the web server (from its worker threads);
they only set attributes that the playback loop reads every tick.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

from soc_copilot.models import ContainmentProposal, StreamEvent
from soc_copilot.response import ApprovalGate
from soc_copilot.server.bus import EventBus

#: Proposal statuses that only an analyst decision (or its execution) can produce.
DECISION_STATUSES = frozenset({"approved", "rejected", "executed", "failed", "reverted"})
#: Audit kinds that record the Copilot's proposals rather than a decision.
PROPOSAL_AUDIT_KINDS = frozenset({"proposal_created", "proposal_refused"})


class ReplayController:
    """Re-publishes recorded StreamEvents on ``bus`` with their original timing (x ``speed``)."""

    def __init__(
        self,
        events: list[StreamEvent],
        bus: EventBus,
        speed: float = 1.0,
        gate: ApprovalGate | None = None,
        max_gap_s: float | None = None,
        playing: bool = True,
    ) -> None:
        self.events = sorted(events, key=lambda event: event.seq)  # recorded order
        self.bus = bus
        self.gate = gate
        self.max_gap_s = max_gap_s
        self.playing = playing
        self.speed = 1.0
        self.set_speed(speed)
        self.position = 0  # index of the next event to re-publish
        self.clock = self.events[0].ts if self.events else None  # replay clock, in recorded time
        self._idle_s = 0.0  # real seconds since the last published event (for max_gap_s)
        self._seen_proposals: set[str] = set()
        self._last_state: dict[str, str] = {}  # host -> last state before an isolation

    # ------------------------------------------------------------ controls (R7.5)

    def play(self) -> None:
        self.playing = True

    def pause(self) -> None:
        self.playing = False

    def set_speed(self, speed: float) -> None:
        if not speed > 0:
            raise ValueError(f"speed must be positive, not {speed!r}")
        self.speed = float(speed)

    @property
    def done(self) -> bool:
        return self.position >= len(self.events)

    # ------------------------------------------------------------ playback

    async def run(self, tick_s: float = 0.05) -> None:
        """Play the recording until its end (the server runs this as a background task)."""
        self.bus.publish("status", {"replay_playing": self.playing, "replay_speed": self.speed,
                                    "message": f"Replay: {len(self.events)} recorded events"})
        loop = asyncio.get_running_loop()
        last = loop.time()
        while not self.done:
            await asyncio.sleep(tick_s)
            now = loop.time()
            self.advance(now - last)
            last = now
        self.bus.publish("status", {"replay_playing": False,
                                    "message": "Replay finished. Decisions can still be made."})

    def advance(self, real_s: float) -> int:
        """Move the replay clock by ``real_s`` real seconds x speed and re-publish every event it
        has reached. Returns how many recorded events were handled. Does nothing while paused."""
        if not self.playing or self.done:
            return 0
        self.clock += timedelta(seconds=real_s * self.speed)
        self._idle_s += real_s
        next_ts = self.events[self.position].ts
        if self.max_gap_s is not None and self._idle_s >= self.max_gap_s and next_ts > self.clock:
            self.clock = next_ts  # skip a long quiet stretch
        handled = 0
        while not self.done and self.events[self.position].ts <= self.clock:
            self.emit(self.events[self.position])
            self.position += 1
            handled += 1
        if handled:
            self._idle_s = 0.0
        return handled

    def emit(self, event: StreamEvent) -> StreamEvent | None:
        """Re-publish one recorded event, minus the recorded decisions (module docstring).
        Returns the published event, or None if it was skipped or handed to the gate."""
        data: dict[str, Any] = event.data
        if event.type == "proposal":
            proposal_id = data.get("id")
            if proposal_id in self._seen_proposals or data.get("status") in DECISION_STATUSES:
                return None  # a recorded decision
            self._seen_proposals.add(proposal_id)
            if self.gate is not None:
                self.gate.submit(ContainmentProposal.model_validate(data))  # the gate publishes it
                return None
        elif event.type == "audit":
            if self.gate is not None or data.get("kind") not in PROPOSAL_AUDIT_KINDS:
                return None
        elif event.type == "host_state":
            if data.get("state") == "isolated":
                return None
            if self.gate is not None and data.get("host") in self.gate.isolated_hosts:
                return None
        elif event.type == "incident":
            data = self._without_recorded_isolation(data)
        elif event.type == "analysis":
            data = self._with_replay_proposal(data)
        return self.bus.publish(event.type, data, ts=event.ts)

    def _without_recorded_isolation(self, incident: dict[str, Any]) -> dict[str, Any]:
        states = dict(incident.get("host_states") or {})
        for host, state in states.items():
            if state == "isolated":
                states[host] = self._last_state.get(host, "compromised")  # isolated because compromised
            else:
                self._last_state[host] = state
        return {**incident, "host_states": states}

    def _with_replay_proposal(self, analysis: dict[str, Any]) -> dict[str, Any]:
        proposal = analysis.get("proposal")
        if self.gate is None or not proposal:
            return analysis
        try:
            current = self.gate.get(proposal.get("id"))
        except LookupError:  # never submitted in this replay
            return analysis
        return {**analysis, "proposal": current.model_dump(mode="json")}
