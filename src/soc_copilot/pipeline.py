"""The SOC Copilot pipeline: alert -> triage -> correlation -> reasoning -> approval gate (ARCHITECTURE 3).

One ``Pipeline`` object connects the modules and publishes every step on the event bus,
which feeds the dashboard (SSE) and the recorder (copilot/events.jsonl):

    process_alert(alert)   triage (R4) -> "alert" event (set-aside alerts too, R7.2)
                           kept -> Correlator.add (R5) -> "incident" event per changed incident,
                           "host_state" event per changed host colour
    analysis (R6)          reasoner.analyze(incident, alerts) -> the proposal goes to the
                           ApprovalGate (R8, never to an executor) -> "analysis", "spend" events.
                           The gate's own listener (server.app.publish_gate_change) publishes the
                           "proposal" and "audit" events; the pipeline never does, so nothing is
                           shown twice.
    containment            when the gate executes or reverts an isolation, the correlator is told
                           (set_isolated) and the changed incidents and host colour are published.

When is an incident analyzed? Simple on purpose, because every LLM analysis costs money and
seconds: once it has at least ``min_events`` events and has been quiet for ``quiet_s`` seconds
(the burst of a step is over), but at the latest ``max_interval_s`` seconds after its first
change that no analysis has seen yet (a long, steadily growing incident still gets fresh
analyses). At most one analysis per incident runs at a time; changes made meanwhile wait for
the next one. Isolation alone does not trigger a new analysis (no new evidence). After
``max_analyses`` analyses an incident is no longer re-analyzed automatically (one last
analysis still happens when a finite input ends): an incident that keeps growing for hours
must not keep calling a paid model (problem P6).

Incident snapshots: every "incident" event carries the whole incident, so publishing one per
kept alert would make the recording grow with the square of the incident size (P6: 57 GB in an
18-hour rehearsal). A change to what the attack graph shows (status, hosts, edges, host
states) is published at once; a growing incident otherwise at most once per
max(1 s, events / SNAPSHOT_EVENTS_PER_SECOND s), always with its latest version, and always
before an analysis of it is published.

Two ways to run it, with the same policy and the same code:
* live (``run``): alerts arrive from ``follow_alerts``; a 1-second tick closes idle incidents
  and starts due analyses in worker threads (``asyncio.to_thread``), because the reasoner blocks
  while the LLM answers and alerts must keep flowing meanwhile.
* offline (``process_run``): a saved run is fed in time order on a simulated clock (the alert
  timestamps). An analysis happens at the simulated time it would have fallen due and takes no
  simulated time. Every event is recorded, so the run can be replayed in the dashboard (R7.5).

Threads: alerts are processed on the event loop, analyses run in worker threads and analyst
decisions arrive in web-server threads, so one re-entrant lock guards the correlator and the
analysis schedule. Never call the gate while holding it: an approval holds the gate's lock while
``docker network disconnect`` runs.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import threading
from collections.abc import AsyncIterator, Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from soc_copilot.correlate import Correlator
from soc_copilot.models import Alert, AuditEvent, ContainmentProposal, Incident, IncidentAnalysis, TriagedAlert
from soc_copilot.reasoning.budget import SpendLedger
from soc_copilot.response import ApprovalGate, AuditLog, SimulatedExecutor
from soc_copilot.runs import AUDIT_FILE, EVENTS_FILE, LLM_CALLS_FILE, RunDir
from soc_copilot.server.app import publish_gate_change
from soc_copilot.server.bus import EventBus, JsonlRecorder
from soc_copilot.server.state import DashboardState
from soc_copilot.triage import RuleBaselineTriage

log = logging.getLogger(__name__)

#: Throttle for snapshots of a growing incident (module docstring): 100 events -> every second,
#: 2,000 events -> every 20 seconds.
SNAPSHOT_EVENTS_PER_SECOND = 100


class Triager(Protocol):
    """TriageModel or RuleBaselineTriage (soc_copilot.triage)."""

    version: str

    def triage(self, alert: Alert) -> TriagedAlert: ...

    def reset_context(self) -> None: ...


class Reasoner(Protocol):
    """TemplateReasoner or LLMReasoner (soc_copilot.reasoning)."""

    def analyze(self, incident: Incident, alerts: list[Alert], now: datetime | None = None) -> IncidentAnalysis: ...


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SimulatedClock:
    """Offline time: the caller moves it to the time of whatever happens next. Never goes back."""

    def __init__(self, start: datetime) -> None:
        self.time = start

    def __call__(self) -> datetime:
        return self.time

    def advance(self, to: datetime) -> None:
        if to > self.time:
            self.time = to


@dataclass
class _Pending:
    """An incident that changed since its last analysis started."""

    since: datetime  # first change that no analysis has seen yet
    last: datetime  # latest change
    events: int  # number of events in the incident now


class Pipeline:
    """Connects triage, correlator, reasoner and approval gate, and publishes every step (R7).

    ``ledger``: the spend ledger of an LLM reasoner, for the "spend" events and the run's
    llm_calls.jsonl (None for the template reasoner). ``run``: the saved run whose
    copilot/llm_calls.jsonl receives the calls of each analysis. ``clock``: wall clock by
    default; offline processing passes a ``SimulatedClock``.
    """

    def __init__(
        self,
        triage: Triager,
        correlator: Correlator,
        reasoner: Reasoner,
        gate: ApprovalGate,
        bus: EventBus,
        *,
        ledger: SpendLedger | None = None,
        run: RunDir | None = None,
        clock: Callable[[], datetime] = utc_now,
        min_events: int = 2,
        quiet_s: float = 8.0,
        max_interval_s: float = 45.0,
        max_analyses: int = 20,
        tick_s: float = 1.0,
    ) -> None:
        self.triage = triage
        self.correlator = correlator
        self.reasoner = reasoner
        self.gate = gate
        self.bus = bus
        self.ledger = ledger
        self.run_dir = run
        self.clock = clock
        self.min_events = min_events
        self.quiet = timedelta(seconds=quiet_s)
        self.max_interval = timedelta(seconds=max_interval_s)
        self.max_analyses = max_analyses
        self.tick_s = tick_s
        self._lock = threading.RLock()  # guards the correlator and the schedule below
        self._submit_lock = threading.Lock()  # "already proposed?" + submit as one step
        self._pending: dict[str, _Pending] = {}  # incident id -> changes waiting for an analysis
        self._in_flight: set[str] = set()  # incidents being analyzed right now
        self._tasks: set[asyncio.Task] = set()  # live mode: running analysis tasks
        self._analysis_count: dict[str, int] = {}  # incident id -> analyses started
        self._published: dict[str, tuple[datetime, tuple]] = {}  # incident id -> (time, graph shape)
        self._unpublished: dict[str, Incident] = {}  # latest snapshots held back by the throttle
        self._host_states = {host: state.value for host, state in correlator.host_states().items()}
        gate.listeners.append(self._on_gate_change)

    # ------------------------------------------------------------------ alerts

    def process_alert(self, alert: Alert) -> TriagedAlert:
        """Triage one alert, publish it, and correlate it if it was kept (R4 -> R5)."""
        with self._lock:
            triaged = self.triage.triage(alert)
            self.bus.publish("alert", triaged)  # set-aside alerts are shown too (R7.2)
            if triaged.kept:
                self._incidents_changed(self.correlator.add(alert))
            return triaged

    def tick(self) -> None:
        """Close incidents that have been idle too long (live mode calls this every second)."""
        with self._lock:
            self._incidents_changed(self.correlator.tick(self.clock()))
            self.flush_incidents(self.clock())

    def _incidents_changed(self, incidents: list[Incident], reanalyze: bool = True) -> None:
        """Publish changed incidents, put open ones on the analysis schedule, publish host colours."""
        now = self.clock()
        for incident in incidents:
            self._publish_incident(incident, now)
            if incident.status != "open":
                self._pending.pop(incident.id, None)  # closed or merged away: nothing left to explain
            elif reanalyze:
                pending = self._pending.get(incident.id)
                if pending is None:
                    self._pending[incident.id] = _Pending(since=now, last=now, events=len(incident.events))
                else:
                    pending.last, pending.events = now, len(incident.events)
        self._publish_host_states()

    @staticmethod
    def _shape(incident: Incident) -> tuple:
        """What the attack graph shows; a change here is published at once."""
        return (incident.status, tuple(incident.hosts), tuple((e.src, e.dst) for e in incident.edges),
                tuple(sorted((host, state.value) for host, state in incident.host_states.items())))

    @staticmethod
    def _interval(incident: Incident) -> timedelta:
        return timedelta(seconds=max(1.0, len(incident.events) / SNAPSHOT_EVENTS_PER_SECOND))

    def _publish_incident(self, incident: Incident, now: datetime, force: bool = False) -> None:
        """Publish a snapshot now, or hold it back until the throttle allows (module docstring)."""
        last = self._published.get(incident.id)
        shape = self._shape(incident)
        if force or last is None or last[1] != shape or now - last[0] >= self._interval(incident):
            self.bus.publish("incident", incident)
            self._published[incident.id] = (now, shape)
            self._unpublished.pop(incident.id, None)
        else:
            self._unpublished[incident.id] = incident

    def flush_incidents(self, now: datetime | None = None, incident_id: str | None = None) -> None:
        """Publish held-back snapshots whose interval has passed (``now=None``: all of them;
        ``incident_id``: only that one)."""
        with self._lock:
            for held_id, incident in list(self._unpublished.items()):
                if incident_id is not None and held_id != incident_id:
                    continue
                last = self._published.get(held_id)
                if now is None or last is None or now - last[0] >= self._interval(incident):
                    self._publish_incident(incident, now or self.clock(), force=True)

    def _publish_host_states(self) -> None:
        """A "host_state" event for every host whose colour changed (R7.1). The correlator knows
        about containment (set_isolated), so the state is "isolated" while a host is isolated."""
        for host, state in self.correlator.host_states().items():
            if self._host_states.get(host) != state.value:
                self._host_states[host] = state.value
                self.bus.publish("host_state", {"host": host, "state": state.value})

    # ---------------------------------------------------------------- analysis

    def due_analyses(self, now: datetime | None) -> list[tuple[datetime, str]]:
        """(due time, incident id) of the incidents to analyze at ``now``, earliest first.

        Due = at least ``min_events`` events, not being analyzed, and quiet for ``quiet_s`` or
        waiting for ``max_interval_s`` (module docstring). ``now=None``: every waiting incident
        with enough events, due or not (end of input).
        """
        with self._lock:
            due = []
            for incident_id, pending in self._pending.items():
                if incident_id in self._in_flight or pending.events < self.min_events:
                    continue
                if now is not None and self._analysis_count.get(incident_id, 0) >= self.max_analyses:
                    continue  # cap reached (P6); one last analysis still happens at the end of input
                at = min(pending.last + self.quiet, pending.since + self.max_interval)
                if now is None or at <= now:
                    due.append((at, incident_id))
            return sorted(due)

    def analyze_incident(self, incident_id: str) -> IncidentAnalysis | None:
        """Analyze one incident now and hand the result on (synchronous). None if it could not run."""
        claim = self._claim(incident_id)
        return self._run_analysis(*claim) if claim is not None else None

    def _claim(self, incident_id: str) -> tuple[Incident, list[Alert], datetime] | None:
        """Take the incident off the schedule, mark it in flight and snapshot it (incident, alerts, time)."""
        with self._lock:
            if incident_id in self._in_flight:
                return None
            self._pending.pop(incident_id, None)  # changes from now on wait for the next analysis
            incident = self.correlator.get(incident_id)
            if incident is None:
                return None
            self._in_flight.add(incident_id)
            count = self._analysis_count[incident_id] = self._analysis_count.get(incident_id, 0) + 1
            if count == self.max_analyses:
                self.bus.publish("status", {"message": f"{incident_id}: analysis limit ({self.max_analyses}) "
                                                       "reached; it is no longer re-analyzed automatically"})
            return incident, self.correlator.alerts_for(incident_id), self.clock()

    def _run_analysis(self, incident: Incident, alerts: list[Alert], now: datetime) -> IncidentAnalysis | None:
        try:
            analysis = self.reasoner.analyze(incident, alerts, now=now)
            return self._publish_analysis(analysis)
        except Exception:  # a reasoner bug must not stop the pipeline; the incident stays visible
            log.exception("analysis of %s (version %s) failed", incident.id, incident.version)
            return None
        finally:
            with self._lock:
                self._in_flight.discard(incident.id)

    def _publish_analysis(self, analysis: IncidentAnalysis) -> IncidentAnalysis:
        """Hand the proposal to the approval gate (never to an executor, R8.2), then publish the
        analysis, the LLM calls and the spend."""
        self.flush_incidents(None, incident_id=analysis.incident_id)  # its incident first (throttle)
        if analysis.proposal is not None:
            with self._submit_lock:
                # Do not ask the analyst the same question twice: an isolation of this host is
                # already waiting for a decision or already done.
                active = self.gate.active_proposal_for(analysis.proposal.target)
                proposal = active if active is not None else self.gate.submit(analysis.proposal)
            analysis = analysis.model_copy(update={"proposal": proposal})
        self.bus.publish("analysis", analysis)
        if self.ledger is not None:
            if self.run_dir is not None and analysis.llm_call_ids:
                calls = {call.id: call for call in self.ledger.calls}
                for call_id in analysis.llm_call_ids:
                    if call_id in calls:
                        self.run_dir.append_llm_call(calls[call_id])
            self.bus.publish("spend", self.ledger.snapshot())
        return analysis

    # ------------------------------------------------------------- containment

    def _on_gate_change(self, proposal: ContainmentProposal, audit_events: list[AuditEvent]) -> None:
        """Approval-gate listener: keep the correlator's host states in step with containment."""
        kinds = {event.kind for event in audit_events}
        if "executed" in kinds:
            isolated = True
        elif "reverted" in kinds:
            isolated = False
        else:
            return
        with self._lock:
            self._incidents_changed(self.correlator.set_isolated(proposal.target, isolated), reanalyze=False)

    # --------------------------------------------------------------- live mode

    async def run(self, source: AsyncIterator[Alert]) -> None:
        """Live mode: process alerts as they arrive (R3.2) until the source ends or the task is
        cancelled. When a finite source ends, every waiting incident is analyzed once more and
        the call returns when all analyses are done."""
        self.triage.reset_context()  # burst/novelty context starts fresh with each session
        ticker = asyncio.create_task(self._tick_loop())
        try:
            async for alert in source:
                try:
                    self.process_alert(alert)
                except Exception:  # one odd alert must not stop the live pipeline
                    log.exception("could not process alert %s", alert.id)
            await self.drain()
        finally:
            ticker.cancel()

    async def drain(self) -> None:
        """Analyze every waiting incident now (ignoring the quiet time) and wait for all analyses."""
        while True:
            self._start_due_analyses(None)
            if not self._tasks:
                return
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def _tick_loop(self) -> None:
        while True:
            await asyncio.sleep(self.tick_s)
            try:
                self.tick()
                self._start_due_analyses(self.clock())
            except Exception:
                log.exception("pipeline tick failed")

    def _start_due_analyses(self, now: datetime | None) -> None:
        """Start the due analyses as tasks; the blocking reasoner runs in a worker thread."""
        for _, incident_id in self.due_analyses(now):
            claim = self._claim(incident_id)
            if claim is None:
                continue
            task = asyncio.create_task(asyncio.to_thread(self._run_analysis, *claim))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)


# ------------------------------------------------------------------- offline


@dataclass
class ProcessResult:
    """What ``process_run`` did (also printed by ``soc-copilot process``)."""

    run: RunDir
    pipeline: Pipeline  # .correlator (incidents), .gate (proposals; never approved offline)
    alerts: int
    kept: int
    analyses: list[IncidentAnalysis]
    events: int  # StreamEvents recorded in copilot/events.jsonl


def describe_reasoner(reasoner: Reasoner) -> str:
    """"template", or "LLMReasoner(anthropic/claude-haiku-5-5)" - for status messages and logs."""
    provider = getattr(reasoner, "provider", None)
    if provider is not None:
        return f"{type(reasoner).__name__}({provider.name}/{provider.model})"
    return getattr(reasoner, "name", type(reasoner).__name__)


def process_run(
    run_dir: str | Path | RunDir,
    reasoner: Reasoner,
    *,
    triage: Triager | None = None,
    hosts: dict[str, str] | None = None,
    allowlist: Iterable[str] | None = None,
    ledger: SpendLedger | None = None,
    gap_s: float = 900,
    close_after_s: float = 1800,
    compromise_level: int = 10,
    min_events: int = 2,
    quiet_s: float = 8.0,
    max_interval_s: float = 45.0,
    max_analyses: int = 20,
    overwrite: bool = False,
    out_dir: str | Path | None = None,
) -> ProcessResult:
    """Run the whole pipeline offline over a saved run and record its outputs (R7.5).

    The run's alerts are fed in time order on a simulated clock (the alert timestamps);
    analyses happen at the simulated time the live policy would start them. Everything is
    recorded in the run: copilot/events.jsonl (every StreamEvent, for replay),
    copilot/audit.jsonl (the gate's audit trail) and copilot/llm_calls.jsonl.

    Nobody approves anything offline: the gate uses a SimulatedExecutor and every proposal
    stays "pending". ``triage`` defaults to the rule baseline, ``hosts`` to the run's
    meta.hosts and ``allowlist`` to those hosts. Existing outputs are only replaced with
    ``overwrite=True``, so a recorded live session is never lost by accident.

    ``out_dir``: record the three files in ``<out_dir>/copilot/`` instead of the run's own
    copilot/ folder, so the saved run is not touched (the evaluation harness, R10, processes
    each run once per set-up). ``RunDir(out_dir).read_events()`` reads them back.
    """
    run = run_dir if isinstance(run_dir, RunDir) else RunDir.open(run_dir)
    out = run if out_dir is None else RunDir(out_dir)  # where the outputs are recorded
    meta = run.meta
    hosts = dict(hosts or meta.hosts)
    if not hosts:
        raise ValueError(f"{run.path}: meta.json lists no hosts; pass hosts=")
    outputs = [out.path / name for name in (EVENTS_FILE, AUDIT_FILE, LLM_CALLS_FILE)]
    if not overwrite and any(path.is_file() and path.stat().st_size > 0 for path in outputs):
        raise FileExistsError(f"{out.path / 'copilot'} already holds Copilot outputs; "
                              "pass overwrite=True (soc-copilot process --force) to replace them")
    for path in outputs:
        path.unlink(missing_ok=True)

    alerts = sorted(run.read_alerts(), key=lambda alert: alert.ts)  # stable: ties keep file order
    clock = SimulatedClock(alerts[0].ts if alerts else meta.started_at)
    recorder = JsonlRecorder(out.path / EVENTS_FILE)
    bus = EventBus(recorder=recorder, clock=clock)
    # The same wiring create_app does in live mode: dashboard state + gate -> events.
    state = DashboardState(hosts=hosts)
    bus.add_listener(state.apply)
    gate = ApprovalGate(hosts if allowlist is None else allowlist, SimulatedExecutor(),
                        AuditLog(out.path / AUDIT_FILE))
    gate.listeners.append(functools.partial(publish_gate_change, bus, state))

    triage = triage if triage is not None else RuleBaselineTriage()
    triage.reset_context()
    pipeline = Pipeline(
        triage, Correlator(hosts, gap_s=gap_s, close_after_s=close_after_s, compromise_level=compromise_level),
        reasoner, gate, bus, ledger=ledger, run=out, clock=clock,
        min_events=min_events, quiet_s=quiet_s, max_interval_s=max_interval_s, max_analyses=max_analyses,
    )
    bus.publish("status", {"message": f"Offline run {run.run_id}: triage {triage.version}, "
                                      f"reasoner {describe_reasoner(reasoner)}"})
    analyses: list[IncidentAnalysis] = []

    def analyze_due(until: datetime | None) -> None:
        """Every analysis that falls due before ``until`` (None: all), each at its own due time."""
        while due := pipeline.due_analyses(until):
            at, incident_id = due[0]
            clock.advance(at)
            analysis = pipeline.analyze_incident(incident_id)
            if analysis is not None:
                analyses.append(analysis)

    kept = 0
    try:
        for alert in alerts:
            analyze_due(alert.ts)
            clock.advance(alert.ts)
            kept += pipeline.process_alert(alert).kept
            pipeline.flush_incidents(alert.ts)
        analyze_due(None)  # the input ended: what is still waiting gets analyzed
        pipeline.flush_incidents(None)  # and every incident's last version is recorded
    finally:
        recorder.close()
    return ProcessResult(run=run, pipeline=pipeline, alerts=len(alerts), kept=kept, analyses=analyses,
                         events=bus.last_seq)
