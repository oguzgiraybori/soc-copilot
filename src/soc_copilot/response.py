"""Approval-gated containment: the approval gate, executors and the audit log (R8).

R8.2 guarantee: nothing executes without explicit analyst approval in the dashboard.
This is enforced in code, not by instructions to the LLM:

* The reasoning engine only *produces* a ContainmentProposal (plain data). It never
  holds a reference to an executor, so it has no path to run anything (R9.3).
* ``ApprovalGate.approve()`` is the ONLY code path in the project that calls
  ``Executor.isolate()``. It runs only for a proposal whose status is "pending", and it
  re-checks the allowlist (R8.3) right before executing, so even a proposal that was
  tampered with after ``submit()`` never reaches the executor.
* Targets must be on the allowlist of range hosts (R8.3); anything else is refused.
* Every transition is appended to an audit log with a UTC timestamp (R8.4), and an
  executed isolation can be reverted with ``revert()`` (the host is reconnected).

Proposal lifecycle (status values are models.ProposalStatus):

    submit()            -> pending    target on the allowlist
                        -> refused    target not on the allowlist
    approve()  pending  -> executed   executor succeeded
                        -> failed     executor raised an error
                        -> refused    allowlist re-check failed
    reject()   pending  -> rejected
    revert()   executed -> reverted   executor reconnected the host

Any other transition raises IllegalTransition (the web server answers HTTP 409).
"""

from __future__ import annotations

import logging
import subprocess
import threading
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from soc_copilot.models import AuditEvent, AuditKind, ContainmentProposal

log = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------- audit log


class AuditLog:
    """Append-only audit trail (R8.4).

    Each AuditEvent is written as one JSON line (``copilot/audit.jsonl`` in a run) and
    kept in memory for the dashboard. ``path=None`` keeps it in memory only (tests).
    Lines are only ever appended, never rewritten.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

    def append(self, event: AuditEvent) -> AuditEvent:
        with self._lock:
            if self.path is not None:
                # Re-open in append mode for every event: simple, and each line is on
                # disk as soon as append() returns.
                with self.path.open("a", encoding="utf-8", newline="\n") as f:
                    f.write(event.model_dump_json() + "\n")
            self._events.append(event)
        return event

    def record(
        self, kind: AuditKind, proposal: ContainmentProposal, actor: str, detail: str = ""
    ) -> AuditEvent:
        """Build an AuditEvent for ``proposal`` stamped with the current UTC time and append it."""
        event = AuditEvent(
            ts=utcnow(),
            kind=kind,
            proposal_id=proposal.id,
            target=proposal.target,
            actor=actor,
            detail=detail,
        )
        return self.append(event)

    @property
    def events(self) -> list[AuditEvent]:
        with self._lock:
            return list(self._events)

    @staticmethod
    def read(path: str | Path) -> list[AuditEvent]:
        """Read an audit JSONL file back (evaluation, report)."""
        with Path(path).open(encoding="utf-8") as f:
            return [AuditEvent.model_validate_json(line) for line in f if line.strip()]


# --------------------------------------------------------------------- executors


class ExecutionError(RuntimeError):
    """An executor could not carry out an action. The gate records it; it never crashes."""


class Executor(Protocol):
    """Carries out containment actions. Only ApprovalGate calls these methods."""

    def isolate(self, host: str) -> str: ...  # returns a short result text

    def reconnect(self, host: str) -> str: ...


class DockerExecutor:
    """Isolates a range host by disconnecting its container from the range network.

    The host keeps its own ``mgmt-<host>`` network, so Wazuh still sees it (decision
    D9), but the attacker's C2 path over the range LAN is cut. Reconnecting puts the
    container back with its fixed range IP, so IP-based correlation keeps working.

    Commands run as an argument list, never through a shell, so a host name can never
    smuggle shell syntax. Only hosts listed in ``containers`` can be acted on at all.
    With Docker Compose the real names usually carry the project prefix, e.g.
    network "soc-lab_range" and container "soc-lab-web-01-1"; the CLI passes them in.
    """

    def __init__(
        self,
        network: str = "range",
        containers: dict[str, str] | None = None,
        ips: dict[str, str] | None = None,
        docker_bin: str = "docker",
        timeout_s: float = 30.0,
    ) -> None:
        self.network = network
        self.containers = dict(containers or {})
        self.ips = dict(ips or {})
        self.docker_bin = docker_bin
        self.timeout_s = timeout_s

    def isolate_argv(self, host: str) -> list[str]:
        return [self.docker_bin, "network", "disconnect", self.network, self._container(host)]

    def reconnect_argv(self, host: str) -> list[str]:
        ip = self.ips.get(host)
        if not ip:
            raise ExecutionError(f"no range IP configured for host {host!r}")
        return [self.docker_bin, "network", "connect", "--ip", ip, self.network, self._container(host)]

    def isolate(self, host: str) -> str:
        self._run(self.isolate_argv(host))
        return f"container {self._container(host)} disconnected from network {self.network}"

    def reconnect(self, host: str) -> str:
        self._run(self.reconnect_argv(host))
        return f"container {self._container(host)} reconnected to network {self.network} as {self.ips[host]}"

    def _container(self, host: str) -> str:
        if host not in self.containers:
            raise ExecutionError(f"no container configured for host {host!r}")
        return self.containers[host]

    def _run(self, argv: list[str]) -> str:
        command = " ".join(argv)
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout_s, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:  # docker missing, hung daemon, ...
            raise ExecutionError(f"{command}: {exc}") from exc
        if done.returncode != 0:
            raise ExecutionError(f"{command} failed (exit {done.returncode}): {done.stderr.strip()}")
        return done.stdout.strip()


class SimulatedExecutor:
    """Pretends to isolate and reconnect hosts (offline replay R7.5, tests).

    It behaves like Docker for the cases that matter: isolating a host twice or
    reconnecting a host that is not isolated is an error. ``calls`` records every call.
    """

    def __init__(self, fail_hosts: Iterable[str] = ()) -> None:
        self.fail_hosts = set(fail_hosts)  # hosts whose actions should fail (tests)
        self.isolated: set[str] = set()
        self.calls: list[tuple[str, str]] = []  # ("isolate" | "reconnect", host)

    def isolate(self, host: str) -> str:
        self.calls.append(("isolate", host))
        if host in self.fail_hosts:
            raise ExecutionError(f"simulated failure isolating {host}")
        if host in self.isolated:
            raise ExecutionError(f"{host} is already isolated")
        self.isolated.add(host)
        return f"simulated: {host} disconnected from the range network"

    def reconnect(self, host: str) -> str:
        self.calls.append(("reconnect", host))
        if host in self.fail_hosts:
            raise ExecutionError(f"simulated failure reconnecting {host}")
        if host not in self.isolated:
            raise ExecutionError(f"{host} is not isolated")
        self.isolated.discard(host)
        return f"simulated: {host} reconnected to the range network"


# ------------------------------------------------------------------ approval gate


class ProposalNotFound(LookupError):
    """No proposal with that id was submitted to the gate (HTTP 404)."""


class IllegalTransition(RuntimeError):
    """The requested decision is not allowed from the proposal's current status (HTTP 409)."""


#: Called after every transition with a copy of the proposal and the audit events it wrote.
Listener = Callable[[ContainmentProposal, list[AuditEvent]], None]


class ApprovalGate:
    """The only place where containment actions are executed (R8).

    ``allowlist``: range host names that may be targeted (R8.3); copied at construction
    so it cannot be changed from outside afterwards.
    ``on_change`` / ``listeners``: functions called after every transition (submit,
    approve, reject, revert) with ``(proposal_copy, audit_events)``. The web server adds
    one that publishes the change to the dashboard. Listeners run outside the gate's
    lock; an exception in a listener is logged and never undoes the transition.

    Thread-safe: one lock serializes all transitions, so a proposal can never be
    executed twice, even if two analysts press Approve at the same moment.
    """

    def __init__(
        self,
        allowlist: Iterable[str],
        executor: Executor,
        audit: AuditLog,
        on_change: Listener | None = None,
    ) -> None:
        self.allowlist: frozenset[str] = frozenset(allowlist)
        self.executor = executor
        self.audit = audit
        self.listeners: list[Listener] = [on_change] if on_change is not None else []
        self._proposals: dict[str, ContainmentProposal] = {}  # the gate's own copies
        self._isolated: set[str] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------ transitions

    def submit(self, proposal: ContainmentProposal) -> ContainmentProposal:
        """Register a proposal from the Copilot. Never executes anything.

        Returns a copy with status "pending", or "refused" if the target is not on the
        allowlist. The gate stores its own copy and owns the status: whatever status the
        incoming object had is ignored. Submitting the same id again is a no-op.
        """
        with self._lock:
            if proposal.id in self._proposals:
                return self._proposals[proposal.id].model_copy(deep=True)
            p = proposal.model_copy(deep=True)
            p.status, p.decided_by, p.decided_at, p.result = "pending", None, None, None
            events = [self.audit.record("proposal_created", p, "copilot", f"{p.action} for {p.incident_id}")]
            refusal = self._refusal_reason(p)
            if refusal:
                self._decide(p, "refused", "system", refusal)
                events.append(self.audit.record("proposal_refused", p, "system", refusal))
            self._proposals[p.id] = p
            result = p.model_copy(deep=True)
        self._notify(result, events)
        return result

    def approve(self, proposal_id: str, analyst: str) -> ContainmentProposal:
        """The analyst approves: the ONLY code path that calls ``executor.isolate()`` (R8.2)."""
        actor = analyst_actor(analyst)
        with self._lock:
            p = self._get(proposal_id)
            self._require(p, "pending", "approve")
            # R8.3, checked again right before executing: even if the stored proposal was
            # changed after submit(), a target off the allowlist never reaches the executor.
            refusal = self._refusal_reason(p)
            if refusal:
                self._decide(p, "refused", actor, refusal)
                events = [self.audit.record("proposal_refused", p, "system", refusal)]
            else:
                self._decide(p, "approved", actor)
                events = [self.audit.record("approved", p, actor)]
                try:
                    output = self.executor.isolate(p.target)
                except Exception as exc:  # any executor problem -> "failed", never a crash
                    p.status, p.result = "failed", f"execution failed: {exc}"
                    events.append(self.audit.record("execution_failed", p, "system", str(exc)))
                else:
                    p.status, p.result = "executed", output
                    self._isolated.add(p.target)
                    events.append(self.audit.record("executed", p, "system", output))
            result = p.model_copy(deep=True)
        self._notify(result, events)
        return result

    def reject(self, proposal_id: str, analyst: str, reason: str = "") -> ContainmentProposal:
        """The analyst rejects a pending proposal. Nothing is executed."""
        actor = analyst_actor(analyst)
        reason = (reason or "").strip()
        with self._lock:
            p = self._get(proposal_id)
            self._require(p, "pending", "reject")
            self._decide(p, "rejected", actor, reason or None)
            events = [self.audit.record("rejected", p, actor, reason)]
            result = p.model_copy(deep=True)
        self._notify(result, events)
        return result

    def revert(self, proposal_id: str, analyst: str) -> ContainmentProposal:
        """Undo an executed isolation: reconnect the host (R8.4, actions are reversible).

        If reconnecting fails, the proposal stays "executed" (the host is still isolated),
        the error is put in ``result`` and audited as execution_failed.
        """
        actor = analyst_actor(analyst)
        with self._lock:
            p = self._get(proposal_id)
            self._require(p, "executed", "revert")
            try:
                output = self.executor.reconnect(p.target)
            except Exception as exc:
                p.result = f"reconnect failed: {exc}"
                events = [self.audit.record("execution_failed", p, actor, p.result)]
            else:
                p.status, p.result = "reverted", output
                self._isolated.discard(p.target)
                events = [self.audit.record("reverted", p, actor, output)]
            result = p.model_copy(deep=True)
        self._notify(result, events)
        return result

    # --------------------------------------------------------------- queries

    def get(self, proposal_id: str) -> ContainmentProposal:
        with self._lock:
            return self._get(proposal_id).model_copy(deep=True)

    @property
    def proposals(self) -> list[ContainmentProposal]:
        """Copies of all proposals, in the order they were submitted."""
        with self._lock:
            return [p.model_copy(deep=True) for p in self._proposals.values()]

    @property
    def isolated_hosts(self) -> frozenset[str]:
        """Hosts currently isolated by an executed (and not reverted) proposal."""
        with self._lock:
            return frozenset(self._isolated)

    def active_proposal_for(self, target: str) -> ContainmentProposal | None:
        """The pending or executed proposal for ``target``, if any.

        Lets the pipeline avoid asking the analyst the same question twice when the
        reasoner re-analyzes a growing incident.
        """
        with self._lock:
            for p in self._proposals.values():
                if p.target == target and p.status in ("pending", "executed"):
                    return p.model_copy(deep=True)
        return None

    # --------------------------------------------------------------- helpers

    def _get(self, proposal_id: str) -> ContainmentProposal:
        if proposal_id not in self._proposals:
            raise ProposalNotFound(f"unknown proposal {proposal_id!r}")
        return self._proposals[proposal_id]

    @staticmethod
    def _require(p: ContainmentProposal, status: str, action: str) -> None:
        if p.status != status:
            raise IllegalTransition(f"cannot {action} {p.id}: its status is {p.status!r}, not {status!r}")

    def _refusal_reason(self, p: ContainmentProposal) -> str | None:
        if p.action != "isolate_host":
            return f"unknown action {p.action!r}"
        if p.target not in self.allowlist:
            return f"target {p.target!r} is not on the allowlist of range hosts (R8.3)"
        return None

    @staticmethod
    def _decide(p: ContainmentProposal, status: str, actor: str, result: str | None = None) -> None:
        p.status = status  # type: ignore[assignment]  # one of models.ProposalStatus
        p.decided_by = actor
        p.decided_at = utcnow()
        p.result = result

    def _notify(self, proposal: ContainmentProposal, events: list[AuditEvent]) -> None:
        for listener in list(self.listeners):
            try:
                listener(proposal, list(events))
            except Exception:
                log.exception("approval gate listener failed")


def analyst_actor(analyst: str) -> str:
    """Audit actor for a human decision, e.g. "analyst:alice" (name trimmed, max 64 chars)."""
    name = " ".join((analyst or "").split())[:64]
    return f"analyst:{name or 'unknown'}"
