"""Tests for the approval-gated response (R8).

Acceptance criterion (brief §14): "A test shows that containment cannot execute without
approval and cannot target anything outside the range."
"""

from __future__ import annotations

import subprocess
import threading
from datetime import datetime, timezone

import pytest

from soc_copilot.models import AuditEvent, ContainmentProposal
from soc_copilot.response import (
    ApprovalGate,
    AuditLog,
    DockerExecutor,
    ExecutionError,
    IllegalTransition,
    ProposalNotFound,
    SimulatedExecutor,
    analyst_actor,
)

RANGE_HOSTS = {"web-01", "db-01", "ws-01", "sink-01"}


def make_proposal(pid: str = "PRP-0001", target: str = "web-01", **kw) -> ContainmentProposal:
    return ContainmentProposal(
        id=pid,
        incident_id=kw.pop("incident_id", "INC-0001"),
        target=target,
        rationale=kw.pop("rationale", "web-01 runs attacker commands (A1, A2)"),
        alert_ids=kw.pop("alert_ids", ["1763817635.1", "1763817636.2"]),
        created_at=datetime(2026, 11, 22, 14, 0, tzinfo=timezone.utc),
        **kw,
    )


@pytest.fixture
def executor() -> SimulatedExecutor:
    return SimulatedExecutor()


@pytest.fixture
def gate(executor: SimulatedExecutor) -> ApprovalGate:
    return ApprovalGate(RANGE_HOSTS, executor, AuditLog())


def kinds(gate: ApprovalGate) -> list[str]:
    return [e.kind for e in gate.audit.events]


# ------------------------------------------------------------ nothing without approval


def test_submit_allowlisted_target_is_pending_and_executes_nothing(gate, executor):
    p = gate.submit(make_proposal())
    assert p.status == "pending"
    assert executor.calls == []
    assert gate.isolated_hosts == frozenset()
    assert kinds(gate) == ["proposal_created"]


def test_no_method_other_than_approve_calls_the_executor(gate, executor):
    gate.submit(make_proposal("PRP-1"))
    gate.submit(make_proposal("PRP-2", target="db-01"))
    gate.reject("PRP-2", "alice", "false positive")
    gate.get("PRP-1")
    _ = gate.proposals, gate.isolated_hosts, gate.active_proposal_for("web-01")
    assert executor.calls == []
    gate.approve("PRP-1", "alice")
    assert executor.calls == [("isolate", "web-01")]


def test_target_outside_the_range_is_refused_and_never_executed(gate, executor):
    for i, target in enumerate(["caldera", "10.10.0.200", "wazuh-manager", "8.8.8.8", "web-01; rm -rf /", "WEB-01"]):
        p = gate.submit(make_proposal(f"PRP-{i}", target=target))
        assert p.status == "refused", target
        assert "allowlist" in (p.result or "")
        with pytest.raises(IllegalTransition):
            gate.approve(p.id, "alice")
    assert executor.calls == []
    assert kinds(gate).count("proposal_refused") == 6


def test_approve_rechecks_allowlist_even_if_stored_proposal_was_tampered_with(gate, executor):
    gate.submit(make_proposal(target="web-01"))
    # Simulate a bug or an attack that bypasses submit()'s check by changing the gate's
    # own stored copy after submit(): approve() must still refuse to execute.
    gate._proposals["PRP-0001"].target = "caldera"
    p = gate.approve("PRP-0001", "alice")
    assert p.status == "refused"
    assert executor.calls == []
    assert kinds(gate) == ["proposal_created", "proposal_refused"]


def test_changing_the_callers_object_after_submit_has_no_effect(gate, executor):
    original = make_proposal(target="web-01")
    returned = gate.submit(original)
    original.target = "caldera"  # the gate keeps its own copy
    returned.target = "caldera"
    returned.status = "executed"
    p = gate.approve("PRP-0001", "alice")
    assert p.status == "executed"
    assert executor.calls == [("isolate", "web-01")]


def test_allowlist_cannot_be_widened_from_outside(executor):
    allow = {"web-01"}
    gate = ApprovalGate(allow, executor, AuditLog())
    allow.add("caldera")  # mutating the caller's set must not change the gate
    assert gate.submit(make_proposal(target="caldera")).status == "refused"


def test_unknown_action_is_refused(gate, executor):
    p = make_proposal()
    p.action = "shutdown_host"  # not a valid action; pydantic does not re-validate assignments
    assert gate.submit(p).status == "refused"
    assert executor.calls == []


def test_submitted_status_is_ignored_gate_owns_it(gate, executor):
    p = gate.submit(make_proposal(status="executed", decided_by="analyst:mallory"))
    assert p.status == "pending" and p.decided_by is None
    assert executor.calls == []


# ----------------------------------------------------------------- approval flow


def test_approve_executes_once_and_records_who_and_when(gate, executor):
    gate.submit(make_proposal())
    p = gate.approve("PRP-0001", "alice")
    assert p.status == "executed"
    assert p.decided_by == "analyst:alice"
    assert p.decided_at is not None and p.decided_at.tzinfo is not None
    assert "web-01" in (p.result or "")
    assert executor.calls == [("isolate", "web-01")]
    assert gate.isolated_hosts == frozenset({"web-01"})
    assert kinds(gate) == ["proposal_created", "approved", "executed"]


def test_double_approve_does_not_execute_twice(gate, executor):
    gate.submit(make_proposal())
    gate.approve("PRP-0001", "alice")
    with pytest.raises(IllegalTransition):
        gate.approve("PRP-0001", "bob")
    assert executor.calls == [("isolate", "web-01")]


def test_concurrent_approvals_execute_exactly_once(gate, executor):
    gate.submit(make_proposal())
    results: list[str] = []

    def press_approve():
        try:
            gate.approve("PRP-0001", "alice")
            results.append("ok")
        except IllegalTransition:
            results.append("409")

    threads = [threading.Thread(target=press_approve) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1 and results.count("409") == 9
    assert executor.calls == [("isolate", "web-01")]


def test_reject_then_approve_fails(gate, executor):
    gate.submit(make_proposal())
    p = gate.reject("PRP-0001", "alice", "it is the backup job")
    assert p.status == "rejected" and p.result == "it is the backup job"
    with pytest.raises(IllegalTransition):
        gate.approve("PRP-0001", "alice")
    assert executor.calls == []
    assert kinds(gate) == ["proposal_created", "rejected"]


def test_revert_reconnects_the_host(gate, executor):
    gate.submit(make_proposal())
    gate.approve("PRP-0001", "alice")
    p = gate.revert("PRP-0001", "bob")
    assert p.status == "reverted"
    assert p.decided_by == "analyst:alice"  # the approval decision is kept
    assert executor.calls == [("isolate", "web-01"), ("reconnect", "web-01")]
    assert gate.isolated_hosts == frozenset()
    assert kinds(gate) == ["proposal_created", "approved", "executed", "reverted"]
    assert gate.audit.events[-1].actor == "analyst:bob"


def test_revert_needs_an_executed_proposal(gate, executor):
    gate.submit(make_proposal())
    with pytest.raises(IllegalTransition):
        gate.revert("PRP-0001", "alice")
    assert executor.calls == []


def test_execution_failure_is_recorded_not_raised():
    executor = SimulatedExecutor(fail_hosts={"web-01"})
    gate = ApprovalGate(RANGE_HOSTS, executor, AuditLog())
    gate.submit(make_proposal())
    p = gate.approve("PRP-0001", "alice")
    assert p.status == "failed" and "simulated failure" in (p.result or "")
    assert gate.isolated_hosts == frozenset()
    assert kinds(gate) == ["proposal_created", "approved", "execution_failed"]


def test_failed_reconnect_keeps_host_isolated(gate, executor):
    gate.submit(make_proposal())
    gate.approve("PRP-0001", "alice")
    executor.fail_hosts.add("web-01")
    p = gate.revert("PRP-0001", "alice")
    assert p.status == "executed" and "reconnect failed" in (p.result or "")
    assert gate.isolated_hosts == frozenset({"web-01"})
    assert kinds(gate)[-1] == "execution_failed"


def test_unknown_proposal(gate):
    with pytest.raises(ProposalNotFound):
        gate.approve("PRP-9999", "alice")
    with pytest.raises(ProposalNotFound):
        gate.get("PRP-9999")


def test_resubmitting_the_same_id_is_a_no_op(gate):
    gate.submit(make_proposal())
    gate.submit(make_proposal())
    assert len(gate.proposals) == 1
    assert kinds(gate) == ["proposal_created"]


def test_active_proposal_for_target(gate):
    assert gate.active_proposal_for("web-01") is None
    gate.submit(make_proposal())
    assert gate.active_proposal_for("web-01").id == "PRP-0001"
    gate.approve("PRP-0001", "alice")
    assert gate.active_proposal_for("web-01").status == "executed"
    gate.revert("PRP-0001", "alice")
    assert gate.active_proposal_for("web-01") is None


def test_listeners_get_every_transition_with_its_audit_events(executor):
    seen: list[tuple[str, list[str]]] = []
    gate = ApprovalGate(RANGE_HOSTS, executor, AuditLog(), on_change=lambda p, evs: seen.append((p.status, [e.kind for e in evs])))
    gate.submit(make_proposal())
    gate.approve("PRP-0001", "alice")
    gate.revert("PRP-0001", "alice")
    assert seen == [
        ("pending", ["proposal_created"]),
        ("executed", ["approved", "executed"]),
        ("reverted", ["reverted"]),
    ]


def test_broken_listener_does_not_undo_the_transition(executor):
    def boom(p, evs):
        raise RuntimeError("listener bug")

    gate = ApprovalGate(RANGE_HOSTS, executor, AuditLog(), on_change=boom)
    gate.submit(make_proposal())
    assert gate.approve("PRP-0001", "alice").status == "executed"


def test_analyst_actor_is_trimmed():
    assert analyst_actor("  alice  ") == "analyst:alice"
    assert analyst_actor("") == "analyst:unknown"
    assert len(analyst_actor("x" * 500)) == len("analyst:") + 64


# ---------------------------------------------------------------------- audit log


def test_audit_log_is_append_only_jsonl_with_timestamps(tmp_path, executor):
    path = tmp_path / "copilot" / "audit.jsonl"  # parent folder is created
    gate = ApprovalGate(RANGE_HOSTS, executor, AuditLog(path))
    gate.submit(make_proposal())
    gate.submit(make_proposal("PRP-0002", target="caldera"))
    gate.approve("PRP-0001", "alice")
    gate.revert("PRP-0001", "alice")

    lines = path.read_text(encoding="utf-8").splitlines()
    events = [AuditEvent.model_validate_json(line) for line in lines]
    assert [e.kind for e in events] == [
        "proposal_created",
        "proposal_created",
        "proposal_refused",
        "approved",
        "executed",
        "reverted",
    ]
    assert all(e.ts.tzinfo is not None for e in events)
    assert [e.ts for e in events] == sorted(e.ts for e in events)
    assert AuditLog.read(path) == events == gate.audit.events

    # A new AuditLog on the same file appends; it never truncates.
    AuditLog(path).record("rejected", make_proposal("PRP-0003"), "analyst:bob", "test")
    assert len(path.read_text(encoding="utf-8").splitlines()) == len(lines) + 1


# ------------------------------------------------------------------ docker executor


class FakeRun:
    """Stands in for subprocess.run and records each call."""

    def __init__(self, returncode: int = 0, stderr: str = "") -> None:
        self.calls: list[tuple[list[str], dict]] = []
        self.returncode, self.stderr = returncode, stderr

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, self.returncode, stdout="", stderr=self.stderr)


def make_docker() -> DockerExecutor:
    return DockerExecutor(
        network="soc-lab_range",
        containers={"web-01": "soc-lab-web-01-1"},
        ips={"web-01": "10.10.0.11"},
    )


def test_docker_executor_builds_argument_lists_without_a_shell(monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(subprocess, "run", fake)
    docker = make_docker()

    assert "soc-lab-web-01-1" in docker.isolate("web-01")
    docker.reconnect("web-01")

    assert [argv for argv, _ in fake.calls] == [
        ["docker", "network", "disconnect", "soc-lab_range", "soc-lab-web-01-1"],
        ["docker", "network", "connect", "--ip", "10.10.0.11", "soc-lab_range", "soc-lab-web-01-1"],
    ]
    for _, kwargs in fake.calls:
        assert not kwargs.get("shell")
        assert kwargs.get("timeout")


def test_docker_executor_refuses_unknown_hosts_without_running_anything(monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(subprocess, "run", fake)
    docker = make_docker()
    with pytest.raises(ExecutionError):
        docker.isolate("caldera")
    with pytest.raises(ExecutionError):
        docker.reconnect("db-01")
    assert fake.calls == []


def test_docker_failure_becomes_a_failed_proposal(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeRun(returncode=1, stderr="Error: No such container"))
    gate = ApprovalGate({"web-01"}, make_docker(), AuditLog())
    gate.submit(make_proposal())
    p = gate.approve("PRP-0001", "alice")
    assert p.status == "failed" and "No such container" in (p.result or "")


def test_docker_missing_binary_is_an_execution_error(monkeypatch):
    def missing(argv, **kwargs):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(ExecutionError):
        make_docker().isolate("web-01")
