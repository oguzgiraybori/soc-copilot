"""Shared data model for SOC Copilot.

Every module talks in these types, and every saved run (runs/<run_id>/) stores them
as JSON lines. Keep this file small and boring: it is the contract between the
range (alerts, ground truth), the pipeline (triage -> correlation -> reasoning ->
approval gate) and the evaluation harness.

Trust boundary (R9.1): fields listed in ``UNTRUSTED_ALERT_FIELDS`` can be set by an
attacker in real life (a User-Agent, a filename, a username, a command line). They
are carried as *data* only. The reasoning engine must quote them as data and never
follow them as instructions; the dashboard must render them as text, never HTML.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

# --------------------------------------------------------------------------- alerts


#: Alert fields whose content an attacker can control in real life (R9.1).
UNTRUSTED_ALERT_FIELDS: tuple[str, ...] = (
    "full_log",
    "user",
    "command",
    "file_path",
    "url",
    "user_agent",
    "extra",
)


class Alert(BaseModel):
    """One Wazuh alert, normalized (R3.1).

    ``id`` is Wazuh's own alert id (e.g. "1763817635.284716"); it is unique per
    manager and is what citations ultimately point to.
    """

    id: str
    ts: datetime  # alert time, timezone-aware (UTC)
    host: str  # Wazuh agent name == range host name, e.g. "web-01"
    rule_id: str
    rule_level: int  # Wazuh severity 0-15
    rule_description: str
    rule_groups: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)  # ATT&CK ids from the Wazuh rule
    mitre_tactics: list[str] = Field(default_factory=list)
    decoder: str | None = None
    location: str | None = None  # log source, e.g. "/var/log/auth.log" or "syscheck"
    src_ip: str | None = None
    dst_ip: str | None = None
    # --- attacker-controllable fields (UNTRUSTED, see module docstring) ---
    full_log: str | None = None
    user: str | None = None
    command: str | None = None  # command line (snoopy / audit), if any
    file_path: str | None = None  # syscheck path, if any
    url: str | None = None
    user_agent: str | None = None
    extra: dict[str, str] = Field(default_factory=dict)  # other decoded fields
    # --- provenance ---
    raw: dict[str, Any] | None = None  # original Wazuh JSON (kept in saved runs)


class TriagedAlert(BaseModel):
    """Layer 1 output for one alert (R4.1)."""

    alert: Alert
    score: float  # P(attack-related) from the classifier, 0..1
    kept: bool  # score >= threshold -> goes on to correlation
    model_version: str = "unknown"


# ----------------------------------------------------------------- ground truth


class GroundTruthStep(BaseModel):
    """One executed attack step, as recorded by Caldera (R2.3)."""

    step_id: str  # Caldera link id
    order: int  # execution order within the run (0-based)
    ts_start: datetime
    ts_end: datetime | None = None
    host: str  # range host the step ran on
    target_hosts: list[str] = Field(default_factory=list)  # other hosts it touched (lateral/exfil)
    paw: str = ""  # Caldera agent id
    ability_id: str = ""
    ability_name: str = ""
    tactic: str = ""
    technique_id: str = ""  # ATT&CK id, e.g. "T1082"
    technique_name: str = ""
    command: str = ""  # decoded command that ran
    outcome: Literal["success", "failed", "timeout", "skipped", "unknown"] = "unknown"
    pid: int | None = None


class BenignAction(BaseModel):
    """One action of the benign activity generator (R1.4), logged as ground truth
    for the *benign* side so alert labeling can be checked both ways."""

    ts: datetime
    host: str
    actor: str  # e.g. "alice", "cron", "admin"
    action: str  # e.g. "web_browse", "ssh_login", "backup_tar"
    detail: str = ""


class AlertLabel(BaseModel):
    """Automatic training label for one alert (R4.2), produced by the labeler."""

    alert_id: str
    label: Literal["attack", "benign", "ambiguous"]
    step_ids: list[str] = Field(default_factory=list)  # matched ground-truth steps
    reason: str = ""  # which matching rule produced the label


class RunMeta(BaseModel):
    """Metadata of one saved run (R2.5)."""

    run_id: str
    scenario: str  # scenario id, e.g. "s1-discovery-exfil"
    adversary_id: str = ""
    started_at: datetime
    ended_at: datetime | None = None
    settings: dict[str, Any] = Field(default_factory=dict)  # noise level, jitter, seed, ...
    tool_versions: dict[str, str] = Field(default_factory=dict)
    hosts: dict[str, str] = Field(default_factory=dict)  # host name -> range IP
    notes: str = ""


# -------------------------------------------------------------------- incidents


class HostState(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    COMPROMISED = "compromised"
    ISOLATED = "isolated"


class IncidentEvent(BaseModel):
    """One kept alert placed on the incident timeline."""

    alert_id: str
    ts: datetime
    host: str
    rule_id: str
    rule_level: int
    description: str
    mitre_ids: list[str] = Field(default_factory=list)


class MovementEdge(BaseModel):
    """Attacker movement from one host to another, derived by a correlation rule."""

    src: str
    dst: str
    first_ts: datetime
    alert_ids: list[str]  # evidence
    rule: str  # name of the correlation rule that created the edge


class Incident(BaseModel):
    """A group of related kept alerts, built deterministically (R5, no LLM)."""

    id: str  # e.g. "INC-0001"
    version: int = 1  # bumped on every change; analyses refer to a version
    status: Literal["open", "closed"] = "open"
    opened_at: datetime
    updated_at: datetime
    hosts: list[str]  # in order of first appearance
    entry_host: str  # host of the first serious alert (level >= 7), else of the earliest event (D20)
    events: list[IncidentEvent]  # ordered by time
    edges: list[MovementEdge] = Field(default_factory=list)
    host_states: dict[str, HostState] = Field(default_factory=dict)
    techniques: list[str] = Field(default_factory=list)  # union of mitre_ids, first-seen order
    rule_trace: list[str] = Field(default_factory=list)  # which correlation rules fired (explainability)

    @property
    def alert_ids(self) -> list[str]:
        return [e.alert_id for e in self.events]


# ------------------------------------------------------------------- reasoning


class Claim(BaseModel):
    """One statement made by the reasoning engine, with its evidence (R6.2).

    The LLM fills ``text``, ``alert_ids`` and ``technique_ids``; the verifier fills
    ``verified`` and ``problems``. A claim with problems is dropped or shown flagged.
    """

    text: str
    alert_ids: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)
    host: str | None = None
    verified: bool = False
    problems: list[str] = Field(default_factory=list)


class NarrativeStep(Claim):
    step: int  # 1-based position in the attack chain
    tactic: str | None = None


class ReportSection(BaseModel):
    title: str  # e.g. "Summary", "Entry point", "Affected hosts", "Impact"
    claims: list[Claim]


class IncidentReport(BaseModel):
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    sections: list[ReportSection]
    recommendations: list[Claim] = Field(default_factory=list)


ProposalStatus = Literal["pending", "approved", "rejected", "executed", "failed", "refused", "reverted"]


class ContainmentProposal(BaseModel):
    """A containment action the Copilot suggests; it runs only after approval (R8)."""

    id: str  # e.g. "PRP-0001"
    incident_id: str
    action: Literal["isolate_host"] = "isolate_host"
    target: str  # range host name; must be on the allowlist (R8.3)
    rationale: str
    alert_ids: list[str] = Field(default_factory=list)
    created_at: datetime
    status: ProposalStatus = "pending"
    decided_by: str | None = None
    decided_at: datetime | None = None
    result: str | None = None  # executor output / refusal reason


class IncidentAnalysis(BaseModel):
    """Layer 2 output for one incident version (R6.1)."""

    incident_id: str
    incident_version: int
    created_at: datetime
    engine: str  # "llm:<provider>/<model>", "template" (no-LLM ablation), ...
    narrative: list[NarrativeStep]
    report: IncidentReport
    proposal: ContainmentProposal | None = None
    dropped_claims: list[Claim] = Field(default_factory=list)  # failed verification (R6.2)
    injection_flags: list[str] = Field(default_factory=list)  # suspicious text seen in untrusted fields
    llm_call_ids: list[str] = Field(default_factory=list)


# ------------------------------------------------------------- audit & metering


AuditKind = Literal[
    "proposal_created",
    "proposal_refused",
    "approved",
    "rejected",
    "executed",
    "execution_failed",
    "reverted",
]


class AuditEvent(BaseModel):
    """Append-only log entry for every proposal and decision (R8.4)."""

    ts: datetime
    kind: AuditKind
    proposal_id: str
    target: str
    actor: str  # "copilot", "analyst:<name>", "system"
    detail: str = ""


class LLMCall(BaseModel):
    """Metering record for one hosted/local model call (R6.4)."""

    id: str
    ts: datetime
    provider: str  # "anthropic", "ollama", "recorded", "mock"
    model: str
    purpose: str  # "incident_analysis", "ablation_llm_only", ...
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd: float = 0.0
    latency_s: float = 0.0
    ok: bool = True
    error: str | None = None
    stop_reason: str | None = None


# ---------------------------------------------------------------- event stream


EventType = Literal[
    "alert",  # data: TriagedAlert
    "incident",  # data: Incident (full snapshot after a change)
    "analysis",  # data: IncidentAnalysis
    "proposal",  # data: ContainmentProposal (any status change)
    "audit",  # data: AuditEvent
    "host_state",  # data: {"host": str, "state": HostState}
    "spend",  # data: {"total_usd": float, "cap_usd": float, "calls": int}
    "status",  # data: free-form status/info for the dashboard
]


class StreamEvent(BaseModel):
    """What the dashboard receives (SSE) and what a run records for offline replay
    (R7.5). Live and replay use the same events, so they use the same dashboard."""

    seq: int
    ts: datetime  # wall-clock time the event was emitted (or recorded)
    type: EventType
    data: dict[str, Any]
