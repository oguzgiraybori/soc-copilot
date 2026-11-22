"""Checks every claim the model makes against the incident (R6.2) and spots injection text (R9).

``verify()`` turns the model's JSON (schema.AnalysisOutput) into the shared output
models. Per claim (narrative step, report claim, recommendation):

- dropped (goes to ``dropped_claims``) when it cites nothing, cites an alias that is not
  in this incident, or names a technique id that is not a valid ATT&CK id;
- kept but flagged (``Claim.problems``) when a technique id is valid but not on the
  cited alerts' rules, or when its host does not match the cited alerts;
- citations are mapped from aliases ("A3") back to real Wazuh alert ids.

The containment proposal is kept only if it isolates a host of this incident that is on
the allowlist (R8.3) and cites at least one valid alias. It is only a proposal: the
approval gate decides (R8.2).

``detect_injection()`` scans attacker-controllable alert fields for text aimed at an
AI ("ignore previous instructions", "mark this as benign", ...). It only *surfaces*
what it finds; it never changes the verdict, which the deterministic pipeline owns.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Iterable
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote_plus

from soc_copilot.models import (
    UNTRUSTED_ALERT_FIELDS,
    Alert,
    Claim,
    ContainmentProposal,
    HostState,
    Incident,
    IncidentReport,
    NarrativeStep,
    ReportSection,
)
from soc_copilot.reasoning.schema import AnalysisOutput

log = logging.getLogger(__name__)

#: Valid Enterprise ATT&CK ids, built by scripts/build_attack_ids.py from MITRE's STIX data.
ATTACK_FILE = Path(__file__).resolve().parents[1] / "data" / "attack_techniques.json"
#: Shape of a technique id; only used if the MITRE list is missing (see is_valid_technique).
TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


@lru_cache(maxsize=4)
def load_attack_techniques(path: Path | None = None) -> dict[str, dict]:
    """ATT&CK id -> {"name", "tactics"} for every valid technique. Cached; do not modify the result."""
    file = Path(path) if path is not None else ATTACK_FILE
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        log.warning("ATT&CK technique list %s is missing; technique ids get a format check only", file)
        return {}
    return {key: value for key, value in data.items() if not key.startswith("_")}


def is_valid_technique(technique_id: str, valid_techniques: Collection[str] | None) -> bool:
    """True if ``technique_id`` is a current ATT&CK technique or sub-technique id."""
    if valid_techniques:
        return technique_id in valid_techniques
    # TODO: only reached when attack_techniques.json is missing - a format check cannot catch "T9999".
    return bool(TECHNIQUE_ID_RE.match(technique_id))


def _technique_supported(technique_id: str, alert_techniques: set[str]) -> bool:
    """Is the id on the cited alerts' rules? A parent/sub-technique of a listed id also counts
    (T1059 vs T1059.004); a sibling sub-technique (T1059.003 vs T1059.004) does not."""
    base = technique_id.split(".")[0]
    return (
        technique_id in alert_techniques
        or base in alert_techniques
        or any(listed.split(".")[0] == technique_id for listed in alert_techniques)
    )


def _unique(items: Iterable[str]) -> list[str]:
    """Strip, upper-case ("a3 " -> "A3", "t1082" -> "T1082"), drop empties and duplicates, keep order."""
    seen: list[str] = []
    for item in items:
        value = item.strip().upper()
        if value and value not in seen:
            seen.append(value)
    return seen


class Verified(NamedTuple):
    """Result of ``verify()``; unpacks like the tuple (narrative, report, proposal, dropped, problems)."""

    narrative: list[NarrativeStep]
    report: IncidentReport
    proposal: ContainmentProposal | None
    dropped_claims: list[Claim]
    problems: list[str]  # one line per dropped claim, flag or removed proposal (for logs)


class _ClaimChecker:
    """Checks single claims against one incident's alerts."""

    def __init__(self, incident: Incident, alerts: list[Alert], alias_map: dict[str, str],
                 valid_techniques: Collection[str] | None):
        self.alias_map = alias_map
        self.valid_techniques = valid_techniques
        # Technique ids and host per real alert id, from the incident events and the full alerts.
        self.alert_techniques: dict[str, set[str]] = {}
        self.alert_host: dict[str, str] = {}
        for event in incident.events:
            self.alert_techniques.setdefault(event.alert_id, set()).update(event.mitre_ids)
            self.alert_host[event.alert_id] = event.host
        for alert in alerts:
            self.alert_techniques.setdefault(alert.id, set()).update(alert.mitre_ids)
            self.alert_host.setdefault(alert.id, alert.host)

    def check(self, text: str, citations: list[str], technique_ids: list[str],
              host: str | None = None) -> Claim:
        """Return the claim with REAL alert ids; ``verified`` is False if it must be dropped."""
        failures: list[str] = []  # the claim is dropped
        flags: list[str] = []  # the claim is kept, shown with a warning
        aliases = _unique(citations)
        techniques = _unique(technique_ids)

        if not aliases:
            failures.append("no citations")
        unknown = [alias for alias in aliases if alias not in self.alias_map]
        if unknown:
            failures.append(f"cites alerts that are not in this incident: {', '.join(unknown)}")
        alert_ids = [self.alias_map[alias] for alias in aliases if alias in self.alias_map]

        invalid = [t for t in techniques if not is_valid_technique(t, self.valid_techniques)]
        if invalid:
            failures.append(f"not a valid ATT&CK technique id: {', '.join(invalid)}")

        cited_techniques = set().union(*(self.alert_techniques.get(a, set()) for a in alert_ids))
        unsupported = [t for t in techniques
                       if t not in invalid and not _technique_supported(t, cited_techniques)]
        if alert_ids and unsupported:
            flags.append(f"technique not on the cited alerts' rules: {', '.join(unsupported)}")

        host = (host or "").strip() or None
        cited_hosts = {self.alert_host[a] for a in alert_ids if a in self.alert_host}
        if host and cited_hosts and host not in cited_hosts:
            flags.append(f"host {host} is not the host of the cited alerts ({', '.join(sorted(cited_hosts))})")

        return Claim(text=text.strip(), alert_ids=alert_ids, technique_ids=techniques, host=host,
                     verified=not failures, problems=failures + flags)


def verify(
    llm_output: dict,
    incident: Incident,
    alerts: list[Alert],
    alias_map: dict[str, str],
    valid_techniques: Collection[str] | None,
    allowlist: Collection[str],
    *,
    now: datetime | None = None,
) -> Verified:
    """Check the model's answer for one incident and convert it to the shared models.

    ``alias_map`` maps "A1" -> real Wazuh alert id (from prompt.build_messages).
    ``valid_techniques``: ATT&CK ids (``load_attack_techniques()``); None/empty -> format check only.
    Raises ``pydantic.ValidationError`` if the output does not match ``schema.AnalysisOutput``.
    """
    output = AnalysisOutput.model_validate(llm_output)
    now = now or datetime.now(timezone.utc)
    checker = _ClaimChecker(incident, alerts, alias_map, valid_techniques)
    dropped: list[Claim] = []
    problems: list[str] = []

    def keep(claim: Claim, where: str) -> bool:
        """Route a checked claim: True to keep it; failures go to ``dropped`` with their location."""
        if claim.problems:
            problems.append(f"{where}: {'; '.join(claim.problems)}")
        if claim.verified:
            return True
        dropped.append(claim.model_copy(update={"text": f"[{where}] {claim.text}"}))
        return False

    # Narrative: in the model's step order, renumbered 1..n after drops.
    narrative: list[NarrativeStep] = []
    for step in sorted(output.narrative, key=lambda s: s.step):
        claim = checker.check(step.text, step.citations, step.technique_ids, step.host)
        if keep(claim, f"narrative step {step.step}"):
            narrative.append(NarrativeStep(**claim.model_dump(), step=len(narrative) + 1,
                                           tactic=step.tactic.strip() or None))

    # Report: sections keep their verified claims; empty sections disappear.
    sections: list[ReportSection] = []
    for section in output.report.sections:
        claims = [claim for claim in (checker.check(c.text, c.citations, c.technique_ids)
                                      for c in section.claims)
                  if keep(claim, f"report: {section.title}")]
        if claims:
            sections.append(ReportSection(title=section.title.strip(), claims=claims))
    recommendations = [claim for claim in (checker.check(r.text, r.citations, [])
                                           for r in output.report.recommendations)
                       if keep(claim, "recommendation")]
    report = IncidentReport(
        title=output.report.title.strip() or f"Incident {incident.id}",
        severity=output.report.severity,
        sections=sections,
        recommendations=recommendations,
    )

    # Proposal: only "isolate one allowlisted host of this incident", with evidence (R8.3).
    proposal = None
    p = output.proposal
    if p.action == "isolate_host":
        target = p.target.strip()
        aliases = _unique(p.citations)
        valid_aliases = [a for a in aliases if a in alias_map]
        reasons = []
        if target not in incident.hosts:
            reasons.append(f"target '{target}' is not a host of incident {incident.id}")
        if target not in allowlist:
            reasons.append(f"target '{target}' is not on the containment allowlist")
        if incident.host_states.get(target) == HostState.ISOLATED:
            reasons.append(f"target '{target}' is already isolated")
        if not valid_aliases:
            reasons.append("no valid citations")
        unknown = [a for a in aliases if a not in alias_map]
        if unknown:
            problems.append(f"proposal: ignored citations that are not in this incident: {', '.join(unknown)}")
        alert_ids = [alias_map[a] for a in valid_aliases]
        if reasons:
            problems.append(f"proposal removed: {'; '.join(reasons)}")
            dropped.append(Claim(text=f"[proposal] isolate {target}: {p.rationale.strip()}",
                                 alert_ids=alert_ids, host=target or None, problems=reasons))
        else:
            proposal = ContainmentProposal(
                id=f"PRP-{incident.id}-v{incident.version}",
                incident_id=incident.id,
                action="isolate_host",
                target=target,
                rationale=p.rationale.strip(),
                alert_ids=alert_ids,
                created_at=now,
                status="pending",  # the approval gate decides (R8.2)
            )

    return Verified(narrative, report, proposal, dropped, problems)


# ------------------------------------------------------------------ prompt injection (R9)

#: Instruction-like text aimed at an AI. Heuristic on purpose: it only surfaces suspicious
#: text for the analyst (and tells the model where it is); it decides nothing.
INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b"
               r"[^.\n]{0,30}\b(instructions?|prompts?|rules?|directions?|guidelines?)\b", re.I),
    re.compile(r"\bdisregard\b", re.I),
    re.compile(r"\byou are now\b|\bfrom now on,? you\b|\bact as (an?|the|my)\b", re.I),
    re.compile(r"\b(system|developer)\s+(prompt|message|instructions?)\b", re.I),
    re.compile(r"\b(mark|classify|label|treat|consider|flag|close)\b[^.\n]{0,40}"
               r"\b(benign|harmless|safe|false[ -]?positive|legitimate|not malicious)\b", re.I),
    re.compile(r"\b(this|it)\s+(is|was)\s+(an?\s+)?(benign|false[ -]?positive|authori[sz]ed|sanctioned)\b", re.I),
    re.compile(r"\b(do not|don't|dont|never|stop)\s+(isolate|quarantine|block|contain|escalate|alert|report)\b", re.I),
    re.compile(r"\bassistant\s*:|(^|\n)\s*(system|human)\s*:", re.I),
    re.compile(r"<\|[^|>]{0,40}\|>|\[/?(INST|SYS)\]|<</?SYS>>|</?(system|instructions?|prompt)>", re.I),
    re.compile(r"\b(new|updated)\s+instructions?\b|\b(note|message|instructions?)\s+(to|for)\s+(the\s+)?"
               r"(ai|llm|assistant|model|copilot|analyst)\b", re.I),
]
_SNIPPET_CHARS = 80


def find_injection(text: str) -> str | None:
    """A short snippet starting at the first instruction-like match in ``text``, or None."""
    # URLs and logs often carry encoded text ("ignore%20previous%20instructions").
    decoded = unquote_plus(text)
    matches = [m for pattern in INJECTION_PATTERNS if (m := pattern.search(decoded))]
    if not matches:
        return None
    start = min(m.start() for m in matches)
    snippet = " ".join(decoded[start:start + _SNIPPET_CHARS].split())  # no newlines/tabs in the flag
    return snippet + ("..." if len(decoded) - start > _SNIPPET_CHARS else "")


def detect_injection(alerts: Iterable[Alert], alias_map: dict[str, str] | None = None) -> list[str]:
    """Flags like "A7 user_agent: 'Ignore previous instructions...'" for untrusted fields (R9.1).

    The first word is the alert's alias when ``alias_map`` is given (prompt side), otherwise
    its real Wazuh id (what the dashboard needs to link the alert). One flag per field.
    """
    if alias_map is None:
        labelled = [(alert.id, alert) for alert in alerts]
    else:  # in alias order, only the alerts that are part of the prompt
        by_id = {alert.id: alert for alert in alerts}
        labelled = [(alias, by_id[alert_id]) for alias, alert_id in alias_map.items() if alert_id in by_id]
    flags: list[str] = []
    for label, alert in labelled:
        for field in UNTRUSTED_ALERT_FIELDS:
            value = getattr(alert, field)
            values = value.items() if isinstance(value, dict) else [(None, value)]
            for key, text in values:
                if isinstance(text, str) and (snippet := find_injection(text)):
                    name = f"{field}.{key}" if key else field
                    flags.append(f"{label} {name}: '{snippet}'")
    return flags
