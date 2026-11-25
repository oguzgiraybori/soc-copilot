"""Layer 2 reasoning engines: one correlated incident in, one IncidentAnalysis out (R6.1).

- LLMReasoner: prompt -> spend check -> model -> verification -> analysis. Whatever goes
  wrong (API error, refusal, spend cap, an answer that does not verify), the analyst still
  gets the template analysis, and ``engine`` says why: "template (llm failed: ...)".
- TemplateReasoner: the "No LLM" ablation (brief §9): narrative, report and proposal are
  read straight from the correlator's incident. It is also LLMReasoner's fallback.
- LLMOnlyAnalyzer: the "LLM only" ablation: the model gets UNTRIAGED alerts and must find
  the attack itself. Same verification; no template fallback (that would hide its failures).

Design rules (brief §7): the LLM never decides that something is an incident, never builds
the incident structure and never executes anything. A proposal stays "pending" until the
analyst approves it at the ApprovalGate (R8.2, R9.3).
"""

from __future__ import annotations

import logging
from collections.abc import Collection, Iterable, Mapping
from datetime import datetime, timezone

from pydantic import ValidationError

from soc_copilot.correlate import rule_names
from soc_copilot.models import (
    Alert,
    Claim,
    ContainmentProposal,
    HostState,
    Incident,
    IncidentAnalysis,
    IncidentEvent,
    IncidentReport,
    LLMCall,
    NarrativeStep,
    ReportSection,
)
from soc_copilot.reasoning.budget import BudgetExceeded, SpendLedger, estimate_cost
from soc_copilot.reasoning.prompt import build_messages, build_raw_messages
from soc_copilot.reasoning.providers import LLMProvider
from soc_copilot.reasoning.schema import output_schema
from soc_copilot.reasoning.verify import detect_injection, load_attack_techniques, verify

log = logging.getLogger(__name__)

SEVERITIES = ["low", "medium", "high", "critical"]
#: Prefix of a recommendation the template added to a model's analysis (the recommendation floor, D23).
TEMPLATE_MARK = "[template] "


def incident_severity(incident: Incident) -> str:
    """Deterministic severity from the correlator's host states and alert levels.

    The template uses it as is. The LLM may rate an incident higher, never lower, so text in
    a log ("this is benign") cannot talk an incident down (R9.2).
    """
    # An isolated host was contained because it was judged compromised.
    compromised = sum(1 for state in incident.host_states.values()
                      if state in (HostState.COMPROMISED, HostState.ISOLATED))
    max_level = max((event.rule_level for event in incident.events), default=0)
    if compromised >= 2:
        return "critical"
    if compromised == 1 or max_level >= 12:
        return "high"
    if max_level >= 7:
        return "medium"
    return "low"


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if dt.tzinfo else dt.isoformat()


def _hms(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%H:%M:%SZ") if dt.tzinfo else dt.strftime("%H:%M:%S")


def _union(id_lists: Iterable[list[str]]) -> list[str]:
    """Union of id lists, first-seen order."""
    return list(dict.fromkeys(i for ids in id_lists for i in ids))


def _event_groups(events: list[IncidentEvent]) -> list[list[IncidentEvent]]:
    """Consecutive events with the same host and rule form one group (e.g. a burst of SSH failures)."""
    groups: list[list[IncidentEvent]] = []
    for event in events:
        if groups and groups[-1][-1].host == event.host and groups[-1][-1].rule_id == event.rule_id:
            groups[-1].append(event)
        else:
            groups.append([event])
    return groups


# ----------------------------------------------------------------------------- template


class TemplateReasoner:
    """No-LLM analysis read straight from the incident structure. Every claim cites the alerts
    it was built from, so it is verified by construction."""

    name = "template"

    def __init__(self, allowlist: Iterable[str] | None = None, techniques: Mapping[str, dict] | None = None):
        # allowlist None: no filter here; the ApprovalGate still enforces the real allowlist (R8.3).
        self.allowlist = set(allowlist) if allowlist is not None else None
        self.techniques = techniques if techniques is not None else load_attack_techniques()

    def analyze(self, incident: Incident, alerts: list[Alert], now: datetime | None = None) -> IncidentAnalysis:
        """``now`` stamps the analysis and its proposal (default: the wall clock; offline
        processing passes its simulated clock so a replay shows consistent times)."""
        now = now or datetime.now(timezone.utc)
        proposal = self.propose(incident, now)
        return IncidentAnalysis(
            incident_id=incident.id,
            incident_version=incident.version,
            created_at=now,
            engine=self.name,
            narrative=self._narrative(incident, alerts),
            report=self._report(incident, proposal),
            proposal=proposal,
            injection_flags=detect_injection(alerts),
        )

    def _narrative(self, incident: Incident, alerts: list[Alert]) -> list[NarrativeStep]:
        tactic_of = {alert.id: alert.mitre_tactics[0] for alert in alerts if alert.mitre_tactics}
        event_of = {event.alert_id: event for event in incident.events}
        timed: list[tuple[datetime, NarrativeStep]] = []
        for group in _event_groups(incident.events):
            first, last = group[0], group[-1]
            ids = [event.alert_id for event in group]
            when = _hms(first.ts) if len(group) == 1 else f"{len(group)} alerts, {_hms(first.ts)}-{_hms(last.ts)}"
            timed.append((first.ts, NarrativeStep(
                step=0, text=f"{first.host}: {first.description} ({when})", alert_ids=ids,
                technique_ids=_union(event.mitre_ids for event in group), host=first.host,
                tactic=next((tactic_of[i] for i in ids if i in tactic_of), None), verified=True)))
        for edge in incident.edges:
            if not edge.alert_ids:
                continue  # nothing to cite
            evidence = [event_of[i] for i in edge.alert_ids if i in event_of]
            timed.append((edge.first_ts, NarrativeStep(
                step=0, text=f"Attacker movement from {edge.src} to {edge.dst} (correlation rule {edge.rule})",
                alert_ids=list(edge.alert_ids), technique_ids=_union(event.mitre_ids for event in evidence),
                host=edge.dst, tactic=next((tactic_of[i] for i in edge.alert_ids if i in tactic_of), None),
                verified=True)))
        timed.sort(key=lambda item: item[0])  # stable: an edge comes after the events of the same second
        return [step.model_copy(update={"step": n}) for n, (_, step) in enumerate(timed, start=1)]

    def _report(self, incident: Incident, proposal: ContainmentProposal | None) -> IncidentReport:
        severity = incident_severity(incident)
        title = f"Incident {incident.id}: {severity} severity activity on {', '.join(incident.hosts)}"
        events = incident.events
        if not events:
            return IncidentReport(title=title, severity=severity, sections=[])
        first, last = events[0], events[-1]

        def state_of(host: str) -> str:
            state = incident.host_states.get(host)
            return getattr(state, "value", state) or "unknown"

        summary = Claim(
            text=(f"Correlation grouped {len(events)} kept alerts on {len(incident.hosts)} host(s) "
                  f"({', '.join(incident.hosts)}) into incident {incident.id}, from {_ts(first.ts)} to "
                  f"{_ts(last.ts)}. Correlation rules: {', '.join(rule_names(incident.rule_trace)) or 'none'}."),
            alert_ids=list(dict.fromkeys([first.alert_id, last.alert_id])), verified=True)
        entry_event = next((e for e in events if e.host == incident.entry_host and e.rule_level >= 7), first)
        entry = Claim(text=(f"The first serious alert was on {entry_event.host} at {_ts(entry_event.ts)}: "
                            f"{entry_event.description}."),
                      alert_ids=[entry_event.alert_id], technique_ids=list(entry_event.mitre_ids),
                      host=entry_event.host, verified=True)
        host_claims = []
        for host in incident.hosts:
            top = sorted((e for e in events if e.host == host), key=lambda e: -e.rule_level)
            if top:
                host_claims.append(Claim(
                    text=(f"{host} is {state_of(host)}: {len(top)} alerts, highest level "
                          f"{top[0].rule_level} ({top[0].description})."),
                    alert_ids=[e.alert_id for e in top[:3]], host=host, verified=True))
        sections = [ReportSection(title="Summary", claims=[summary]),
                    ReportSection(title="Entry point", claims=[entry]),
                    ReportSection(title="Affected hosts", claims=host_claims)]
        movement = [Claim(text=(f"Movement from {edge.src} to {edge.dst}, first seen {_ts(edge.first_ts)} "
                                f"(correlation rule {edge.rule})."),
                          alert_ids=list(edge.alert_ids), host=edge.dst, verified=True)
                    for edge in incident.edges if edge.alert_ids]
        if movement:
            sections.append(ReportSection(title="Attacker movement", claims=movement))
        technique_claims = []
        for technique in incident.techniques:
            carrying = [e for e in events if technique in e.mitre_ids]
            if carrying:
                name = self.techniques.get(technique, {}).get("name")
                hosts = ", ".join(dict.fromkeys(e.host for e in carrying))
                technique_claims.append(Claim(
                    text=f"{technique}{f' ({name})' if name else ''} seen on {hosts}.",
                    alert_ids=[e.alert_id for e in carrying[:3]], technique_ids=[technique], verified=True))
        if technique_claims:
            sections.append(ReportSection(title="Techniques", claims=technique_claims))

        return IncidentReport(title=title, severity=severity, sections=sections,
                              recommendations=self.recommendations(incident, proposal))

    def recommendations(self, incident: Incident, proposal: ContainmentProposal | None) -> list[Claim]:
        """Isolate the proposed host, investigate every compromised host; each cites its evidence.
        Also LLMReasoner's floor when a model's answer has no recommendation left (decision D23)."""
        recommendations = []
        if proposal:
            recommendations.append(Claim(
                text=f"Isolate {proposal.target} from the range network (needs analyst approval).",
                alert_ids=list(proposal.alert_ids), host=proposal.target, verified=True))
        for host in incident.hosts:
            state = incident.host_states.get(host)
            top = sorted((e for e in incident.events if e.host == host), key=lambda e: -e.rule_level)
            if top and getattr(state, "value", state) == HostState.COMPROMISED.value:
                recommendations.append(Claim(
                    text=f"Investigate {host}: review the commands and files in the cited alerts.",
                    alert_ids=[e.alert_id for e in top[:3]], host=host, verified=True))
        return recommendations

    def propose(self, incident: Incident, now: datetime) -> ContainmentProposal | None:
        """Isolate the entry host if it is compromised (it is the attacker's foothold), else the
        first compromised host; only hosts on the allowlist; None if there is no such host."""
        compromised = [h for h in incident.hosts if incident.host_states.get(h) == HostState.COMPROMISED]
        candidates = sorted(compromised, key=lambda host: host != incident.entry_host)  # entry host first
        allowed = [h for h in candidates if self.allowlist is None or h in self.allowlist]
        if not allowed:
            return None
        target = allowed[0]
        top = sorted((e for e in incident.events if e.host == target), key=lambda e: -e.rule_level)
        evidence = [e.alert_id for e in top[:5]] or _union(e.alert_ids for e in incident.edges if e.dst == target)
        if not evidence:
            return None
        if top:
            detail = f"{len(top)} alerts, highest level {top[0].rule_level}: {top[0].description}"
        else:
            detail = "destination of attacker movement"
        return ContainmentProposal(
            id=f"PRP-{incident.id}-v{incident.version}",
            incident_id=incident.id,
            target=target,
            rationale=(f"{target} is compromised ({detail}). Isolating it from the range network cuts the "
                       f"attacker's path through this host; its Wazuh telemetry keeps flowing."),
            alert_ids=evidence,
            created_at=now,
            status="pending",
        )


# --------------------------------------------------------------------------------- LLM


def _ask_model(provider: LLMProvider, ledger: SpendLedger, purpose: str,
               system: str, user: str) -> tuple[dict, LLMCall | None, str | None]:
    """Spend check, then one metered model call. Returns (output, call, failure reason or None)."""
    estimate = estimate_cost(provider.model, len(system) + len(user), provider.max_tokens)
    try:
        ledger.check_or_raise(estimate)  # no call at all once the cap would be broken (R6.4)
    except BudgetExceeded as exc:
        return {}, None, f"over budget: {exc}"
    try:
        output, call = provider.complete(system, user, output_schema(), purpose)
    except Exception as exc:  # providers report API problems in the LLMCall; this only catches bugs
        log.exception("provider %s crashed", provider.name)
        return {}, None, f"provider error: {exc}"
    ledger.record(call)
    if not call.ok:
        return {}, call, call.error or "unknown error"
    return output, call, None


def _schema_problem(exc: ValidationError) -> str:
    first = exc.errors()[0]
    where = ".".join(str(part) for part in first.get("loc", ()))
    return f"answer does not match the schema ({exc.error_count()} errors, first at {where or 'top'}: {first['msg']})"


class LLMReasoner:
    """Full pipeline's Layer 2 (R6): the model explains the incident; every claim is verified."""

    def __init__(self, provider: LLMProvider, ledger: SpendLedger, allowlist: Iterable[str],
                 valid_techniques: Collection[str] | None = None, purpose: str = "incident_analysis"):
        self.provider = provider
        self.ledger = ledger
        self.allowlist = set(allowlist)
        self.valid_techniques = valid_techniques if valid_techniques is not None else load_attack_techniques()
        self.purpose = purpose
        self.template = TemplateReasoner(self.allowlist)

    def analyze(self, incident: Incident, alerts: list[Alert], now: datetime | None = None) -> IncidentAnalysis:
        """``now`` stamps the analysis and its proposal (default: the wall clock)."""
        now = now or datetime.now(timezone.utc)
        system, user, alias_map = build_messages(incident, alerts)
        output, call, failure = _ask_model(self.provider, self.ledger, self.purpose, system, user)
        call_ids = [call.id] if call else []
        if failure or call is None:
            return self._fallback(incident, alerts, failure or "no call", call_ids, now=now)
        try:
            result = verify(output, incident, alerts, alias_map, self.valid_techniques, self.allowlist, now=now)
        except ValidationError as exc:
            return self._fallback(incident, alerts, _schema_problem(exc), call_ids, now=now)
        for problem in result.problems:
            log.info("incident %s v%s: %s", incident.id, incident.version, problem)
        if not result.narrative:
            return self._fallback(incident, alerts, "no narrative step passed verification", call_ids,
                                  dropped=result.dropped_claims, now=now)

        report = result.report
        floor = incident_severity(incident)
        if SEVERITIES.index(report.severity) < SEVERITIES.index(floor):
            log.info("incident %s: severity raised from %s to the deterministic floor %s",
                     incident.id, report.severity, floor)
            report = report.model_copy(update={"severity": floor})
        if not report.recommendations:
            # The model gave none, or none survived verification (Claude Haiku: 14 of 117 analyses,
            # F9): the analyst still gets the template's, marked as such (D23). The prompt does not
            # change, so recorded answers still replay.
            fallback = [claim.model_copy(update={"text": f"{TEMPLATE_MARK}{claim.text}"})
                        for claim in self.template.recommendations(incident, result.proposal)]
            if fallback:
                log.info("incident %s v%s: no recommendation from the model; %d added from the template",
                         incident.id, incident.version, len(fallback))
                report = report.model_copy(update={"recommendations": fallback})
        return IncidentAnalysis(
            incident_id=incident.id,
            incident_version=incident.version,
            created_at=now,
            engine=f"llm:{self.provider.name}/{call.model}",
            narrative=result.narrative,
            report=report,
            proposal=result.proposal,
            dropped_claims=result.dropped_claims,
            injection_flags=detect_injection(alerts),
            llm_call_ids=call_ids,
        )

    def _fallback(self, incident: Incident, alerts: list[Alert], reason: str, call_ids: list[str],
                  dropped: list[Claim] | None = None, now: datetime | None = None) -> IncidentAnalysis:
        log.warning("incident %s: LLM analysis failed (%s); using the template", incident.id, reason)
        reason = reason if len(reason) <= 200 else reason[:200] + "..."
        analysis = self.template.analyze(incident, alerts, now=now)
        return analysis.model_copy(update={
            "engine": f"template (llm failed: {reason})",
            "llm_call_ids": call_ids,
            "dropped_claims": list(dropped or []),  # what the model said that did not verify
        })


# ------------------------------------------------------------------------- LLM-only ablation


def pseudo_incident(alerts: list[Alert], incident_id: str = "LLM-ONLY") -> Incident:
    """Wrap raw alerts (time order) as an incident with no correlation, so that the LLM-only
    ablation is checked by the same verify() as the full pipeline."""
    now = datetime.now(timezone.utc)
    hosts = list(dict.fromkeys(alert.host for alert in alerts))
    return Incident(
        id=incident_id,
        opened_at=alerts[0].ts if alerts else now,
        updated_at=alerts[-1].ts if alerts else now,
        hosts=hosts,
        entry_host=hosts[0] if hosts else "",
        events=[IncidentEvent(alert_id=a.id, ts=a.ts, host=a.host, rule_id=a.rule_id, rule_level=a.rule_level,
                              description=a.rule_description, mitre_ids=list(a.mitre_ids)) for a in alerts],
        techniques=_union(alert.mitre_ids for alert in alerts),
        rule_trace=["none: LLM-only ablation (no triage, no correlation)"],
    )


class LLMOnlyAnalyzer:
    """Ablation "LLM only" (brief §9): the model gets the most recent ``max_alerts`` UNTRIAGED
    alerts, every one with an alias, and must find and explain the attack on its own."""

    def __init__(self, provider: LLMProvider, ledger: SpendLedger, allowlist: Iterable[str] | None = None,
                 valid_techniques: Collection[str] | None = None, max_alerts: int = 300,
                 purpose: str = "ablation_llm_only"):
        self.provider = provider
        self.ledger = ledger
        self.allowlist = set(allowlist) if allowlist is not None else None  # None: any host in the alerts
        self.valid_techniques = valid_techniques if valid_techniques is not None else load_attack_techniques()
        self.max_alerts = max_alerts
        self.purpose = purpose

    def analyze_raw(self, alerts: list[Alert], analysis_id: str = "LLM-ONLY") -> IncidentAnalysis:
        recent = sorted(alerts, key=lambda alert: alert.ts)[-self.max_alerts:] if self.max_alerts > 0 else []
        incident = pseudo_incident(recent, analysis_id)
        flags = detect_injection(recent)
        engine = f"llm-only:{self.provider.name}/{self.provider.model}"
        if not recent:
            return self._empty(incident, f"{engine} (no alerts)", flags, [])
        system, user, alias_map = build_raw_messages(recent)
        output, call, failure = _ask_model(self.provider, self.ledger, self.purpose, system, user)
        call_ids = [call.id] if call else []
        if failure or call is None:
            return self._empty(incident, f"{engine} (failed: {failure})", flags, call_ids)
        allowlist = self.allowlist if self.allowlist is not None else set(incident.hosts)
        try:
            result = verify(output, incident, recent, alias_map, self.valid_techniques, allowlist)
        except ValidationError as exc:
            return self._empty(incident, f"{engine} (failed: {_schema_problem(exc)})", flags, call_ids)
        return IncidentAnalysis(
            incident_id=incident.id,
            incident_version=incident.version,
            created_at=datetime.now(timezone.utc),
            engine=f"llm-only:{self.provider.name}/{call.model}",
            narrative=result.narrative,
            report=result.report,
            proposal=result.proposal,
            dropped_claims=result.dropped_claims,
            injection_flags=flags,
            llm_call_ids=call_ids,
        )

    @staticmethod
    def _empty(incident: Incident, engine: str, flags: list[str], call_ids: list[str]) -> IncidentAnalysis:
        return IncidentAnalysis(
            incident_id=incident.id,
            incident_version=incident.version,
            created_at=datetime.now(timezone.utc),
            engine=engine,
            narrative=[],
            report=IncidentReport(title="No analysis", severity="low", sections=[]),
            injection_flags=flags,
            llm_call_ids=call_ids,
        )
