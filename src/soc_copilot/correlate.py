"""Deterministic correlation of kept alerts into incidents (R5.1, R5.2) -- no LLM anywhere.

The pipeline passes every alert that triage kept to ``Correlator.add``. The correlator
groups alerts into incidents with a few explicit rules and builds each incident's
structure: hosts, time-ordered events, attacker movement edges and a state per host
(the attack graph of R7.1). The LLM later explains this structure but never builds or
changes it ("structure before story", brief section 7).

Rules (docs/ARCHITECTURE.md 4.6). Every firing adds one line to ``Incident.rule_trace``,
next to "new-incident:" and "isolation:" lines for the other changes:

  same-host-window  the alert's host is in an open incident and the alert is at most
                    ``gap_s`` seconds from that incident's activity on the host -> join.
  lateral-src-ip    the alert's src_ip is the IP of another range host A that is in an
                    open incident -> join, edge A -> alert host.
  shared-artifact   a file hash (syscheck sha256), a file name under /tmp, /var/tmp or
                    /dev/shm, or a suspicious command line (>= 12 chars, rule level >= 6)
                    was already seen on another host of an open incident -> join, edge
                    from the host that had it first. Routine commands (ps, uptime, netstat
                    of monitoring jobs) run on every host and prove no link.
  merge             the alert links two or more open incidents -> they are merged into
                    the oldest one, which keeps its id; the others are closed.
  idle-close        no new alert for ``close_after_s`` seconds -> closed.

Why it is built this way:
  * Deterministic: time comes only from alert timestamps and ``tick(now)`` (never the
    wall clock) and nothing iterates over an unordered set, so the same alerts always
    give the same incidents -- live, in offline replay (R7.5) and in the evaluation.
  * Safe to hand to the LLM (R9.1): trace lines hold only rule names, alert ids, host
    names, range IPs and incident ids, never attacker-controlled text (commands, file names).
    Alert ids always appear as "alert <id>", so ``trace_with_aliases`` can swap them for the
    prompt's citation aliases (R6.2).
  * Fast: each alert costs a few dictionary lookups per open incident; only the deep
    copies handed back to the caller grow with the size of an incident.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import PurePosixPath

from soc_copilot.models import Alert, HostState, Incident, IncidentEvent, MovementEdge

__all__ = [
    "Correlator", "trace_with_aliases", "rule_names", "SAME_HOST", "LATERAL", "ARTIFACT", "MERGE", "IDLE_CLOSE",
]

# Rule names, used at the start of rule_trace lines and in MovementEdge.rule.
SAME_HOST = "same-host-window"
LATERAL = "lateral-src-ip"
ARTIFACT = "shared-artifact"
MERGE = "merge"
IDLE_CLOSE = "idle-close"

COMMAND_LEVEL = 7  # a command-execution alert at this level or above marks its host compromised
#: The entry point is the first host with an alert at this level or above, not simply the first
#: alert: a routine low-level alert that triage kept by mistake (a crontab -l, an admin's SSH
#: login) must not make a benign host look like the attacker's way in (decision D20).
ENTRY_LEVEL = 7
MIN_COMMAND_LEN = 12  # shorter command lines ("id", "uname -a") are too common to link hosts
MIN_COMMAND_LINK_LEVEL = 6  # below this, commands are routine (monitoring ps/netstat) and link nothing
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")  # world-writable dirs where attackers stage files
# sha256 of empty content: every touched or truncated file has it, so it proves no link.
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
# In rule_trace lines an alert id is always written "alert <id>", and "alert " is never
# followed by anything else, so this finds every id (and only ids).
ALERT_REF = re.compile(r"\balert (\S+)")
# Lines copied into a survivor by a merge start with the merged incident's id: "[INC-0002] ".
MERGED_PREFIX = re.compile(r"^\[[^\]]*\]\s*")

# Sort key of an alert: (alert time, arrival number). The arrival number breaks ties
# between equal timestamps in the order the alerts were received.
OrderKey = tuple[datetime, int]


@dataclass
class _HostStats:
    """What one incident knows about one of its hosts: enough to apply the rules."""

    first: OrderKey  # earliest alert on the host
    last_ts: datetime  # latest alert time on the host
    max_level: int  # highest Wazuh level on the host
    command_exec: bool  # has a command-execution alert with level >= COMMAND_LEVEL

    def absorb(self, other: _HostStats) -> None:
        self.first = min(self.first, other.first)
        self.last_ts = max(self.last_ts, other.last_ts)
        self.max_level = max(self.max_level, other.max_level)
        self.command_exec = self.command_exec or other.command_exec


@dataclass
class _Live:
    """Internal state of one incident. ``inc`` is never handed out: callers get deep copies."""

    num: int  # 1 for INC-0001, 2 for INC-0002, ...
    inc: Incident
    host_stats: dict[str, _HostStats] = field(default_factory=dict)
    # technique id -> where it was first seen: (alert time, arrival number, position in alert)
    tech_first: dict[str, tuple[datetime, int, int]] = field(default_factory=dict)
    # artifact key -> host -> earliest sighting on that host: (alert time, arrival number, alert id)
    artifacts: dict[str, dict[str, tuple[datetime, int, str]]] = field(default_factory=dict)
    # (src, dst, rule) -> the edge object inside inc.edges
    edge_of: dict[tuple[str, str, str], MovementEdge] = field(default_factory=dict)


@dataclass
class _Link:
    """One reason why a new alert belongs to an open incident."""

    rule: str
    text: str  # the rule_trace line
    edge: tuple[str, str, datetime, list[str]] | None = None  # (src, dst, first_ts, evidence ids)


class Correlator:
    """Groups kept alerts into incidents with explicit rules (R5). Not thread-safe.

    hosts             range host name -> IP, e.g. {"web-01": "10.10.0.11", ...}
    gap_s             same-host-window: the largest gap (seconds) that still joins an incident
    close_after_s     idle-close: an incident with no new alert for this long is closed
    compromise_level  a kept alert at this Wazuh level or above makes its host compromised

    Every public method that changes incidents returns deep copies ("snapshots") of the
    changed incidents in id order; changing a snapshot never changes the correlator.
    """

    def __init__(
        self,
        hosts: dict[str, str],
        gap_s: float = 900,
        close_after_s: float = 1800,
        compromise_level: int = 10,
    ) -> None:
        self.hosts = dict(hosts)
        self.gap_s = gap_s
        self.close_after_s = close_after_s
        self.compromise_level = compromise_level
        self._host_of_ip = {ip: name for name, ip in self.hosts.items()}
        self._all: dict[str, _Live] = {}  # every incident, in creation order
        self._open: dict[str, _Live] = {}  # open incidents, in creation order (oldest first)
        self._alerts: dict[str, Alert] = {}  # alert id -> the Alert given to add()
        self._order: dict[str, OrderKey] = {}  # alert id -> sort key
        self._incident_of: dict[str, str] = {}  # alert id -> incident id (follows merges)
        self._merged_into: dict[str, str] = {}  # merged-away incident id -> survivor id
        self._isolated: set[str] = set()
        self._clock: datetime | None = None  # latest alert time or tick time seen so far

    # ------------------------------------------------------------------ public API

    def add(self, alert: Alert) -> list[Incident]:
        """Correlate one kept alert.

        Returns snapshots of every incident this call changed: the one the alert opened
        or joined, incidents merged away into it, and incidents idle-closed because the
        alert moved the clock forward. An alert id that was already added is ignored ([]).
        """
        if alert.id in self._alerts:
            return []
        ts = _aware(alert.ts)
        changed = {live.num: live for live in self._advance_clock(ts)}
        self._alerts[alert.id] = alert
        self._order[alert.id] = (ts, len(self._order))

        links = self._find_links(alert, ts)
        if not links:
            live = self._open_incident(alert, ts)
        else:
            ids = list(links)  # oldest first, because self._open is in creation order
            live = self._open[ids[0]]
            live.inc.rule_trace.extend(link.text for iid in ids for link in links[iid])
            if len(ids) > 1:
                live.inc.rule_trace.append(
                    f"{MERGE}: alert {alert.id} links {', '.join(ids)} "
                    f"-> {', '.join(ids[1:])} merged into {ids[0]}"
                )
                for iid in ids[1:]:
                    loser = self._open[iid]
                    self._merge(live, loser, alert.id)
                    changed[loser.num] = loser
            self._place(live, alert, ts)
            for iid in ids:
                for link in links[iid]:
                    if link.edge is not None:
                        self._add_edge(live, link.rule, *link.edge)
            live.inc.version += 1
        live.inc.updated_at = self._clock
        self._refresh(live)
        changed[live.num] = live
        return [self._snapshot(changed[num]) for num in sorted(changed)]

    def tick(self, now: datetime) -> list[Incident]:
        """Move the clock to ``now`` and close idle incidents (idle-close).

        Call it periodically so incidents close even when no alerts arrive. A naive
        ``now`` is taken as UTC. Returns snapshots of the incidents it closed.
        """
        return [self._snapshot(live) for live in self._advance_clock(_aware(now))]

    def set_isolated(self, host: str, isolated: bool) -> list[Incident]:
        """Record that ``host`` was isolated (or reconnected) by containment (R8).

        Isolated overrides every other host state. Only open incidents are updated (closed
        ones are a frozen record). Returns snapshots of the incidents whose state changed.
        """
        if isolated:
            self._isolated.add(host)
        else:
            self._isolated.discard(host)
        changed = []
        for live in self._open.values():
            if host not in live.host_stats:
                continue
            state = self._host_state(live, host)
            if live.inc.host_states.get(host) == state:
                continue
            live.inc.host_states[host] = state
            live.inc.version += 1
            live.inc.updated_at = self._clock
            action = "isolated by containment" if isolated else "reconnected"
            live.inc.rule_trace.append(f"isolation: {host} {action} -> state {state.value}")
            changed.append(live)
        return [self._snapshot(live) for live in changed]

    @property
    def incidents(self) -> dict[str, Incident]:
        """Snapshots of all incidents (open and closed), by id. Costs a copy of every event."""
        return {iid: self._snapshot(live) for iid, live in self._all.items()}

    def get(self, incident_id: str) -> Incident | None:
        """Snapshot of one incident, or None if the id is unknown."""
        live = self._all.get(incident_id)
        return self._snapshot(live) if live is not None else None

    def alerts_for(self, incident_id: str) -> list[Alert]:
        """The alerts of an incident in event (time) order. Raises KeyError for an unknown id.

        These are the Alert objects given to add() (not copies): treat them as read-only.
        """
        live = self._all[incident_id]
        return [self._alerts[event.alert_id] for event in live.inc.events]

    def incident_for_alert(self, alert_id: str) -> str | None:
        """Id of the incident that holds the alert now (after merges), or None."""
        return self._incident_of.get(alert_id)

    def merged_into(self, incident_id: str) -> str | None:
        """For a merged-away incident: the id of the incident that absorbed it, else None."""
        survivor = self._merged_into.get(incident_id)
        while survivor in self._merged_into:  # follow chains: A -> B, then B -> C
            survivor = self._merged_into[survivor]
        return survivor

    def host_states(self) -> dict[str, HostState]:
        """Whole-range view for the attack graph (R7.1): every range host, plus any other host
        seen in alerts. Isolated if contained; otherwise its most severe state in any incident
        (open or closed: a quiet incident does not make a host clean again); clean if in none.
        """
        rank = [HostState.CLEAN, HostState.SUSPICIOUS, HostState.COMPROMISED]
        states = {host: HostState.CLEAN for host in self.hosts}
        for iid, live in self._all.items():
            if iid in self._merged_into:  # its hosts live on in the survivor
                continue
            for host in live.inc.hosts:
                state = self._host_state(live, host, ignore_isolation=True)
                if rank.index(state) > rank.index(states.get(host, HostState.CLEAN)):
                    states[host] = state
        for host in sorted(self._isolated):
            states[host] = HostState.ISOLATED
        return states

    # ------------------------------------------------------------------ rules

    def _find_links(self, alert: Alert, ts: datetime) -> dict[str, list[_Link]]:
        """{incident id: reasons} for every open incident the alert belongs to, oldest first."""
        host, aid = alert.host, alert.id
        src_ip = _clean_ip(alert.src_ip)
        src_host = self._host_of_ip.get(src_ip)  # None if src_ip is not a range host
        if src_host == host:  # a host talking to itself is not movement
            src_host = None
        artifacts = _artifacts(alert)

        links: dict[str, list[_Link]] = {}
        for iid, live in self._open.items():
            found: list[_Link] = []
            stats = live.host_stats.get(host)
            if stats is not None:
                gap = _gap_s(ts, stats.first[0], stats.last_ts)
                if gap <= self.gap_s:
                    text = (f"{SAME_HOST}: alert {aid} on {host} is {gap:.0f}s from {iid}'s "
                            f"activity on {host} (limit {self.gap_s:g}s)")
                    found.append(_Link(SAME_HOST, text))
            if src_host is not None and src_host in live.host_stats:
                text = (f"{LATERAL}: alert {aid} on {host} comes from {src_ip} ({src_host}, in {iid}) "
                        f"-> edge {src_host}->{host}")
                found.append(_Link(LATERAL, text, (src_host, host, ts, [aid])))
            for label, key in artifacts:
                link = self._artifact_link(live, alert, label, key)
                if link is not None:
                    found.append(link)
            if found:
                links[iid] = found
        return links

    def _artifact_link(self, live: _Live, alert: Alert, label: str, key: str) -> _Link | None:
        """shared-artifact: is ``key`` already known on another host of this incident?

        The edge goes from the host that had the artifact first to the other one; its
        evidence is the first alert with the artifact on each of the two hosts.
        """
        seen = live.artifacts.get(key)
        if not seen:
            return None
        others = sorted((sighting, h) for h, sighting in seen.items() if h != alert.host)
        if not others:
            return None
        (x_ts, x_no, x_id), x_host = others[0]  # the other host that had it first
        mine = (*self._order[alert.id], alert.id)
        if alert.host in seen:  # this host had it before: its first sighting counts
            mine = min(mine, seen[alert.host])
        if (x_ts, x_no) <= mine[:2]:
            edge = (x_host, alert.host, mine[0], [x_id, mine[2]])
        else:  # this alert happened earlier but arrived later (out of order)
            edge = (alert.host, x_host, x_ts, [mine[2], x_id])
        text = (f"{ARTIFACT}: alert {alert.id} on {alert.host} has the same {label} as alert "
                f"{x_id} on {x_host} (in {live.inc.id}) -> edge {edge[0]}->{edge[1]}")
        return _Link(ARTIFACT, text, edge)

    def _advance_clock(self, ts: datetime) -> list[_Live]:
        """idle-close: move the clock forward and close incidents idle for close_after_s."""
        if self._clock is None or ts > self._clock:
            self._clock = ts
        closed = []
        for live in list(self._open.values()):
            last = live.inc.events[-1].ts  # events are sorted, so this is the latest alert
            idle = (self._clock - last).total_seconds()
            if idle >= self.close_after_s:
                inc = live.inc
                inc.status = "closed"
                inc.version += 1
                inc.updated_at = self._clock
                inc.rule_trace.append(
                    f"{IDLE_CLOSE}: no new alerts for {idle:.0f}s since {last.isoformat()} "
                    f"(limit {self.close_after_s:g}s) -> closed"
                )
                del self._open[inc.id]
                closed.append(live)
        return closed

    # ------------------------------------------------------------------ building incidents

    def _open_incident(self, alert: Alert, ts: datetime) -> _Live:
        num = len(self._all) + 1
        iid = f"INC-{num:04d}"
        inc = Incident(
            id=iid,
            opened_at=ts,
            updated_at=self._clock,
            hosts=[alert.host],
            entry_host=alert.host,
            events=[],
            rule_trace=[
                f"new-incident: alert {alert.id} on {alert.host} (rule {alert.rule_id}, "
                f"level {alert.rule_level}) matches no open incident -> {iid} opened"
            ],
        )
        live = _Live(num=num, inc=inc)
        self._all[iid] = live
        self._open[iid] = live
        self._place(live, alert, ts)
        return live

    def _place(self, live: _Live, alert: Alert, ts: datetime) -> None:
        """Put the alert on the incident's timeline and update the per-host bookkeeping."""
        order = self._order[alert.id]
        event = IncidentEvent(
            alert_id=alert.id,
            ts=ts,
            host=alert.host,
            rule_id=alert.rule_id,
            rule_level=alert.rule_level,
            description=alert.rule_description,
            mitre_ids=list(alert.mitre_ids),
        )
        bisect.insort(live.inc.events, event, key=self._event_key)  # keeps events in time order
        self._incident_of[alert.id] = live.inc.id

        is_command = "snoopy" in alert.rule_groups or bool(alert.command)
        new = _HostStats(order, ts, alert.rule_level, is_command and alert.rule_level >= COMMAND_LEVEL)
        if alert.host in live.host_stats:
            live.host_stats[alert.host].absorb(new)
        else:
            live.host_stats[alert.host] = new
        for position, technique in enumerate(alert.mitre_ids):
            _keep_min(live.tech_first, technique, (*order, position))
        for _label, key in _artifacts(alert):
            _keep_min(live.artifacts.setdefault(key, {}), alert.host, (*order, alert.id))

    def _merge(self, live: _Live, loser: _Live, alert_id: str) -> None:
        """merge: move everything of ``loser`` into ``live`` (the older incident), close ``loser``."""
        inc, old = live.inc, loser.inc
        inc.opened_at = min(inc.opened_at, old.opened_at)
        # IncidentEvent objects are never modified after creation, so both lists may share them.
        inc.events = sorted(inc.events + old.events, key=self._event_key)
        for host, stats in loser.host_stats.items():
            if host in live.host_stats:
                live.host_stats[host].absorb(stats)
            else:
                live.host_stats[host] = replace(stats)  # a copy: live's stats change later
        for technique, first in loser.tech_first.items():
            _keep_min(live.tech_first, technique, first)
        for key, seen in loser.artifacts.items():
            mine = live.artifacts.setdefault(key, {})
            for host, sighting in seen.items():
                _keep_min(mine, host, sighting)
        for edge in old.edges:  # _add_edge copies, so the closed incident keeps its own edges
            self._add_edge(live, edge.rule, edge.src, edge.dst, edge.first_ts, edge.alert_ids)
        inc.rule_trace.extend(f"[{old.id}] {line}" for line in old.rule_trace)
        for event in old.events:
            self._incident_of[event.alert_id] = inc.id

        old.status = "closed"
        old.version += 1
        old.updated_at = self._clock
        old.rule_trace.append(
            f"{MERGE}: alert {alert_id} links this incident to {inc.id} -> merged into {inc.id}, closed"
        )
        del self._open[old.id]
        self._merged_into[old.id] = inc.id

    def _add_edge(
        self, live: _Live, rule: str, src: str, dst: str, first_ts: datetime, alert_ids: list[str]
    ) -> None:
        """Create the (src, dst, rule) edge or add evidence to it. Evidence stays in time order."""
        edge = live.edge_of.get((src, dst, rule))
        if edge is None:
            edge = MovementEdge(src=src, dst=dst, first_ts=first_ts, alert_ids=[], rule=rule)
            live.edge_of[(src, dst, rule)] = edge
            live.inc.edges.append(edge)
        edge.first_ts = min(edge.first_ts, first_ts)
        for aid in alert_ids:
            if aid not in edge.alert_ids:
                bisect.insort(edge.alert_ids, aid, key=self._order.__getitem__)

    def _refresh(self, live: _Live) -> None:
        """Recompute the derived fields after a change (cheap: a few hosts, edges, techniques)."""
        inc, stats = live.inc, live.host_stats
        inc.hosts = sorted(stats, key=lambda host: stats[host].first)  # first-seen (time) order
        serious = next((event for event in inc.events if event.rule_level >= ENTRY_LEVEL), None)
        inc.entry_host = (serious or inc.events[0]).host  # first serious alert, else the earliest event
        inc.techniques = sorted(live.tech_first, key=live.tech_first.__getitem__)
        inc.edges.sort(key=lambda e: (e.first_ts, e.src, e.dst, e.rule))
        inc.host_states = {host: self._host_state(live, host) for host in inc.hosts}

    def _host_state(self, live: _Live, host: str, ignore_isolation: bool = False) -> HostState:
        """Host state inside one incident (ARCHITECTURE 4.6, R7.1)."""
        if host in self._isolated and not ignore_isolation:
            return HostState.ISOLATED  # containment overrides everything
        stats = live.host_stats.get(host)
        if stats is None:
            return HostState.CLEAN
        if stats.max_level >= self.compromise_level or stats.command_exec:
            return HostState.COMPROMISED
        # The attacker moved here (edge into the host) and something happened afterwards.
        if any(e.dst == host and stats.last_ts > e.first_ts for e in live.inc.edges):
            return HostState.COMPROMISED
        return HostState.SUSPICIOUS

    def _event_key(self, event: IncidentEvent) -> OrderKey:
        return self._order[event.alert_id]

    @staticmethod
    def _snapshot(live: _Live) -> Incident:
        # A deep copy the caller may change freely. Dumping to plain data and validating
        # it back is about 3x faster than copy.deepcopy for incidents with many events.
        return Incident.model_validate(live.inc.model_dump())


# ---------------------------------------------------------------------- helpers


def trace_with_aliases(lines: list[str], alias_of: dict[str, str]) -> list[str]:
    """rule_trace lines with every alert id replaced by its prompt alias ("alert A7").

    For the LLM prompt (R6.2): the model must cite aliases, so raw Wazuh ids should not
    appear in its input. An id without an alias (an event left out of the prompt) becomes
    "alert (not shown)".
    """

    def swap(match: re.Match) -> str:
        return "alert " + alias_of.get(match.group(1), "(not shown)")

    return [ALERT_REF.sub(swap, line) for line in lines]


def rule_names(lines: list[str]) -> list[str]:
    """Distinct rule names in rule_trace lines, first-seen order, e.g. ["new-incident",
    "same-host-window", "lateral-src-ip"]. A line's rule is the text before its first ":"."""
    names: list[str] = []
    for line in lines:
        name = MERGED_PREFIX.sub("", line).split(":", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return names


def _aware(ts: datetime) -> datetime:
    """Alert times are UTC; a naive datetime is taken as UTC so comparisons never fail."""
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


def _gap_s(ts: datetime, first: datetime, last: datetime) -> float:
    """Seconds between ``ts`` and the interval [first, last]; 0 if ``ts`` lies inside it."""
    if ts < first:
        return (first - ts).total_seconds()
    if ts > last:
        return (ts - last).total_seconds()
    return 0.0


def _clean_ip(ip: str | None) -> str:
    """'::ffff:10.10.0.11' (IPv4-mapped IPv6, as some daemons log it) -> '10.10.0.11'."""
    ip = (ip or "").strip()
    return ip[len("::ffff:"):] if ip.startswith("::ffff:") else ip


def _artifacts(alert: Alert) -> list[tuple[str, str]]:
    """(label, key) for each artifact of the alert that can link hosts (shared-artifact rule).

    The keys hold attacker-controlled text, so they are only compared, never printed.
    """
    found: list[tuple[str, str]] = []
    sha256 = (alert.extra.get("sha256") or "").strip().lower()
    if sha256 and sha256 != EMPTY_SHA256:
        found.append(("file hash (sha256)", "sha256:" + sha256))
    # file_path: syscheck path; extra["filename"]: program run, as logged by snoopy.
    for path in (alert.file_path, alert.extra.get("filename")):
        if path and path.startswith(TEMP_DIRS) and not path.endswith("/"):
            item = ("temp file name", "tmpfile:" + PurePosixPath(path).name)
            if item not in found:
                found.append(item)
    command = (alert.command or "").strip()
    if len(command) >= MIN_COMMAND_LEN and alert.rule_level >= MIN_COMMAND_LINK_LEVEL:
        found.append(("command line", "command:" + command))
    return found


def _keep_min(table: dict, key, value) -> None:
    """table[key] = value, unless table already holds a smaller (earlier) value."""
    if key not in table or value < table[key]:
        table[key] = value
