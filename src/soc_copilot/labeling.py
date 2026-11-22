"""Automatic alert labeling from ground truth (ARCHITECTURE 4.4; R4.2).

The triage classifier needs labelled alerts. Labelling thousands of alerts by hand
is not possible, so labels come from the ground truth of each run: the attack
steps Caldera executed and the benign generator's action log. Rules, in order:

1. command match: the alert has a command line, is on the step's host, its time
   is in [ts_start - 2 s, ts_end + 10 s], and its command overlaps the step's
   command -> ``attack``.
2. window match: the alert is on the step's host or one of its target hosts and
   its time is in [ts_start - 1 s, ts_end + 15 s] -> ``attack``; but if a benign
   action on the alert's host lies within +-5 s of the alert -> ``ambiguous``.
3. otherwise -> ``benign``.

"Overlap" (rule 1): after lower-casing and removing quotes, one command's token
sequence is contained in the other's (e.g. snoopy logs ``find / -name id_rsa``
for the step ``find / -name id_rsa 2>/dev/null``), or the two token sets have a
Jaccard similarity of at least 0.5.

Ambiguous alerts are left out of training and counted in the report. ``hosts``
(name -> IP) lets steps name hosts by IP: target hosts given as IPs, and range
IPs or host names that appear in a step's command (``ssh root@10.10.0.12``), are
counted as target hosts. Steps with outcome ``skipped`` never ran and are ignored.
"""

from __future__ import annotations

import bisect
import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from soc_copilot.models import Alert, AlertLabel, BenignAction, GroundTruthStep

CMD_BEFORE = timedelta(seconds=2)  # rule 1 window
CMD_AFTER = timedelta(seconds=10)
WINDOW_BEFORE = timedelta(seconds=1)  # rule 2 window
WINDOW_AFTER = timedelta(seconds=15)
BENIGN_NEAR = timedelta(seconds=5)  # benign action this close -> ambiguous
MIN_JACCARD = 0.5

_QUOTES = str.maketrans("", "", "\"'`")


class _Step(NamedTuple):
    """A ground-truth step prepared for matching."""

    id: str
    host: str
    hosts: frozenset[str]  # step host + target hosts
    start: datetime
    end: datetime
    command: str


def _utc(ts: datetime) -> datetime:
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _tokens(command: str) -> list[str]:
    return command.translate(_QUOTES).lower().split()


def commands_overlap(a: str, b: str) -> bool:
    """True if two command lines are "the same command" for labeling (rule 1)."""
    tokens_a, tokens_b = _tokens(a), _tokens(b)
    if not tokens_a or not tokens_b:
        return False
    # Contained either way, at token boundaries ("id" is not inside "id_rsa").
    text_a, text_b = f" {' '.join(tokens_a)} ", f" {' '.join(tokens_b)} "
    if text_a in text_b or text_b in text_a:
        return True
    set_a, set_b = set(tokens_a), set(tokens_b)
    return len(set_a & set_b) / len(set_a | set_b) >= MIN_JACCARD


def _mentions(command: str, name: str, ip: str) -> bool:
    """Does the command mention this host by IP or by name?"""
    by_ip = re.search(rf"(?<![\d.]){re.escape(ip)}(?!\d)", command)
    by_name = re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", command)
    return bool(by_ip or by_name)


def _prepare(step: GroundTruthStep, hosts: dict[str, str]) -> _Step:
    names_by_ip = {ip: name for name, ip in hosts.items()}
    host = names_by_ip.get(step.host, step.host)
    targets = {names_by_ip.get(t, t) for t in step.target_hosts}
    targets |= {name for name, ip in hosts.items() if step.command and _mentions(step.command, name, ip)}
    start = _utc(step.ts_start)
    end = _utc(step.ts_end) if step.ts_end else start
    return _Step(step.step_id, host, frozenset({host} | targets), start, end, step.command)


def _benign_nearby(times: list[datetime], ts: datetime) -> bool:
    """Is there a benign action within +-BENIGN_NEAR of ts? (times is sorted)"""
    i = bisect.bisect_left(times, ts - BENIGN_NEAR)
    return i < len(times) and times[i] <= ts + BENIGN_NEAR


def label_alerts(
    alerts: Iterable[Alert],
    steps: Iterable[GroundTruthStep],
    benign: Iterable[BenignAction],
    hosts: dict[str, str],
) -> list[AlertLabel]:
    """Label each alert ``attack`` / ``benign`` / ``ambiguous`` (same order as ``alerts``)."""
    names_by_ip = {ip: name for name, ip in hosts.items()}
    prepared = [_prepare(s, hosts) for s in steps if s.outcome != "skipped"]
    benign_times: dict[str, list[datetime]] = defaultdict(list)
    for action in benign:
        benign_times[names_by_ip.get(action.host, action.host)].append(_utc(action.ts))
    for times in benign_times.values():
        times.sort()

    labels: list[AlertLabel] = []
    for alert in alerts:
        ts = _utc(alert.ts)

        # Rule 1: the alert shows the step's own command on the step's host.
        if alert.command:
            hits = [
                s.id
                for s in prepared
                if s.host == alert.host
                and s.command
                and s.start - CMD_BEFORE <= ts <= s.end + CMD_AFTER
                and commands_overlap(alert.command, s.command)
            ]
            if hits:
                labels.append(AlertLabel(alert_id=alert.id, label="attack", step_ids=hits, reason="command-match"))
                continue

        # Rule 2: something happened on a host the step touched, while it ran.
        hits = [s.id for s in prepared if alert.host in s.hosts and s.start - WINDOW_BEFORE <= ts <= s.end + WINDOW_AFTER]
        if hits:
            if _benign_nearby(benign_times.get(alert.host, []), ts):
                labels.append(
                    AlertLabel(alert_id=alert.id, label="ambiguous", step_ids=hits, reason="window-match+benign-nearby")
                )
            else:
                labels.append(AlertLabel(alert_id=alert.id, label="attack", step_ids=hits, reason="window-match"))
            continue

        # Rule 3.
        labels.append(AlertLabel(alert_id=alert.id, label="benign", reason="no-match"))
    return labels
