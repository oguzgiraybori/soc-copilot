"""Automatic alert labeling from ground truth (ARCHITECTURE 4.4; R4.2).

The triage classifier needs labelled alerts. Labelling thousands of alerts by hand
is not possible, so labels come from the ground truth of each run: the attack
steps Caldera executed and the benign generator's action log. Evidence that names
the exact command, file or source comes before mere timing. Rules, in order:

1. command match: the alert has a command line that overlaps the command of an
   attack step (on the step's host, time in [ts_start - 2 s, ts_end + 10 s]) and/or
   of a benign action (on the action's host or a host its command names, time in
   [action - 1 s, action + 30 s]). Attack only -> ``attack``; benign only ->
   ``benign``; both -> ``ambiguous`` (the same command really ran for both reasons).
2. file / source match (alerts without a command): the alert's file name or its
   parent directory appears in a step's command (e.g. ``staged``, ``sandcat.go``),
   or an SSH login's source IP is the host of a lateral-movement step that targets
   the alert's host, inside the rule 3 window -> ``attack``. The same check against
   benign actions gives ``benign``; both -> ``ambiguous``.
3. window match: the alert is on the step's host or one of its target hosts and
   its time is in [ts_start - 1 s, ts_end + 15 s] -> ``attack``; but if a benign
   action on the alert's host lies within +-5 s of the alert -> ``ambiguous``.
4. otherwise -> ``benign``.

Why rules 1 and 2 also check benign actions: on a busy host, benign commands run while
an attack step is in progress. Without the benign generator's own log, such alerts could
only be labelled by timing (rule 3) and would be mislabelled or left ambiguous.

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
BENIGN_BEFORE = timedelta(seconds=1)  # the benign log line is written just before its command runs
BENIGN_AFTER = timedelta(seconds=30)  # long benign jobs (dumps, backups) start sub-commands later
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
    """Lower-cased words; a path counts as its file name, so ``cat ~/.bash_history`` (the step)
    and ``cat /root/.bash_history`` (what snoopy logs after the shell expanded ~) match."""
    words = command.translate(_QUOTES).lower().split()
    return [w.rstrip("/").rsplit("/", 1)[-1] or w if "/" in w else w for w in words]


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


class _Benign(NamedTuple):
    """A benign action prepared for matching."""

    hosts: frozenset[str]  # where it ran + hosts its command names (ssh web-01 '...')
    ts: datetime
    command: str


def _prepare_benign(action: BenignAction, hosts: dict[str, str]) -> _Benign:
    names_by_ip = {ip: name for name, ip in hosts.items()}
    host = names_by_ip.get(action.host, action.host)
    named = {name for name, ip in hosts.items() if action.detail and _mentions(action.detail, name, ip)}
    return _Benign(frozenset({host} | named), _utc(action.ts), action.detail or "")


def _path_tokens(path: str) -> set[str]:
    """File name and parent directory name of a path (what a command would mention)."""
    parts = [p for p in path.split("/") if p]
    return {p.lower() for p in parts[-2:] if len(p) >= 4}


def _mentions_path(command: str, path: str | None) -> bool:
    if not path or not command:
        return False
    text = command.lower()
    return any(tok in text for tok in _path_tokens(path))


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

    benign_actions = [_prepare_benign(a, hosts) for a in benign]

    def attack_window(step: _Step, ts: datetime) -> bool:
        return step.start - WINDOW_BEFORE <= ts <= step.end + WINDOW_AFTER

    def benign_window(action: _Benign, ts: datetime) -> bool:
        return action.ts - BENIGN_BEFORE <= ts <= action.ts + BENIGN_AFTER

    labels: list[AlertLabel] = []
    for alert in alerts:
        ts = _utc(alert.ts)

        def verdict(attack_hits: list[str], benign_hit: bool, reason: str) -> AlertLabel | None:
            if attack_hits and benign_hit:
                return AlertLabel(alert_id=alert.id, label="ambiguous", step_ids=attack_hits, reason=f"both-{reason}")
            if attack_hits:
                return AlertLabel(alert_id=alert.id, label="attack", step_ids=attack_hits, reason=reason)
            if benign_hit:
                return AlertLabel(alert_id=alert.id, label="benign", reason=f"benign-{reason}")
            return None

        # Rule 1: the alert shows the command of an attack step and/or of a benign action.
        if alert.command:
            attack_hits = [
                step.id for step in prepared
                if step.host == alert.host and step.command
                and step.start - CMD_BEFORE <= ts <= step.end + CMD_AFTER
                and commands_overlap(alert.command, step.command)
            ]
            benign_hit = any(
                alert.host in b.hosts and b.command and benign_window(b, ts)
                and commands_overlap(alert.command, b.command)
                for b in benign_actions
            )
            label = verdict(attack_hits, benign_hit, "command-match")
            if label:
                labels.append(label)
                continue

        # Rule 2: the file the alert is about, or the SSH source, ties it to a step or an action.
        if not alert.command and (alert.file_path or alert.src_ip):
            src = names_by_ip.get(alert.src_ip or "")
            attack_hits = [
                step.id for step in prepared
                if alert.host in step.hosts and attack_window(step, ts)
                and (_mentions_path(step.command, alert.file_path)
                     or (src is not None and src == step.host and alert.host != step.host))
            ]
            benign_hit = any(
                alert.host in b.hosts and benign_window(b, ts)
                and (_mentions_path(b.command, alert.file_path)
                     or (src is not None and src in b.hosts and src != alert.host))
                for b in benign_actions
            )
            label = verdict(attack_hits, benign_hit, "evidence-match")
            if label:
                labels.append(label)
                continue

        # Rule 3: something happened on a host the step touched, while it ran.
        hits = [step.id for step in prepared if alert.host in step.hosts and attack_window(step, ts)]
        if hits:
            if _benign_nearby(benign_times.get(alert.host, []), ts):
                labels.append(
                    AlertLabel(alert_id=alert.id, label="ambiguous", step_ids=hits, reason="window-match+benign-nearby")
                )
            else:
                labels.append(AlertLabel(alert_id=alert.id, label="attack", step_ids=hits, reason="window-match"))
            continue

        # Rule 4.
        labels.append(AlertLabel(alert_id=alert.id, label="benign", reason="no-match"))
    return labels
