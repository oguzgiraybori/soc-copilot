"""Wazuh alert ingestion (ARCHITECTURE 4.1; R3.1, R3.2).

Wazuh writes one JSON object per line to ``/var/ossec/logs/alerts/alerts.json``.
This module turns those lines into the shared ``Alert`` model, reads saved alert
files, and follows a live ``alerts.json`` like ``tail -F``. The Copilot only needs
this alert stream, not Wazuh's indexer or UI (D7).

Why it looks like this:

* Alerts differ a lot between rule groups (sshd, PAM, sudo, syscheck, web access
  logs, our snoopy command decoder), so ``normalize_wazuh_alert`` never raises on
  missing or odd fields: it fills what it can and keeps the original JSON in
  ``Alert.raw`` (saved runs keep it, R2.5).
* Attacker-controllable fields (command line, file path, URL, User-Agent, user
  name, ...) are copied as plain text. Nothing here interprets them (R9.1).

Field mapping (Wazuh -> Alert):
  ``agent.name`` (else ``predecoder.hostname``, else ``manager.name``) -> host
  ``data.srcuser`` / ``data.dstuser`` / ``data.user`` (first present) -> user
  ``data.srcip/dstip/url/command`` -> src_ip/dst_ip/url/command
  ``syscheck.path`` -> file_path
  web access logs (decoder ``web-accesslog``): request URL and User-Agent (last
  quoted string of the combined log format) are parsed from ``full_log``.
``Alert.extra`` keeps every other ``data.*`` field under its Wazuh name (nested
keys joined with dots), e.g. for snoopy ``uid, sid, ppid, tty, cwd, filename``,
plus ``syscheck_event`` and ``sha256`` (``syscheck.sha256_after``) for
file-integrity alerts.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from soc_copilot.models import Alert

log = logging.getLogger(__name__)

#: ``data.*`` keys that become first-class Alert fields (so they are not repeated in extra).
_MAPPED_DATA_KEYS = ("srcip", "dstip", "url", "command")
#: Where the acting user name can be, in order of preference.
_USER_KEYS = ("srcuser", "dstuser", "user")

# "+0000" -> "+00:00" so datetime.fromisoformat accepts Wazuh's timestamp format.
_TZ_WITHOUT_COLON = re.compile(r"([+-]\d{2})(\d{2})$")
# Combined log format: ip - user [time] "GET /path HTTP/1.1" status bytes "referer" "user-agent"
_REQUEST_LINE = re.compile(r'"[A-Z]+ (\S+)[^"]*"')
_QUOTED = re.compile(r'"([^"]*)"')

_READ_CHUNK = 1 << 20  # follow_alerts reads at most 1 MiB per step


# ----------------------------------------------------------------- small helpers


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str | None:
    """A scalar as a non-empty string; None for missing, empty or nested values."""
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value)
    return text if text else None


def _text_list(value: Any) -> list[str]:
    """Wazuh usually gives lists (rule.groups, mitre.id) but tolerate a single value."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None]
    return [str(value)]


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _flatten(key: str, value: Any, out: dict[str, str]) -> None:
    """Copy a decoded field into ``extra`` as text (nested dicts -> dotted keys)."""
    if isinstance(value, dict):
        for sub_key, sub_value in value.items():
            _flatten(f"{key}.{sub_key}", sub_value, out)
    elif isinstance(value, list):
        out[key] = ",".join(str(v) for v in value)
    elif value is not None:
        out[key] = str(value)


def parse_wazuh_timestamp(value: Any) -> datetime | None:
    """Parse a Wazuh timestamp such as ``2026-11-22T13:00:00.123+0000``.

    Returns a timezone-aware UTC datetime, or None if the value is not a timestamp.
    A timestamp without a zone is taken as UTC.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text[-1] in "Zz":
        text = text[:-1] + "+00:00"
    text = _TZ_WITHOUT_COLON.sub(r"\1:\2", text)
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _ts_from_alert_id(alert_id: Any) -> datetime | None:
    """Wazuh alert ids start with the epoch second ("1795352650.48213")."""
    text = _text(alert_id)
    if not text:
        return None
    try:
        return datetime.fromtimestamp(int(text.split(".")[0]), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def parse_access_log(line: str) -> tuple[str | None, str | None]:
    """Get (url, user_agent) from a combined-format web access log line.

    The User-Agent is the last quoted string; it is only taken when the line has
    the referer and User-Agent fields (at least three quoted strings) and is not "-".
    """
    match = _REQUEST_LINE.search(line)
    url = match.group(1) if match else None
    quoted = _QUOTED.findall(line)
    user_agent = quoted[-1] if len(quoted) >= 3 and quoted[-1] not in ("", "-") else None
    return url, user_agent


def _is_web_access_log(decoder: str | None, location: str | None) -> bool:
    return decoder == "web-accesslog" or "access.log" in (location or "")


# ------------------------------------------------------------------ normalizing


def _ip(value: Any) -> str | None:
    """IP as text; IPv4-mapped IPv6 ("::ffff:10.10.0.12", as vsftpd logs it) becomes plain IPv4,
    so the same host always has the same address in correlation and labeling."""
    text = _text(value)
    if text and text.lower().startswith("::ffff:") and "." in text:
        return text[len("::ffff:"):]
    return text


def normalize_wazuh_alert(raw: dict[str, Any]) -> Alert:
    """Map one raw Wazuh 4.x alert (parsed JSON) to ``Alert``. Never raises on missing fields."""
    if not isinstance(raw, dict):
        raw = {}
    rule = _as_dict(raw.get("rule"))
    mitre = _as_dict(rule.get("mitre"))
    data = _as_dict(raw.get("data"))
    syscheck = _as_dict(raw.get("syscheck"))
    decoder = _text(_as_dict(raw.get("decoder")).get("name"))
    location = _text(raw.get("location"))
    full_log = _text(raw.get("full_log"))

    alert_id = _text(raw.get("id"))
    if alert_id is None:  # not expected from Wazuh; make a stable id from the content
        digest = hashlib.sha1(json.dumps(raw, sort_keys=True, default=str).encode("utf-8"))
        alert_id = "noid-" + digest.hexdigest()[:16]

    ts = (
        parse_wazuh_timestamp(raw.get("timestamp"))
        or parse_wazuh_timestamp(raw.get("@timestamp"))
        or _ts_from_alert_id(raw.get("id"))
        or datetime.now(timezone.utc)
    )
    host = (
        _text(_as_dict(raw.get("agent")).get("name"))
        or _text(_as_dict(raw.get("predecoder")).get("hostname"))
        or _text(_as_dict(raw.get("manager")).get("name"))
        or "unknown"
    )

    user_key = next((key for key in _USER_KEYS if _text(data.get(key))), None)
    extra: dict[str, str] = {}
    for key, value in data.items():
        if key not in _MAPPED_DATA_KEYS and key != user_key:
            _flatten(str(key), value, extra)
    if _text(syscheck.get("event")):
        extra["syscheck_event"] = str(syscheck["event"])
    if _text(syscheck.get("sha256_after")):
        extra["sha256"] = str(syscheck["sha256_after"])

    url = _text(data.get("url"))
    user_agent = None
    if full_log and _is_web_access_log(decoder, location):
        request_url, user_agent = parse_access_log(full_log)
        url = url or request_url

    return Alert(
        id=alert_id,
        ts=ts,
        host=host,
        rule_id=_text(rule.get("id")) or "",
        rule_level=_int(rule.get("level")),
        rule_description=_text(rule.get("description")) or "",
        rule_groups=_text_list(rule.get("groups")),
        mitre_ids=_text_list(mitre.get("id")),
        mitre_tactics=_text_list(mitre.get("tactic")),
        decoder=decoder,
        location=location,
        src_ip=_ip(data.get("srcip")),
        dst_ip=_ip(data.get("dstip")),
        full_log=full_log,
        user=_text(data.get(user_key)) if user_key else None,
        command=_text(data.get("command")),
        file_path=_text(syscheck.get("path")),
        url=url,
        user_agent=user_agent,
        extra=extra,
        raw=raw,
    )


def parse_alert_line(line: str) -> Alert | None:
    """Parse one JSON line: a raw Wazuh alert or an already-normalized ``Alert``.

    Returns None (and logs a warning) for blank or malformed lines.
    """
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except ValueError as err:
        log.warning("skipping malformed alert line (%s)", err)
        return None
    if not isinstance(obj, dict):
        log.warning("skipping alert line that is not a JSON object")
        return None
    try:
        # Normalized alerts have "rule_id"/"ts"; raw Wazuh alerts have "rule"/"timestamp".
        if "rule_id" in obj and "ts" in obj:
            return Alert.model_validate(obj)
        return normalize_wazuh_alert(obj)
    except (ValidationError, TypeError, ValueError) as err:
        log.warning("skipping alert line that does not fit the Alert model (%s)", err)
        return None


def iter_alerts_file(path: str | Path) -> Iterator[Alert]:
    """Yield the alerts of a JSON-lines file (raw Wazuh alerts or normalized ones).

    Blank and malformed lines are skipped, e.g. a half-written last line of a file
    copied while Wazuh was still writing it.
    """
    with Path(path).open("r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            alert = parse_alert_line(line)
            if alert is not None:
                yield alert


# -------------------------------------------------------------------- following


async def follow_alerts(
    path: str | Path, from_start: bool = False, poll_s: float = 0.25
) -> AsyncIterator[Alert]:
    """Follow a growing alerts file like ``tail -F`` and yield each new alert.

    * If the file does not exist yet, wait for it; a file that appears later is
      read from its beginning (everything in it is new).
    * ``from_start=False`` skips what is already in the file at start-up.
    * Rotation (another file now has the name: device/inode changed) -> read the
      new file from the beginning. Truncation (file got shorter) -> start again
      from the beginning.
    * Malformed lines are skipped; an incomplete last line waits for its newline.

    The file is opened, read and closed on every poll instead of being held open,
    so the writer can rotate it on Windows too. The cost: lines written in the
    last poll interval before a rotation can be missed (Wazuh rotates
    alerts.json once a day).
    """
    path = Path(path)
    file_id: tuple[int, int] | None = None  # (st_dev, st_ino) of the file we are reading
    pos = 0  # bytes of that file already read
    pending = b""  # incomplete last line, waiting for its newline
    read_from_start = from_start

    while True:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            if file_id is None:
                read_from_start = True  # when it appears, all of it is new
            await asyncio.sleep(poll_s)
            continue

        current_id = (st.st_dev, st.st_ino)
        if file_id is None:  # first time we see the file
            file_id, pos = current_id, (0 if read_from_start else st.st_size)
        elif current_id != file_id:  # rotated: a new file took the name
            file_id, pos, pending = current_id, 0, b""
        elif st.st_size < pos:  # truncated in place
            pos, pending = 0, b""

        chunk = b""
        if st.st_size > pos:
            try:
                with path.open("rb") as fh:
                    fh.seek(pos)
                    chunk = fh.read(_READ_CHUNK)
            except FileNotFoundError:  # rotated between stat and open
                chunk = b""
            pos += len(chunk)
            *lines, pending = (pending + chunk).split(b"\n")
            for line in lines:
                alert = parse_alert_line(line.decode("utf-8", errors="replace"))
                if alert is not None:
                    yield alert

        if len(chunk) < _READ_CHUNK:  # caught up: wait for more
            await asyncio.sleep(poll_s)
