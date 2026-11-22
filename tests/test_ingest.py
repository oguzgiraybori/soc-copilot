"""Tests for soc_copilot.ingest.wazuh (ARCHITECTURE 4.1)."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from soc_copilot.ingest.wazuh import (
    follow_alerts,
    iter_alerts_file,
    normalize_wazuh_alert,
    parse_access_log,
    parse_wazuh_timestamp,
)
from soc_copilot.models import Alert

FIXTURE = Path(__file__).parent / "fixtures" / "wazuh_alerts_sample.jsonl"


def _fixture_raw() -> list[dict]:
    return [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines() if line.strip()]


def _by_rule(rule_id: str) -> Alert:
    return next(a for a in iter_alerts_file(FIXTURE) if a.rule_id == rule_id)


# ---------------------------------------------------------------- normalizing


def test_fixture_normalizes_every_line():
    alerts = list(iter_alerts_file(FIXTURE))
    assert len(alerts) == len(_fixture_raw()) == 11
    assert len({a.id for a in alerts}) == len(alerts)
    for alert in alerts:
        assert alert.ts.tzinfo is not None and alert.ts.utcoffset().total_seconds() == 0
        assert alert.host in {"web-01", "db-01", "ws-01", "sink-01"}
        assert alert.raw is not None and alert.raw["id"] == alert.id


def test_sshd_success_alert():
    alert = _by_rule("5715")
    assert alert.id == "1795352650.16102"
    assert alert.ts == datetime(2026, 11, 22, 13, 4, 10, 512000, tzinfo=timezone.utc)
    assert alert.host == "db-01"
    assert alert.rule_level == 3
    assert alert.rule_description == "sshd: authentication success."
    assert alert.rule_groups == ["syslog", "sshd", "authentication_success"]
    assert alert.mitre_ids == ["T1078", "T1021"]
    assert "Lateral Movement" in alert.mitre_tactics
    assert alert.decoder == "sshd"
    assert alert.location == "/var/log/auth.log"
    assert alert.src_ip == "10.10.0.11"
    assert alert.user == "root"  # data.dstuser (no srcuser)
    assert alert.extra == {"srcport": "40512"}
    assert "Accepted publickey for root" in alert.full_log


def test_snoopy_command_alert():
    alert = _by_rule("100220")
    assert "snoopy" in alert.rule_groups
    assert alert.mitre_ids == ["T1552.004"] and alert.mitre_tactics == ["Credential Access"]
    assert alert.command == "find / -name id_rsa"
    assert alert.user == "root"
    assert alert.extra == {
        "uid": "0",
        "sid": "812",
        "ppid": "4187",
        "tty": "(none)",
        "cwd": "/root",
        "filename": "/usr/bin/find",
    }


def test_sudo_alert_keeps_both_users():
    alert = _by_rule("5402")
    assert alert.user == "admin"  # srcuser wins
    assert alert.extra["dstuser"] == "root"
    assert alert.command == "/usr/bin/systemctl reload nginx"


def test_syscheck_alerts():
    added = _by_rule("554")
    assert added.file_path == "/tmp/.cache/stage/customers.csv"
    assert added.extra["syscheck_event"] == "added"
    assert added.extra["sha256"] == "702b74a3f0164b057fbff5a3d3b25bbb7cf4e272f6276a5b8c562ed74ada1bc7"
    assert added.location == "syscheck"
    modified = _by_rule("550")
    assert modified.file_path == "/etc/nginx/nginx.conf"
    assert modified.extra["syscheck_event"] == "modified"
    assert modified.extra["sha256"].startswith("33f6c686")
    assert modified.rule_level == 7 and modified.mitre_ids == ["T1565.001"]


def test_web_access_alert_gets_url_and_user_agent():
    alert = _by_rule("31108")
    assert alert.decoder == "web-accesslog"
    assert alert.url == "/products?id=7"
    assert alert.user_agent == "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
    assert alert.src_ip == "10.10.0.13"
    scan = _by_rule("31101")
    assert scan.url == "/admin/config.php"
    assert "Nmap" in scan.user_agent


def test_url_and_user_agent_parsed_from_full_log_when_data_url_missing():
    line = '10.10.0.12 - - [22/Nov/2026:13:07:00 +0000] "POST /upload HTTP/1.1" 200 41 "-" "curl/8.5.0"'
    alert = normalize_wazuh_alert({"full_log": line, "decoder": {"name": "web-accesslog"}})
    assert alert.url == "/upload"
    assert alert.user_agent == "curl/8.5.0"


def test_parse_access_log_edge_cases():
    assert parse_access_log('1.2.3.4 - - [x] "GET / HTTP/1.1" 200 5 "-" "-"') == ("/", None)
    assert parse_access_log('1.2.3.4 - - [x] "GET /a HTTP/1.1" 200 5') == ("/a", None)  # common format: no UA
    assert parse_access_log("garbage") == (None, None)


def test_missing_and_odd_fields_never_raise():
    alert = normalize_wazuh_alert({})
    assert alert.host == "unknown" and alert.rule_id == "" and alert.rule_level == 0
    assert alert.id.startswith("noid-") and alert.ts.tzinfo is not None
    odd = normalize_wazuh_alert(
        {"rule": {"level": "7", "groups": "syslog", "mitre": None}, "data": "not-a-dict", "agent": [], "id": 12}
    )
    assert odd.rule_level == 7 and odd.rule_groups == ["syslog"] and odd.mitre_ids == []
    assert odd.id == "12"
    # Not even a dict: still an Alert.
    assert isinstance(normalize_wazuh_alert(None), Alert)  # type: ignore[arg-type]


def test_host_fallbacks():
    assert normalize_wazuh_alert({"predecoder": {"hostname": "ws-01"}, "manager": {"name": "m"}}).host == "ws-01"
    assert normalize_wazuh_alert({"manager": {"name": "wazuh-manager"}}).host == "wazuh-manager"


def test_timestamp_fallback_to_alert_id_epoch():
    alert = normalize_wazuh_alert({"id": "1795352650.16102"})
    assert alert.ts == datetime(2026, 11, 22, 13, 4, 10, tzinfo=timezone.utc)


def test_nested_data_is_flattened_into_extra():
    alert = normalize_wazuh_alert({"data": {"audit": {"exe": "/usr/bin/curl", "pid": 42}, "list": ["a", "b"]}})
    assert alert.extra == {"audit.exe": "/usr/bin/curl", "audit.pid": "42", "list": "a,b"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-11-22T13:00:00.123+0000", datetime(2026, 11, 22, 13, 0, 0, 123000, tzinfo=timezone.utc)),
        ("2026-11-22T16:00:00.000+0300", datetime(2026, 11, 22, 13, 0, 0, tzinfo=timezone.utc)),
        ("2026-11-22T13:00:00Z", datetime(2026, 11, 22, 13, 0, 0, tzinfo=timezone.utc)),
        ("2026-11-22T13:00:00", datetime(2026, 11, 22, 13, 0, 0, tzinfo=timezone.utc)),
        ("not a time", None),
        (None, None),
    ],
)
def test_parse_wazuh_timestamp(text, expected):
    assert parse_wazuh_timestamp(text) == expected


# ---------------------------------------------------------------- reading files


def test_iter_alerts_file_reads_raw_and_normalized_and_skips_bad_lines(tmp_path):
    raw = _fixture_raw()
    normalized = normalize_wazuh_alert(raw[1])
    path = tmp_path / "mixed.jsonl"
    path.write_text(
        "\n".join([json.dumps(raw[0]), "", "{not json", "[1, 2]", normalized.model_dump_json(), '{"rule_id": 5, "ts": "x"}'])
        + "\n",
        encoding="utf-8",
    )
    alerts = list(iter_alerts_file(path))
    assert [a.id for a in alerts] == [raw[0]["id"], normalized.id]
    assert alerts[1] == normalized  # normalized JSON round-trips unchanged


def test_iter_alerts_file_is_utf8(tmp_path):
    raw = _fixture_raw()[5]
    raw["full_log"] = "kullanıcı=çağrı İşlem ğüşöç 日本"
    path = tmp_path / "utf8.jsonl"
    path.write_bytes((json.dumps(raw, ensure_ascii=False) + "\n").encode("utf-8"))
    (alert,) = iter_alerts_file(path)
    assert alert.full_log == "kullanıcı=çağrı İşlem ğüşöç 日本"


# ------------------------------------------------------------------- following


def _append(path: Path, *raws: dict) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        for raw in raws:
            fh.write(json.dumps(raw) + "\n")


def _raw(n: int) -> dict:
    """A small raw alert with a recognizable id."""
    return {"timestamp": "2026-11-22T13:00:00.000+0000", "id": f"1795352400.{n}", "agent": {"name": "web-01"},
            "rule": {"id": "100210", "level": 3, "description": "test"}, "data": {"command": "whoami"}}


async def _take(gen, n: int, timeout: float = 5.0) -> list[str]:
    """Read the next n alert ids from the follower (fails on timeout)."""
    ids: list[str] = []

    async def run():
        async for alert in gen:
            ids.append(alert.id)
            if len(ids) == n:
                return

    await asyncio.wait_for(run(), timeout)
    return ids


def test_follow_waits_for_file_then_reads_it_from_start(tmp_path):
    path = tmp_path / "alerts.json"

    async def scenario():
        gen = follow_alerts(path, poll_s=0.01)
        reader = asyncio.ensure_future(_take(gen, 2))
        await asyncio.sleep(0.05)  # follower is waiting for the file
        _append(path, _raw(1), _raw(2))
        ids = await reader
        await gen.aclose()
        return ids

    assert asyncio.run(scenario()) == ["1795352400.1", "1795352400.2"]


def test_follow_skips_existing_lines_unless_from_start(tmp_path):
    path = tmp_path / "alerts.json"
    _append(path, _raw(1), _raw(2))

    async def scenario(from_start: bool, new: int, n: int):
        gen = follow_alerts(path, from_start=from_start, poll_s=0.01)
        reader = asyncio.ensure_future(_take(gen, n))
        await asyncio.sleep(0.05)
        _append(path, _raw(new))
        ids = await reader
        await gen.aclose()
        return ids

    assert asyncio.run(scenario(False, 3, 1)) == ["1795352400.3"]
    # The file now holds 1, 2, 3; from_start reads them all, then the new line 4.
    assert asyncio.run(scenario(True, 4, 4)) == ["1795352400.1", "1795352400.2", "1795352400.3", "1795352400.4"]


def test_follow_handles_partial_lines_malformed_lines_truncation_and_rotation(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text("", encoding="utf-8")

    async def scenario():
        gen = follow_alerts(path, poll_s=0.01)
        reader = asyncio.ensure_future(_take(gen, 1))
        await asyncio.sleep(0.05)
        # A line written in two pieces is read once, when complete; junk is skipped.
        line = json.dumps(_raw(1)) + "\n"
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write("this is not json\n" + line[:20])
        await asyncio.sleep(0.05)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line[20:])
        got = await reader

        # Truncation (copytruncate): the file starts again, shorter than before.
        reader = asyncio.ensure_future(_take(gen, 1))
        await asyncio.sleep(0.05)
        path.write_text(json.dumps({"id": "1795352400.2"}) + "\n", encoding="utf-8")
        got += await reader

        # Rotation: the file is renamed away and a new one takes its name.
        reader = asyncio.ensure_future(_take(gen, 2))
        await asyncio.sleep(0.05)
        os.replace(path, tmp_path / "alerts.json.1")
        await asyncio.sleep(0.05)  # follower sees no file for a while
        _append(path, _raw(3), _raw(4))
        got += await reader
        await gen.aclose()
        return got

    assert asyncio.run(scenario()) == ["1795352400.1", "1795352400.2", "1795352400.3", "1795352400.4"]
