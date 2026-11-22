"""Tests for soc_copilot.runs (ARCHITECTURE 4.2): the saved-run dataset format."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc_copilot.models import (
    AlertLabel,
    AuditEvent,
    BenignAction,
    GroundTruthStep,
    LLMCall,
    RunMeta,
    StreamEvent,
)
from soc_copilot.runs import (
    ALERTS_FILE,
    EVENTS_FILE,
    META_FILE,
    RAW_ALERTS_FILE,
    RunDir,
    list_runs,
)
from soc_copilot.synth import make_synthetic_run

T0 = datetime(2026, 11, 22, 13, 0, tzinfo=timezone.utc)
FIXTURE = Path(__file__).parent / "fixtures" / "wazuh_alerts_sample.jsonl"


def _meta(run_id: str, started_at: datetime = T0) -> RunMeta:
    return RunMeta(run_id=run_id, scenario="s1-discovery-exfil", started_at=started_at,
                   hosts={"web-01": "10.10.0.11"}, notes="çalıştırma notu: ğüşİöç")


def test_create_open_and_meta_round_trip(tmp_path):
    run = RunDir.create(tmp_path, _meta("run-001"))
    assert run.path == tmp_path / "run-001"
    assert (run.path / META_FILE).is_file() and (run.path / "copilot").is_dir()
    opened = RunDir.open(tmp_path / "run-001")
    assert opened.run_id == "run-001"
    assert opened.meta == _meta("run-001")

    later = opened.meta.model_copy(update={"ended_at": T0 + timedelta(minutes=15)})
    opened.write_meta(later)
    assert RunDir.open(run.path).meta.ended_at == T0 + timedelta(minutes=15)


def test_create_refuses_to_overwrite_and_bad_run_ids(tmp_path):
    RunDir.create(tmp_path, _meta("run-001"))
    with pytest.raises(FileExistsError):
        RunDir.create(tmp_path, _meta("run-001"))
    RunDir.create(tmp_path, _meta("run-001"), exist_ok=True)  # explicit overwrite is allowed
    for bad in ("../evil", "a/b", "a\\b", "..", ".hidden", ""):
        with pytest.raises(ValueError):
            RunDir.create(tmp_path, _meta(bad))


def test_open_requires_meta(tmp_path):
    (tmp_path / "not-a-run").mkdir()
    with pytest.raises(FileNotFoundError):
        RunDir.open(tmp_path / "not-a-run")


def test_missing_files_read_as_empty(tmp_path):
    run = RunDir.create(tmp_path, _meta("empty"))
    assert run.read_alerts() == []
    assert run.read_ground_truth() == [] and run.read_benign() == [] and run.read_labels() == []
    assert run.read_events() == [] and run.read_llm_calls() == [] and run.read_audit() == []


def test_every_file_round_trips(tmp_path):
    meta, alerts, steps, benign = make_synthetic_run(3, inject=True)
    run = RunDir.create(tmp_path, meta)
    labels = [AlertLabel(alert_id=a.id, label="benign", reason="no-match") for a in alerts]
    events = [StreamEvent(seq=i, ts=T0, type="status", data={"msg": f"olay {i} ✓"}) for i in range(3)]
    calls = [LLMCall(id="c1", ts=T0, provider="mock", model="m", purpose="incident_analysis", cost_usd=0.01)]
    audit = [AuditEvent(ts=T0, kind="proposal_created", proposal_id="PRP-0001", target="db-01", actor="copilot")]

    run.write_alerts(alerts)
    run.write_ground_truth(steps)
    run.write_benign(benign)
    run.write_labels(labels)
    run.write_events(events)
    run.write_llm_calls(calls)
    run.write_audit(audit)

    again = RunDir.open(run.path)
    assert again.meta == meta
    assert again.read_alerts() == alerts  # raw Wazuh JSON included
    assert again.read_ground_truth() == steps
    assert again.read_benign() == benign
    assert again.read_labels() == labels
    assert again.read_events() == events
    assert again.read_llm_calls() == calls
    assert again.read_audit() == audit


def test_files_are_utf8_with_lf_line_endings(tmp_path):
    run = RunDir.create(tmp_path, _meta("utf8"))
    run.write_benign([BenignAction(ts=T0, host="ws-01", actor="alice", action="web_browse", detail="arama: çiçek 日本")])
    run.append_event(StreamEvent(seq=1, ts=T0, type="status", data={"msg": "İzole edildi"}))
    for name in ("benign.jsonl", EVENTS_FILE, META_FILE):
        data = (run.path / name).read_bytes()
        assert b"\r\n" not in data
        data.decode("utf-8")  # raises if not UTF-8
    assert "çiçek 日本" in (run.path / "benign.jsonl").read_bytes().decode("utf-8")
    assert run.read_benign()[0].detail == "arama: çiçek 日本"
    assert run.read_events()[0].data["msg"] == "İzole edildi"


def test_append_helpers_add_one_line_each(tmp_path):
    meta, alerts, _, _ = make_synthetic_run(0, noise=0.2)
    run = RunDir.create(tmp_path, meta)
    for alert in alerts[:3]:
        run.append_alert(alert)
    for seq in range(2):
        run.append_event(StreamEvent(seq=seq, ts=T0, type="alert", data={"n": seq}))
    run.append_llm_call(LLMCall(id="c1", ts=T0, provider="mock", model="m", purpose="p"))
    run.append_audit(AuditEvent(ts=T0, kind="approved", proposal_id="PRP-0001", target="db-01", actor="analyst:ayse"))
    run.append_audit(AuditEvent(ts=T0, kind="executed", proposal_id="PRP-0001", target="db-01", actor="system"))

    assert run.read_alerts() == alerts[:3]
    assert [e.seq for e in run.read_events()] == [0, 1]
    assert len(run.read_llm_calls()) == 1
    assert [a.kind for a in run.read_audit()] == ["approved", "executed"]


def test_readers_skip_malformed_lines(tmp_path):
    run = RunDir.create(tmp_path, _meta("crashy"))
    run.append_event(StreamEvent(seq=1, ts=T0, type="status", data={}))
    with (run.path / EVENTS_FILE).open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 2, "ts": "2026-11-22T13:00:00Z", "ty')  # half-written last line after a crash
    assert [e.seq for e in run.read_events()] == [1]


def test_read_alerts_accepts_raw_wazuh_lines(tmp_path):
    run = RunDir.create(tmp_path, _meta("raw"))
    (run.path / ALERTS_FILE).write_bytes(FIXTURE.read_bytes())
    alerts = run.read_alerts()
    assert len(alerts) == 11 and alerts[0].raw is not None


def test_read_alerts_falls_back_to_the_lab_runners_raw_file(tmp_path):
    # lab/run_scenario.py always writes alerts.raw.jsonl; alerts.jsonl only if it could normalize.
    run = RunDir.create(tmp_path, _meta("lab"))
    (run.path / RAW_ALERTS_FILE).write_bytes(FIXTURE.read_bytes())
    assert len(run.read_alerts()) == 11
    run.write_alerts(run.read_alerts()[:3])  # the normalized file wins once it exists
    assert len(run.read_alerts()) == 3


def test_list_runs_sorted_by_start_and_skips_junk(tmp_path):
    for run_id, minutes in (("b", 30), ("a", 60), ("c", 0)):
        RunDir.create(tmp_path, _meta(run_id, T0 + timedelta(minutes=minutes)))
    (tmp_path / "no-meta").mkdir()
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / META_FILE).write_text("{not json", encoding="utf-8")
    (tmp_path / "file.txt").write_text("x", encoding="utf-8")
    naive = _meta("naive", datetime(2026, 11, 22, 13, 45))  # naive time is taken as UTC
    (tmp_path / "naive").mkdir()
    (tmp_path / "naive" / META_FILE).write_text(json.dumps(naive.model_dump(mode="json")), encoding="utf-8")

    assert [r.run_id for r in list_runs(tmp_path)] == ["c", "b", "naive", "a"]
    assert list_runs(tmp_path / "does-not-exist") == []


def test_ground_truth_step_with_optional_fields(tmp_path):
    run = RunDir.create(tmp_path, _meta("gt"))
    step = GroundTruthStep(step_id="link-1", order=0, ts_start=T0, host="web-01", command="whoami")
    run.write_ground_truth([step])
    assert run.read_ground_truth() == [step]
