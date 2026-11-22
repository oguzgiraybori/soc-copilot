"""Spend metering and the spend cap (R6.4)."""

from datetime import datetime, timezone

import pytest

from soc_copilot.models import LLMCall
from soc_copilot.reasoning.budget import (
    BudgetExceeded,
    SpendLedger,
    call_cost,
    estimate_cost,
)


def make_call(cost: float, n: int = 1, ok: bool = True) -> LLMCall:
    return LLMCall(id=f"llm-{n}", ts=datetime(2026, 11, 22, tzinfo=timezone.utc), provider="anthropic",
                   model="claude-haiku-5-5", purpose="incident_analysis", input_tokens=1000,
                   output_tokens=100, cost_usd=cost, ok=ok)


def test_haiku_cost_per_million_tokens():
    # $0.10 / $0.50 per million tokens while the prompt is at most 100K tokens
    assert call_cost("claude-haiku-5-5", 100_000, 0) == pytest.approx(0.01)
    assert call_cost("claude-haiku-5-5", 0, 1_000_000) == pytest.approx(0.50)
    # a typical incident: 10K tokens in, 2K out
    assert call_cost("claude-haiku-5-5", 10_000, 2_000) == pytest.approx(0.001 + 0.001)


def test_haiku_long_prompt_uses_second_rate_card():
    # above 100K prompt tokens: $0.50 in / $2.50 out
    assert call_cost("claude-haiku-5-5", 150_000, 1_000) == pytest.approx(0.075 + 0.0025)
    assert call_cost("claude-haiku-5-5", 100_000, 0) == pytest.approx(0.01)  # exactly 100K: normal rate


def test_sonnet_cost():
    assert call_cost("claude-sonnet-5-5", 10_000, 2_000) == pytest.approx(0.02 + 0.02)
    assert call_cost("claude-sonnet-5-5", 1_000_000, 1_000_000) == pytest.approx(12.0)


def test_cache_reads_and_writes():
    # cache reads 0.1x input, 5-minute cache writes 1.25x input
    assert call_cost("claude-haiku-5-5", 0, 0, cache_read_tokens=100_000) == pytest.approx(0.001)
    assert call_cost("claude-sonnet-5-5", 0, 0, cache_write_tokens=1_000_000) == pytest.approx(2.5)


def test_local_and_mock_models_cost_nothing():
    assert call_cost("llama3.1:8b", 50_000, 5_000) == 0.0
    assert call_cost("mock", 50_000, 5_000) == 0.0


def test_estimate_is_worst_case():
    # 30K characters of prompt and the full max_tokens answer
    estimate = estimate_cost("claude-haiku-5-5", 30_000, 8_000)
    assert estimate >= call_cost("claude-haiku-5-5", 30_000 // 4, 8_000)
    assert estimate == pytest.approx(call_cost("claude-haiku-5-5", 10_000, 8_000))


def test_cap_enforced():
    ledger = SpendLedger(None, cap_usd=0.05)
    ledger.record(make_call(0.04))
    assert ledger.total_usd == pytest.approx(0.04)
    assert ledger.would_exceed(0.02)
    assert not ledger.would_exceed(0.005)
    ledger.check_or_raise(0.005)  # fine
    with pytest.raises(BudgetExceeded):
        ledger.check_or_raise(0.02)


def test_cap_reached_blocks_any_paid_call():
    ledger = SpendLedger(None, cap_usd=0.01)
    ledger.record(make_call(0.01))
    with pytest.raises(BudgetExceeded):
        ledger.check_or_raise(0.0001)
    ledger.check_or_raise(0.0)  # a local model (cost 0) may still run


def test_ledger_persists_across_restarts(tmp_path):
    path = tmp_path / "state" / "spend.jsonl"
    first = SpendLedger(path, cap_usd=0.05)
    first.record(make_call(0.02, 1))
    first.record(make_call(0.02, 2, ok=False))  # failed calls count too
    assert path.read_bytes().count(b"\n") == 2
    assert b"\r\n" not in path.read_bytes()  # LF lines on Windows too

    restarted = SpendLedger(path, cap_usd=0.05)
    assert [c.id for c in restarted.calls] == ["llm-1", "llm-2"]
    assert restarted.total_usd == pytest.approx(0.04)
    with pytest.raises(BudgetExceeded):  # the cap still holds after the restart
        restarted.check_or_raise(0.02)
    assert restarted.snapshot() == {"total_usd": pytest.approx(0.04), "cap_usd": 0.05, "calls": 2}


def test_ledger_skips_broken_line(tmp_path):
    path = tmp_path / "spend.jsonl"
    path.write_text(make_call(0.01, 1).model_dump_json() + "\n" + '{"id": "llm-2", "ts": "2026-11', encoding="utf-8")
    ledger = SpendLedger(path)
    assert [c.id for c in ledger.calls] == ["llm-1"]
    assert ledger.cap_usd == 30.0
