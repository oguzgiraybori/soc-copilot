"""GeminiProvider tests with a fake client (no network, no credentials)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from soc_copilot.reasoning.budget import PRICES, SpendLedger, call_cost
from soc_copilot.reasoning.gemini import GeminiProvider, inline_refs
from soc_copilot.reasoning.schema import AnalysisOutput

SCHEMA = AnalysisOutput.model_json_schema()


def fake_response(text: str = '{"ok": true}', finish: str = "STOP", prompt: int = 2000, out: int = 300,
                  thoughts: int = 200, block: str | None = None, candidates: bool = True):
    usage = SimpleNamespace(prompt_token_count=prompt, candidates_token_count=out,
                            thoughts_token_count=thoughts, cached_content_token_count=0)
    cands = [SimpleNamespace(finish_reason=SimpleNamespace(name=finish))] if candidates else []
    return SimpleNamespace(text=text, usage_metadata=usage, candidates=cands,
                           prompt_feedback=SimpleNamespace(block_reason=block) if block else None)


class FakeModels:
    def __init__(self, response=None, error: Exception | None = None):
        self.response, self.error, self.calls = response, error, []

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        if self.error:
            raise self.error
        return self.response


def provider(response=None, error=None, model="gemini-2.5-flash", **kw):
    client = SimpleNamespace(models=FakeModels(response, error))
    return GeminiProvider(model, client=client, **kw), client.models


def test_request_uses_structured_json_output_and_system_instruction():
    p, models = provider(fake_response())
    out, call = p.complete("SYSTEM", "USER", SCHEMA, "incident_analysis")
    assert out == {"ok": True} and call.ok
    sent = models.calls[0]
    assert sent["model"] == "gemini-2.5-flash" and sent["contents"] == "USER"
    cfg = sent["config"]
    assert cfg["system_instruction"] == "SYSTEM"
    assert cfg["response_mime_type"] == "application/json"
    assert "$defs" not in json.dumps(cfg["response_json_schema"])  # refs inlined
    assert cfg["thinking_config"] == {"thinking_budget": 1024}


def test_metering_counts_thinking_as_output():
    p, _ = provider(fake_response(prompt=10_000, out=1_000, thoughts=2_000))
    _, call = p.complete("s", "u", SCHEMA, "incident_analysis")
    assert call.input_tokens == 10_000 and call.output_tokens == 3_000
    assert call.cost_usd == pytest.approx(call_cost("gemini-2.5-flash", 10_000, 3_000))
    assert call.cost_usd == pytest.approx((10_000 * 0.30 + 3_000 * 2.50) / 1e6)
    ledger = SpendLedger(cap_usd=30.0)
    ledger.record(call)
    assert ledger.total_usd == pytest.approx(call.cost_usd)


@pytest.mark.parametrize("finish", ["SAFETY", "MAX_TOKENS", "RECITATION"])
def test_bad_finish_reasons_are_errors_not_exceptions(finish):
    p, _ = provider(fake_response(finish=finish))
    out, call = p.complete("s", "u", SCHEMA, "x")
    assert out == {} and not call.ok and call.error


def test_blocked_prompt_invalid_json_and_api_errors():
    p, _ = provider(fake_response(block="PROHIBITED_CONTENT"))
    assert not p.complete("s", "u", SCHEMA, "x")[1].ok
    p, _ = provider(fake_response(text="not json"))
    assert "not valid JSON" in p.complete("s", "u", SCHEMA, "x")[1].error
    err = RuntimeError("boom")
    err.code = 429
    p, _ = provider(error=err)
    out, call = p.complete("s", "u", SCHEMA, "x")
    assert out == {} and not call.ok and "429" in call.error


def test_gemini3_uses_thinking_level_and_unknown_models_are_refused():
    p, models = provider(fake_response(), model="gemini-3-pro-preview")
    p.complete("s", "u", SCHEMA, "x")
    assert models.calls[0]["config"]["thinking_config"] == {"thinking_level": "low"}
    with pytest.raises(ValueError):
        GeminiProvider("gemini-unknown", client=SimpleNamespace(models=FakeModels()))


def test_all_gemini_models_have_prices():
    for m in ("gemini-2.5-flash", "gemini-2.5-pro", "gemini-3-pro-preview"):
        assert m in PRICES


def test_inline_refs_resolves_nested_definitions():
    schema = {"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}},
              "$defs": {"A": {"type": "object", "properties": {"b": {"$ref": "#/$defs/B"}}},
                        "B": {"type": "string"}}}
    flat = inline_refs(schema)
    assert flat["properties"]["a"]["properties"]["b"] == {"type": "string"}
    assert "$defs" not in flat
