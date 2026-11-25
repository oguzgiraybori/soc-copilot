"""Model providers for the Layer 2 reasoning engine (R6.3: model-agnostic, switched by configuration).

Every provider has the same small interface:

    complete(system, user, schema, purpose) -> (output dict, LLMCall)

A provider does not raise for model or API problems: they come back as
``LLMCall(ok=False, error=...)`` with an empty dict, and the engine falls back to the
template output. Every call is metered (tokens, cost, latency) for the spend ledger (R6.4).

- AnthropicProvider - hosted Claude through the official ``anthropic`` SDK (default).
- OllamaProvider    - optional local model over HTTP (R6.3).
- MockProvider      - deterministic, for tests (``echo_analysis`` answers from the prompt itself).
- RecordedProvider  - replays outputs recorded earlier: offline re-analysis, no API spend.
- RecordingProvider - wraps a real provider and keeps its outputs for RecordedProvider.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import time
import urllib.request
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

import anthropic

from soc_copilot.models import LLMCall
from soc_copilot.reasoning.budget import PRICES, call_cost

#: Default location of the Anthropic API key (git-ignored: .gitignore has `secrets/`).
DEFAULT_API_KEY_FILE = Path("secrets") / "anthropic_api_key"
#: Models that may opt into server-side refusal fallback (Haiku 5.5 has none).
SERVER_FALLBACK_MODELS = {"claude-sonnet-5-5"}
SERVER_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class LLMProvider(Protocol):
    name: str  # "anthropic", "ollama", "mock", "recorded"
    model: str
    max_tokens: int  # worst-case output tokens, used for the pre-call spend estimate

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]: ...


def _new_call(provider: str, model: str, purpose: str, started: float, **fields: Any) -> LLMCall:
    """LLMCall for a call that started at time.monotonic() == ``started`` (ts = start time)."""
    latency = time.monotonic() - started
    return LLMCall(
        id=f"llm-{uuid.uuid4().hex[:12]}",
        ts=datetime.now(timezone.utc) - timedelta(seconds=latency),
        provider=provider,
        model=model,
        purpose=purpose,
        latency_s=round(latency, 3),
        **fields,
    )


def read_api_key(path: Path | str | None = None) -> str:
    """Read the Anthropic API key from a git-ignored file (brief §11).

    Never from environment variables: other programs on the same laptop would pick up an
    exported ANTHROPIC_API_KEY and bill their own calls to it.
    """
    file = Path(path) if path is not None else DEFAULT_API_KEY_FILE
    try:
        key = file.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        raise FileNotFoundError(f"Anthropic API key file not found: {file} (keep it git-ignored)") from None
    if not key:
        raise ValueError(f"Anthropic API key file {file} is empty")
    return key


# ------------------------------------------------------------------------------ Anthropic


class AnthropicProvider:
    """Hosted Claude with structured JSON output. Default model: Haiku 5.5 (R6.3, D11)."""

    name = "anthropic"

    def __init__(
        self,
        model: str = "claude-haiku-5-5",
        api_key_file: Path | str | None = None,
        max_tokens: int = 8000,
        effort: str = "low",
        timeout_s: float = 180.0,
        max_retries: int = 2,
    ):
        if model not in PRICES:
            raise ValueError(f"no price for model {model!r}: add it to budget.PRICES so the spend cap can meter it")
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort
        # The key is passed explicitly, so the SDK never needs ANTHROPIC_API_KEY in the environment.
        # max_retries: the SDK itself retries connection errors, 408/409/429 and 5xx with backoff.
        self.client = anthropic.Anthropic(api_key=read_api_key(api_key_file), timeout=timeout_s,
                                          max_retries=max_retries)

    def build_request(self, system: str, user: str, schema: dict) -> dict:
        """Keyword arguments for messages.create (kept separate so tests can check them)."""
        request: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,  # covers the model's (adaptive) thinking plus the JSON answer
            "system": system,
            "messages": [{"role": "user", "content": user}],  # no assistant prefill: current models reject it
            # Structured output: the answer is JSON matching `schema`. Haiku 5.5 / Sonnet 5.5 think
            # adaptively by default; `effort` sets how much. No temperature/top_p: rejected by these models.
            "output_config": {"effort": self.effort, "format": {"type": "json_schema", "schema": schema}},
        }
        if self.model in SERVER_FALLBACK_MODELS:
            # Sonnet 5.5's safety classifiers can decline a request (stop_reason "refusal"). With
            # server-side fallback the API re-runs a declined request on Anthropic's recommended
            # fallback model inside the same call; "default" picks it by refusal category.
            request["betas"] = [SERVER_FALLBACK_BETA]
            request["fallbacks"] = "default"
        return request

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        request = self.build_request(system, user, schema)
        started = time.monotonic()
        try:
            if "betas" in request:
                response = self.client.beta.messages.create(**request)
            else:
                response = self.client.messages.create(**request)
        except anthropic.APIStatusError as exc:  # 4xx/5xx left after the SDK's retries
            return {}, _new_call(self.name, self.model, purpose, started, ok=False,
                                 error=f"HTTP {exc.status_code}: {exc.message}")
        except anthropic.APIConnectionError as exc:  # network problem or timeout
            return {}, _new_call(self.name, self.model, purpose, started, ok=False,
                                 error=f"connection error: {exc}")

        # Metering. With a server-side fallback, usage.iterations lists every attempt (each is billed).
        usage = response.usage
        parts = getattr(usage, "iterations", None) or [usage]
        input_tokens = sum(part.input_tokens or 0 for part in parts)
        output_tokens = sum(part.output_tokens or 0 for part in parts)
        cache_read = sum(getattr(part, "cache_read_input_tokens", 0) or 0 for part in parts)
        cache_write = sum(getattr(part, "cache_creation_input_tokens", 0) or 0 for part in parts)
        # Price of the requested model: its fallback (Sonnet 5) has the same per-token prices.
        cost = call_cost(self.model, input_tokens, output_tokens, cache_read, cache_write)
        served_by = getattr(response, "model", None) or self.model

        def call(ok: bool = True, error: str | None = None) -> LLMCall:
            return _new_call(self.name, served_by, purpose, started, input_tokens=input_tokens,
                             output_tokens=output_tokens, cache_read_tokens=cache_read,
                             cache_write_tokens=cache_write, cost_usd=cost, ok=ok, error=error,
                             stop_reason=response.stop_reason)

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) or "unspecified"
            return {}, call(False, f"model refused the request (category: {category})")
        if response.stop_reason == "max_tokens":
            return {}, call(False, f"answer cut off at max_tokens={self.max_tokens}")
        # Read blocks by type: the answer can start with (empty) thinking blocks.
        text = next((block.text for block in response.content if block.type == "text"), None)
        if text is None:
            return {}, call(False, "no text block in the response")
        try:
            output = json.loads(text)
        except json.JSONDecodeError as exc:
            return {}, call(False, f"answer is not valid JSON: {exc}")
        if not isinstance(output, dict):
            return {}, call(False, "answer is not a JSON object")
        return output, call()


# --------------------------------------------------------------------------------- Ollama


class OllamaProvider:
    """Optional local model served by Ollama (R6.3). Local calls cost nothing."""

    name = "ollama"

    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434", max_tokens: int = 8000,
                 num_ctx: int = 32768, timeout_s: float = 600.0):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_tokens = max_tokens
        self.num_ctx = num_ctx  # Ollama's default context is small and would silently cut the prompt
        self.timeout_s = timeout_s

    def build_request(self, system: str, user: str, schema: dict) -> dict:
        return {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema,  # Ollama constrains the answer to this JSON schema
            "stream": False,
            "options": {"num_predict": self.max_tokens, "num_ctx": self.num_ctx, "temperature": 0},
        }

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        body = json.dumps(self.build_request(system, user, schema)).encode("utf-8")
        request = urllib.request.Request(f"{self.base_url}/api/chat", data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                reply = json.loads(response.read().decode("utf-8"))
        except (OSError, ValueError) as exc:  # URLError, timeouts, refused connection, bad JSON
            return {}, _new_call(self.name, self.model, purpose, started, ok=False, error=f"ollama: {exc}")

        def call(ok: bool = True, error: str | None = None) -> LLMCall:
            return _new_call(self.name, self.model, purpose, started,
                             input_tokens=reply.get("prompt_eval_count", 0) or 0,
                             output_tokens=reply.get("eval_count", 0) or 0,
                             ok=ok, error=error, stop_reason=reply.get("done_reason"))

        if reply.get("done_reason") == "length":
            return {}, call(False, f"answer cut off at max_tokens={self.max_tokens}")
        try:
            output = json.loads(reply["message"]["content"])
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            return {}, call(False, f"answer is not valid JSON: {exc}")
        if not isinstance(output, dict):
            return {}, call(False, "answer is not a JSON object")
        return output, call()


# --------------------------------------------------------------------- test and replay helpers


class MockProvider:
    """Deterministic provider for tests: returns a canned dict, or what ``response(system, user,
    schema, purpose)`` returns. ``error`` simulates a failed call. Requests are kept in ``requests``."""

    name = "mock"

    def __init__(self, response: dict | Callable[[str, str, dict, str], dict] | None = None, *,
                 model: str = "mock", error: str | None = None, max_tokens: int = 1000,
                 input_tokens: int = 1000, output_tokens: int = 500):
        self.response = response
        self.model = model
        self.error = error
        self.max_tokens = max_tokens
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.requests: list[dict] = []

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        started = time.monotonic()
        self.requests.append({"system": system, "user": user, "schema": schema, "purpose": purpose})
        if self.error:
            return {}, _new_call(self.name, self.model, purpose, started, ok=False, error=self.error)
        try:
            output = (self.response(system, user, schema, purpose) if callable(self.response)
                      else copy.deepcopy(self.response or {}))
        except Exception as exc:  # a test may simulate a provider bug this way
            return {}, _new_call(self.name, self.model, purpose, started, ok=False, error=f"mock error: {exc}")
        return output, _new_call(self.name, self.model, purpose, started, input_tokens=self.input_tokens,
                                 output_tokens=self.output_tokens,
                                 cost_usd=call_cost(self.model, self.input_tokens, self.output_tokens),
                                 stop_reason="end_turn")


#: A timeline line of prompt.build_messages: "A3  2026-11-22T10:00:30Z  web-01  rule 5715 (level 3)  mitre T1078  ..."
_EVENT_LINE = re.compile(r"^(A\d+)  \S+  (\S+)  rule (\S+) \(level (\d+)\)  mitre (\S+)  ")
_ENTRY_HOST = re.compile(r"^Entry host \([^)]*\): (\S+)", re.MULTILINE)  # any wording in the brackets


def echo_analysis(system: str, user: str, schema: dict, purpose: str) -> dict:
    """A MockProvider answer read from the prompt itself (no model involved).

    One narrative step per timeline line (citing its alias and the ATT&CK ids listed on it), a
    one-claim report, and a proposal to isolate the incident's entry host. Deterministic and always
    verifiable, so tests and ``soc-copilot process --reasoner mock`` exercise the whole LLM path
    (prompt -> verification -> approval gate) at no cost.
    """
    steps = []
    for line in user.splitlines():
        match = _EVENT_LINE.match(line)
        if match:
            alias, host, rule_id, level, mitre = match.groups()
            steps.append({"step": len(steps) + 1, "text": f"{host}: Wazuh rule {rule_id} (level {level}) fired.",
                          "citations": [alias], "technique_ids": [] if mitre == "-" else mitre.split(","),
                          "host": host, "tactic": ""})
    entry = _ENTRY_HOST.search(user)
    target = entry.group(1) if entry else ""
    on_target = [s["citations"][0] for s in steps if s["host"] == target]
    cite = on_target[:1] or [s["citations"][0] for s in steps[:1]]
    return {
        "narrative": steps,
        "report": {
            "title": f"Mock analysis: {len(steps)} correlated events",
            "severity": "high",
            "sections": [{"title": "Summary", "claims": [
                {"text": f"{len(steps)} correlated events, entry host {target or 'unknown'}.",
                 "citations": cite, "technique_ids": []}]}],
            "recommendations": [{"text": f"Review the activity on {target or 'the hosts'}.", "citations": cite}],
        },
        "proposal": {"action": "isolate_host" if on_target else "none", "target": target if on_target else "",
                     "rationale": f"{target} is where the incident started (mock answer).", "citations": cite},
    }


def prompt_key(system: str, user: str) -> str:
    """Stable key of one request. The same incident version gives the same prompt, so the same key."""
    return hashlib.sha256(f"{system}\n\x00\n{user}".encode("utf-8")).hexdigest()[:16]


class RecordedProvider:
    """Replays outputs recorded earlier, keyed by ``prompt_key(system, user)`` (no API spend).

    ``records``: one output per prompt. ``sequences`` (optional): every output a prompt got, in
    the order given; the n-th request for a prompt then gets the n-th output (the last one again
    once they run out). A real model answers the same prompt differently each time (an evaluation
    asks some prompts several times), so only the sequences replay its answers exactly as given.
    """

    name = "recorded"

    def __init__(self, records: dict[str, dict], model: str = "recorded",
                 sequences: dict[str, list[dict]] | None = None):
        self.records = records
        self.sequences = sequences or {}
        self.served: dict[str, int] = {}  # prompt key -> outputs of its sequence handed out so far
        self.model = model
        self.max_tokens = 0

    def next_index(self, key: str) -> int:
        """Which output of the prompt's sequence the next request for it gets (0 = the first)."""
        sequence = self.sequences.get(key)
        return min(self.served.get(key, 0), len(sequence) - 1) if sequence else 0

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        started = time.monotonic()
        key = prompt_key(system, user)
        if self.sequences.get(key):
            output = self.sequences[key][self.next_index(key)]
            self.served[key] = self.served.get(key, 0) + 1
        elif key in self.records:
            output = self.records[key]
        else:
            return {}, _new_call(self.name, self.model, purpose, started, ok=False,
                                 error=f"no recorded output for this prompt (key {key})")
        return copy.deepcopy(output), _new_call(self.name, self.model, purpose, started, stop_reason="recorded")


class RecordingProvider:
    """Wraps a real provider and keeps each successful output under ``prompt_key()``, so the same
    incidents can be re-analysed later with RecordedProvider: ``records`` holds a prompt's latest
    output, ``sequences`` all of its outputs in the order given."""

    def __init__(self, inner: LLMProvider, records: dict[str, dict] | None = None):
        self.inner = inner
        self.records: dict[str, dict] = records if records is not None else {}
        self.sequences: dict[str, list[dict]] = {}
        self.name = inner.name
        self.model = inner.model
        self.max_tokens = inner.max_tokens

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        output, call = self.inner.complete(system, user, schema, purpose)
        if call.ok:
            key = prompt_key(system, user)
            self.records[key] = copy.deepcopy(output)
            self.sequences.setdefault(key, []).append(copy.deepcopy(output))
        return output, call
