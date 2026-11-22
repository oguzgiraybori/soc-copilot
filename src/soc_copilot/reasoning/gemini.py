"""Google Gemini provider for the Layer 2 reasoning engine (decision D14).

Why Gemini: on Google Cloud it is paid from the same trial credit as the lab VM, so the
project costs nothing out of pocket. It has the same small interface as every other
provider (R6.3, see providers.py):

    complete(system, user, schema, purpose) -> (output dict, LLMCall)

Model or API problems never raise: they come back as ``LLMCall(ok=False, error=...)``
and the engine falls back to the template output. Every call is metered (R6.4).

Authentication - nothing secret is ever committed:
  * Vertex AI (default on the VPS): the VM's service account through Application
    Default Credentials. Needs the VM access scope "cloud-platform" and the Vertex AI
    API enabled in the project.
  * Gemini API key: read from a git-ignored file (``secrets/gemini_api_key``).
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

from soc_copilot.models import LLMCall
from soc_copilot.reasoning.budget import PRICES, call_cost
from soc_copilot.reasoning.providers import _new_call

#: Default model. Check what the project can use with ``list_models()`` and set the
#: model in the config (llm.model); Flash for normal use, Pro for the demo/comparison.
DEFAULT_MODEL = "gemini-3.8-flash"
DEFAULT_API_KEY_FILE = Path("secrets") / "gemini_api_key"

#: US $ per million tokens (input, output), standard tier, valid through 31 Dec 2026, from
#: Google's Gemini pricing page (22 Nov 2026); thinking tokens are billed as output.
#: These are the models this trial project can call (checked with scripts/gemini_check.py);
#: Pro and 4.x models need a paid billing account. Google's billing report stays the source
#: of truth - the cap only needs the right order of magnitude.
GEMINI_PRICES: dict[str, tuple[float, float]] = {
    "gemini-3.8-flash": (0.75, 3.75),
    "gemini-3.6-flash": (0.75, 3.75),
    "gemini-3.5-flash-lite": (0.30, 2.50),
}
PRICES.update(GEMINI_PRICES)  # so the shared SpendLedger can meter and cap Gemini calls

#: Finish reasons that mean "no usable answer".
_BAD_FINISH = {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "LANGUAGE",
               "OTHER", "MALFORMED_RESPONSE", "MODEL_ARMOR"}


def inline_refs(schema: dict) -> dict:
    """Return a copy of a pydantic JSON schema with every local ``$ref`` replaced by its
    definition and ``$defs`` removed. Structured output then gets one plain schema, which
    every Gemini version accepts."""
    defs = schema.get("$defs", {})

    def resolve(node: Any) -> Any:
        if isinstance(node, dict):
            if "$ref" in node:
                name = node["$ref"].split("/")[-1]
                merged = {**resolve(copy.deepcopy(defs[name])),
                          **{k: v for k, v in node.items() if k != "$ref"}}
                return merged
            return {k: resolve(v) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [resolve(v) for v in node]
        return node

    return resolve(schema)


def read_gemini_key(path: Path | str | None = None) -> str:
    file = Path(path) if path is not None else DEFAULT_API_KEY_FILE
    key = file.read_text(encoding="utf-8").strip()
    if not key:
        raise ValueError(f"Gemini API key file {file} is empty")
    return key


def make_client(*, vertexai: bool = True, project: str | None = None, location: str = "global",
                api_key_file: Path | str | None = None, timeout_s: float = 180.0, attempts: int = 3):
    """Create a google-genai client. Imported lazily: tests and offline replay never need it."""
    from google import genai
    from google.genai import types

    http = types.HttpOptions(timeout=int(timeout_s * 1000),
                             retry_options=types.HttpRetryOptions(attempts=attempts))
    if api_key_file is not None:
        return genai.Client(api_key=read_gemini_key(api_key_file), http_options=http)
    if project is None:  # the service account's own project (Application Default Credentials)
        import google.auth

        _, project = google.auth.default()
    return genai.Client(vertexai=vertexai, project=project, location=location, http_options=http)


class GeminiProvider:
    """Gemini with structured JSON output (D14). Default: a Flash model, low thinking."""

    name = "gemini"

    def __init__(self, model: str = DEFAULT_MODEL, *, client: Any = None, vertexai: bool = True,
                 project: str | None = None, location: str = "global",
                 api_key_file: Path | str | None = None, max_tokens: int = 8000,
                 thinking: str = "low", timeout_s: float = 180.0):
        if model not in PRICES:
            raise ValueError(f"no price for model {model!r}: add it to GEMINI_PRICES so the spend cap can meter it")
        self.model = model
        self.max_tokens = max_tokens
        self.thinking = thinking
        self.client = client or make_client(vertexai=vertexai, project=project, location=location,
                                            api_key_file=api_key_file, timeout_s=timeout_s)

    def _thinking_config(self) -> dict | None:
        """Gemini 3.x takes a thinking level. "low" keeps cost and latency down: the incident
        structure is already built by the correlator, the model only has to explain it."""
        if "lite" in self.model:
            return None  # the lite models do not think by default
        return {"thinking_level": "low" if self.thinking in ("none", "low") else "high"}

    def build_config(self, system: str, schema: dict) -> dict:
        """GenerateContentConfig fields (kept as a dict so tests can check them)."""
        config = {
            "system_instruction": system,
            "response_mime_type": "application/json",
            "response_json_schema": inline_refs(schema),
            "max_output_tokens": self.max_tokens,
        }
        thinking = self._thinking_config()
        if thinking is not None:
            config["thinking_config"] = thinking
        return config

    def complete(self, system: str, user: str, schema: dict, purpose: str) -> tuple[dict, LLMCall]:
        config = self.build_config(system, schema)
        started = time.monotonic()
        try:
            response = self.client.models.generate_content(model=self.model, contents=user, config=config)
        except Exception as exc:  # noqa: BLE001 - APIError (4xx/5xx after retries) or network error
            code = getattr(exc, "code", None)
            label = f"HTTP {code}" if code else type(exc).__name__
            return {}, _new_call(self.name, self.model, purpose, started, ok=False,
                                 error=f"gemini {label}: {getattr(exc, 'message', None) or exc}")

        usage = getattr(response, "usage_metadata", None)
        input_tokens = int(getattr(usage, "prompt_token_count", 0) or 0)
        cached = int(getattr(usage, "cached_content_token_count", 0) or 0)
        # Thinking tokens are billed as output tokens.
        output_tokens = int(getattr(usage, "candidates_token_count", 0) or 0) + \
            int(getattr(usage, "thoughts_token_count", 0) or 0)
        cost = call_cost(self.model, input_tokens - cached, output_tokens, cache_read_tokens=cached)
        candidates = getattr(response, "candidates", None) or []
        finish = getattr(getattr(candidates[0], "finish_reason", None), "name", None) if candidates else None
        if finish is None and candidates:
            finish = str(getattr(candidates[0], "finish_reason", "") or "") or None

        def call(ok: bool = True, error: str | None = None) -> LLMCall:
            return _new_call(self.name, self.model, purpose, started, input_tokens=input_tokens,
                             output_tokens=output_tokens, cache_read_tokens=cached, cost_usd=cost,
                             ok=ok, error=error, stop_reason=finish)

        feedback = getattr(response, "prompt_feedback", None)
        if feedback is not None and getattr(feedback, "block_reason", None):
            return {}, call(False, f"prompt blocked by Gemini ({feedback.block_reason})")
        if not candidates:
            return {}, call(False, "no candidates in the response")
        if finish == "MAX_TOKENS":
            return {}, call(False, f"answer cut off at max_tokens={self.max_tokens}")
        if finish in _BAD_FINISH:
            return {}, call(False, f"model stopped without an answer (finish_reason {finish})")
        try:
            text = response.text
        except Exception as exc:  # noqa: BLE001 - e.g. no text part
            return {}, call(False, f"no text in the response: {exc}")
        try:
            output = json.loads(text or "")
        except json.JSONDecodeError as exc:
            return {}, call(False, f"answer is not valid JSON: {exc}")
        if not isinstance(output, dict):
            return {}, call(False, "answer is not a JSON object")
        return output, call()

    def list_models(self) -> list[str]:
        """Names of the models this project can call (to choose llm.model in the config)."""
        return sorted(m.name for m in self.client.models.list())
