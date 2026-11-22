"""Spend metering and the application's own spend cap for hosted LLM calls (R6.4, brief §11).

Every model call becomes an ``LLMCall`` record (tokens, cost, latency). ``SpendLedger``
appends each record to a JSON-lines file, so the total - and therefore the US $30 cap -
survives restarts. Before a call, the engine asks the ledger whether the call's
worst-case cost would push the total over the cap; if so the call is not made
(``BudgetExceeded``) and the engine falls back to the template output.

Prices are US $ per million tokens (Anthropic price list, November 2026). Models that
are not in the table (a local Ollama model, the mock and recorded providers) cost
nothing. ``AnthropicProvider`` refuses models without a price, so a hosted call can
never slip past the cap unmetered.
"""

from __future__ import annotations

import logging
import math
import threading
from pathlib import Path

from soc_copilot.models import LLMCall

log = logging.getLogger(__name__)

#: model -> (input $/MTok, output $/MTok). Haiku's price is for prompts up to 100K tokens.
PRICES: dict[str, tuple[float, float]] = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    # Server-side refusal fallback of Sonnet 5.5 (providers.py) may serve a request with Sonnet 5.
    "claude-sonnet-5": (2.00, 10.00),
}
#: Haiku 5.5 has a second rate card for prompts longer than 100K tokens.
LONG_PROMPT_TOKENS = 100_000
LONG_PROMPT_PRICES: dict[str, tuple[float, float]] = {"claude-haiku-5-5": (0.50, 2.50)}
#: Cache reads cost 0.1x the input price (Sonnet 5.5's are even cheaper, so 0.1x errs on the
#: safe side for the cap); 5-minute cache writes cost 1.25x. We do not turn caching on today.
CACHE_READ_FACTOR = 0.1
CACHE_WRITE_FACTOR = 1.25
#: Rough characters per token used for the pre-call estimate. Real text averages more
#: characters per token, so dividing by 3 over-estimates the prompt (safe side for the cap).
CHARS_PER_TOKEN_ESTIMATE = 3


def call_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> float:
    """US $ cost of one call. Unknown (local/mock) models cost 0."""
    if model not in PRICES:
        return 0.0
    prompt_tokens = input_tokens + cache_read_tokens + cache_write_tokens
    if prompt_tokens > LONG_PROMPT_TOKENS and model in LONG_PROMPT_PRICES:
        in_price, out_price = LONG_PROMPT_PRICES[model]
    else:
        in_price, out_price = PRICES[model]
    dollars = (
        input_tokens * in_price
        + cache_read_tokens * in_price * CACHE_READ_FACTOR
        + cache_write_tokens * in_price * CACHE_WRITE_FACTOR
        + output_tokens * out_price
    ) / 1_000_000
    return round(dollars, 8)


def estimate_cost(model: str, prompt_chars: int, max_output_tokens: int) -> float:
    """Worst-case cost of a call before it is made: generous prompt size, full max_tokens output."""
    prompt_tokens = math.ceil(prompt_chars / CHARS_PER_TOKEN_ESTIMATE)
    return call_cost(model, prompt_tokens, max_output_tokens)


class BudgetExceeded(RuntimeError):
    """A hosted-model call would push total spend over the cap (R6.4)."""


class SpendLedger:
    """All metered LLM calls, persisted as JSON lines (one ``LLMCall`` per line).

    ``path=None`` keeps the ledger in memory only (tests).
    """

    def __init__(self, path: Path | str | None = None, cap_usd: float = 30.0):
        self.path = Path(path) if path is not None else None
        self.cap_usd = float(cap_usd)
        self._calls: list[LLMCall] = []
        self._lock = threading.Lock()  # the pipeline may analyse incidents from worker threads
        if self.path is not None and self.path.exists():
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        for number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                self._calls.append(LLMCall.model_validate_json(line))
            except ValueError:
                # Only a crash in the middle of a write can leave a broken line (at most one call).
                log.warning("spend ledger %s: skipping unreadable line %d", self.path, number)

    @property
    def calls(self) -> list[LLMCall]:
        return list(self._calls)

    @property
    def total_usd(self) -> float:
        return round(sum(call.cost_usd for call in self._calls), 8)

    def record(self, call: LLMCall) -> None:
        """Add one call (successful or failed) and append it to the file."""
        with self._lock:
            self._calls.append(call)
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8", newline="\n") as f:
                    f.write(call.model_dump_json() + "\n")

    def would_exceed(self, estimated_usd: float) -> bool:
        """True if spending ``estimated_usd`` more would take the total over the cap."""
        return self.total_usd + max(0.0, estimated_usd) > self.cap_usd

    def check_or_raise(self, estimated_usd: float) -> None:
        """Raise ``BudgetExceeded`` instead of letting a call break the cap."""
        if self.would_exceed(estimated_usd):
            raise BudgetExceeded(
                f"spend cap ${self.cap_usd:.2f} reached: spent ${self.total_usd:.4f}, "
                f"next call could cost up to ${estimated_usd:.4f}"
            )

    def snapshot(self) -> dict:
        """Data for the dashboard's "spend" stream event."""
        return {"total_usd": self.total_usd, "cap_usd": self.cap_usd, "calls": len(self._calls)}
