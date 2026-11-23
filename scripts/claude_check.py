"""Check that the Anthropic API key works (run on the VPS, or on the laptop if needed).

    ~/venv/bin/python scripts/claude_check.py [--model claude-haiku-5-5]

Reads the key from the git-ignored file secrets/anthropic_api_key (never from an
environment variable, brief §11) and makes one tiny structured-output call through the
same provider the Copilot uses. Prints tokens, cost and latency; costs a fraction of a cent.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from soc_copilot.reasoning.providers import AnthropicProvider  # noqa: E402

SCHEMA = {
    "type": "object",
    "properties": {"technique_id": {"type": "string"}, "tactic": {"type": "string"}},
    "required": ["technique_id", "tactic"],
    "additionalProperties": False,
}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--model", default="claude-haiku-5-5")
    p.add_argument("--key-file", default=str(ROOT / "secrets" / "anthropic_api_key"))
    args = p.parse_args()
    provider = AnthropicProvider(args.model, api_key_file=args.key_file, max_tokens=2000)
    out, call = provider.complete(
        "You are a SOC assistant. Answer only with the requested JSON.",
        "An attacker copied a binary over scp and started it on another host via ssh. "
        "Which MITRE ATT&CK technique ID and tactic is this?",
        SCHEMA, "access_check")
    print(f"model={call.model} ok={call.ok} out={out} in={call.input_tokens} out_tok={call.output_tokens} "
          f"cost=${call.cost_usd:.6f} latency={call.latency_s}s stop={call.stop_reason} error={call.error}")
    return 0 if call.ok else 1


if __name__ == "__main__":
    sys.exit(main())
