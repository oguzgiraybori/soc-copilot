"""Check Gemini access and list usable models (run on the VPS).

    ~/venv/bin/python scripts/gemini_check.py [--model MODEL] [--list]

Uses Vertex AI with the VM's service account (Application Default Credentials):
no API key is stored anywhere. Needs the VM access scope "cloud-platform" and the
Vertex AI API enabled (decision D15). Makes one tiny structured-output call to the
chosen model and prints tokens, cost and latency.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc_copilot.reasoning.gemini import GeminiProvider, make_client  # noqa: E402

SCHEMA = {
    "type": "object",
    "properties": {"ok": {"type": "boolean"}, "technique": {"type": "string"}},
    "required": ["ok", "technique"],
}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--model", default="gemini-3.8-flash")
    p.add_argument("--location", default="global")
    p.add_argument("--list", action="store_true")
    args = p.parse_args()

    import google.auth

    _, project = google.auth.default()
    print(f"project: {project}  location: {args.location}")
    client = make_client(vertexai=True, project=project, location=args.location)
    if args.list:
        names = sorted({m.name.split("/")[-1] for m in client.models.list() if "gemini" in m.name})
        print("gemini models:", ", ".join(names))
    provider = GeminiProvider(args.model, client=client)
    out, call = provider.complete(
        "You are a SOC assistant. Answer only with JSON.",
        "Which MITRE ATT&CK technique ID is 'Remote Services: SSH'? Set ok=true.",
        SCHEMA, "access_check")
    print(f"model={args.model} ok={call.ok} out={out} in={call.input_tokens} out_tok={call.output_tokens} "
          f"cost=${call.cost_usd:.6f} latency={call.latency_s}s error={call.error}")
    return 0 if call.ok else 1


if __name__ == "__main__":
    sys.exit(main())
