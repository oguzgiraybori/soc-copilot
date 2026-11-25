"""Print the last Copilot analysis recorded for a run, in readable form.

    python scripts/show_analysis.py runs/<run_id> [--all]

Shows the engine, the narrative steps with their citations and verification results, dropped
claims, injection flags, the report, the proposal and the metered LLM calls of the run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    run = Path(sys.argv[1])
    events = [json.loads(line) for line in (run / "copilot" / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    analyses = [e["data"] for e in events if e["type"] == "analysis"]
    if not analyses:
        print("no analysis recorded")
        return 1
    an = analyses[-1]
    print(f"ENGINE: {an['engine']} | incident {an['incident_id']} version {an['incident_version']} "
          f"| analyses recorded: {len(analyses)}")
    print("INJECTION FLAGS:", an.get("injection_flags") or "none")
    print("\nNARRATIVE:")
    for step in an["narrative"]:
        print(f" {step['step']:>2}. [{step.get('host')}] [{step.get('tactic')}] {step['text']}")
        print(f"     techniques={step['technique_ids']} cites={len(step['alert_ids'])} "
              f"verified={step['verified']} problems={step['problems'] or '-'}")
    print(f"\nDROPPED CLAIMS: {len(an['dropped_claims'])}")
    for claim in an["dropped_claims"][:8]:
        print("  -", claim["text"][:140], "|", claim["problems"])
    report = an["report"]
    print(f"\nREPORT: {report['title']} | severity {report['severity']}")
    for section in report["sections"]:
        print(" ##", section["title"])
        for claim in section["claims"]:
            print("   -", claim["text"])
    print(" ## Recommendations")
    for claim in report["recommendations"]:
        print("   -", claim["text"])
    proposal = an.get("proposal")
    if proposal:
        print(f"\nPROPOSAL: isolate {proposal['target']} ({proposal['status']})\n  {proposal['rationale']}")
    calls_file = run / "copilot" / "llm_calls.jsonl"
    if calls_file.is_file():
        calls = [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()]
        if calls:
            print(f"\nLLM CALLS: {len(calls)} | tokens in/out {sum(c['input_tokens'] for c in calls)}/"
                  f"{sum(c['output_tokens'] for c in calls)} | cost ${sum(c['cost_usd'] for c in calls):.4f} "
                  f"| mean latency {sum(c['latency_s'] for c in calls) / len(calls):.1f} s "
                  f"| failed {sum(not c['ok'] for c in calls)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
