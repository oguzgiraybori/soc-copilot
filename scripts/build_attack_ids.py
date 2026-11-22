"""Build src/soc_copilot/data/attack_techniques.json from MITRE's official ATT&CK data.

Why (R6.2): the citation verifier must reject technique ids that are not real
ATT&CK ids (for example an invented "T9999"). MITRE publishes Enterprise ATT&CK as
a large STIX 2.1 bundle (~45 MB). We keep only what the verifier needs - id, name
and tactics of every technique and sub-technique that is still valid - in a small
JSON file that is committed to the repo, so the check works offline (laptop
replay, R7.5) and every run uses the same ATT&CK version.

Kept: STIX objects of type "attack-pattern" that are neither revoked nor
deprecated. Output shape:

    {"_meta": {"source": ..., "attack_version": ..., "generated": ..., "count": ...},
     "T1059.004": {"name": "Unix Shell", "tactics": ["execution"]}, ...}

Run once (needs internet):          python scripts/build_attack_ids.py
Or from a downloaded copy:          python scripts/build_attack_ids.py --source enterprise-attack.json
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "src" / "soc_copilot" / "data" / "attack_techniques.json"


def load_bundle(source: str | None) -> tuple[dict, str]:
    """Return (STIX bundle, source description). Downloads from GitHub unless a local path is given."""
    if source:
        return json.loads(Path(source).read_text(encoding="utf-8")), source
    request = urllib.request.Request(STIX_URL, headers={"User-Agent": "soc-copilot-build-script"})
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.loads(response.read().decode("utf-8")), STIX_URL


def extract_techniques(bundle: dict) -> tuple[dict[str, dict], str]:
    """Pick valid techniques out of the bundle. Returns ({id: {name, tactics}}, attack_version)."""
    techniques: dict[str, dict] = {}
    attack_version = "unknown"
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            attack_version = str(obj.get("x_mitre_version", attack_version))
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        # The ATT&CK id ("T1059.004") is the external reference from source "mitre-attack".
        ids = [
            ref.get("external_id")
            for ref in obj.get("external_references", [])
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id")
        ]
        if not ids:
            continue
        tactics = [
            phase["phase_name"]
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
        ]
        techniques[ids[0]] = {"name": obj.get("name", ""), "tactics": tactics}
    return techniques, attack_version


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", help="local path of enterprise-attack.json (default: download from GitHub)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"output file (default: {DEFAULT_OUT})")
    args = parser.parse_args()

    bundle, source = load_bundle(args.source)
    techniques, attack_version = extract_techniques(bundle)
    if not techniques:
        raise SystemExit("no techniques found - is this an ATT&CK STIX bundle?")

    out = {
        "_meta": {
            "source": source,
            "attack_version": attack_version,
            "generated": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "count": len(techniques),
        }
    }
    out.update(dict(sorted(techniques.items())))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    # One technique per line: small file, readable git diffs.
    lines = [f"  {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}" for key, value in out.items()]
    args.out.write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8")
    print(f"wrote {len(techniques)} techniques (ATT&CK v{attack_version}) to {args.out}")


if __name__ == "__main__":
    main()
