"""Reference reports for measure 5 (report quality, brief section 9; R10).

What: for every run, a short Markdown report of what really happened, drafted from the ground
truth: the entry point, the hosts in order, the ATT&CK techniques, the ordered steps, and two
sections written by hand (impact, recommendations). The Copilot's report is scored
against it: the automatic rubric items (measures.report_rubric) read the lists back with
``parse_reference_report``; impact and recommendations are scored by a person.

Why a file edited by hand: the brief asks for "a reference report the student writes from
ground truth". The draft saves the typing; a person checks it, corrects it and fills in the
last two sections. So ``write_reference_report`` never overwrites an existing file, and the
evaluation always reads the (edited) file.

Format (parsed line by line, so keep these shapes when editing):
    ## Entry point          "- host: web-01"
    ## Hosts (in order)     "1. web-01"
    ## Techniques           "- T1033 System Owner/User Discovery"
    ## Steps (in order)     "1. 14:34:15Z web-01 T1105 ..." or "7. 14:35:23Z web-01 -> db-01 T1021.004 ..."
Steps use only Caldera's ability names, never the commands (long, and sometimes garbled).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from soc_copilot.eval.datasets import LoadedRun, expected_steps
from soc_copilot.eval.measures import technique_name
from soc_copilot.reasoning.verify import load_attack_techniques

IMPACT_PLACEHOLDER = ("TODO (by hand): what the attacker reached or took (hosts, data, credentials, "
                      "persistence), written from the steps above.")
RECOMMENDATIONS_PLACEHOLDER = ("TODO (by hand): what the analyst should do (containment, credential "
                               "rotation, hardening), one line each.")

_TECHNIQUE = r"T\d{4}(?:\.\d{3})?"
_HOST = r"[A-Za-z0-9._-]+"
_SECTION = re.compile(r"^#{2,}\s+(.+?)\s*$")
_ENTRY_HOST = re.compile(r"^[-*]\s*host\s*:\s*(\S+)", re.IGNORECASE)
_LIST_ITEM = re.compile(r"^(?:\d+[.)]|[-*])\s+(\S+)")
_TECHNIQUE_ITEM = re.compile(rf"^[-*]\s*({_TECHNIQUE})\b")
_STEP_ITEM = re.compile(
    rf"^\d+[.)]\s+(?:\d{{1,2}}:\d{{2}}(?::\d{{2}})?Z?\s+)?(?P<host>{_HOST})(?:\s*->\s*\S+)?\s+(?P<technique>{_TECHNIQUE})\b"
)


def _one_line(text: str) -> str:
    return " ".join(text.split())


def draft_reference_report(run: LoadedRun, techniques: Mapping[str, dict] | None = None) -> str:
    """The Markdown draft of the reference report for one run, from its ground truth."""
    techniques = load_attack_techniques() if techniques is None else techniques
    steps = expected_steps(run)
    hosts: list[str] = []
    for step in steps:
        for host in (step.host, *step.target_hosts):
            if run.host_name(host) not in hosts:
                hosts.append(run.host_name(host))
    # ATT&CK names ("Parent: Sub"), Caldera's technique name when the id is not in the list.
    name = {step.technique_id: technique_name(step.technique_id, techniques, step.technique_name)
            for step in steps if step.technique_id}

    date = f"{steps[0].ts_start:%Y-%m-%d}" if steps else "unknown"
    lines = [
        f"# Reference report: {run.run_id}",
        "",
        f"Scenario: {run.scenario}. Date: {date} (times are UTC).",
        "",
        "Drafted from the run's ground truth (successful steps; Caldera's cleanup left out). Check it,",
        "correct it if needed and write the last two sections by hand: the evaluation reads the entry",
        "point, hosts, techniques and steps below, and a person scores the Copilot's impact and",
        "recommendations against the last two sections.",
        "",
        "## Entry point",
    ]
    if steps:
        first = steps[0]
        lines += [f"- host: {run.host_name(first.host)}",
                  f"- first step: {first.ts_start:%H:%M:%S}Z {first.technique_id} "
                  f"{name.get(first.technique_id, '')}: {_one_line(first.ability_name)}"]
    lines += ["", "## Hosts (in order)", *[f"{i}. {host}" for i, host in enumerate(hosts, start=1)],
              "", "## Techniques", *[f"- {technique_id} {title}" for technique_id, title in name.items()],
              "", "## Steps (in order)"]
    for i, step in enumerate(steps, start=1):
        targets = [run.host_name(t) for t in step.target_hosts]
        arrow = f" -> {','.join(targets)}" if targets else ""
        lines.append(f"{i}. {step.ts_start:%H:%M:%S}Z {run.host_name(step.host)}{arrow} {step.technique_id} "
                     f"{_one_line(step.ability_name)} ({step.tactic})")
    lines += ["", "## Impact", IMPACT_PLACEHOLDER, "", "## Recommendations", RECOMMENDATIONS_PLACEHOLDER, ""]
    return "\n".join(lines)


def reference_path(directory: str | Path, run_id: str) -> Path:
    return Path(directory) / f"{run_id}.md"


def write_reference_report(run: LoadedRun, directory: str | Path,
                           techniques: Mapping[str, dict] | None = None) -> Path:
    """Write the draft to ``<directory>/<run_id>.md`` ONLY if that file does not exist yet (the
    draft is edited by hand). Returns the path either way."""
    path = reference_path(directory, run.run_id)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(draft_reference_report(run, techniques), encoding="utf-8", newline="\n")
    return path


def parse_reference_report(text: str) -> dict[str, Any]:
    """Read the lists back from a (possibly edited) reference report.

    Returns ``{"entry_host", "hosts", "techniques", "steps": [{"host", "technique_id"}],
    "human_sections_written"}``; the last is False while impact or recommendations still hold
    the TODO placeholder.
    """
    parsed: dict[str, Any] = {"entry_host": None, "hosts": [], "techniques": [], "steps": []}
    human_text: dict[str, list[str]] = {"impact": [], "recommendations": []}
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        heading = _SECTION.match(line)
        if heading:
            section = heading.group(1).lower()
            continue
        if not line:
            continue
        if section.startswith("entry"):
            match = _ENTRY_HOST.match(line)
            if match and parsed["entry_host"] is None:
                parsed["entry_host"] = match.group(1)
        elif section.startswith("hosts"):
            match = _LIST_ITEM.match(line)
            if match and match.group(1) not in parsed["hosts"]:
                parsed["hosts"].append(match.group(1))
        elif section.startswith("techniques"):
            match = _TECHNIQUE_ITEM.match(line)
            if match and match.group(1) not in parsed["techniques"]:
                parsed["techniques"].append(match.group(1))
        elif section.startswith("steps"):
            match = _STEP_ITEM.match(line)
            if match:
                parsed["steps"].append({"host": match["host"], "technique_id": match["technique"]})
        else:
            for name in human_text:
                if section.startswith(name):
                    human_text[name].append(line)
    parsed["human_sections_written"] = all(lines and "TODO" not in " ".join(lines)
                                           for lines in human_text.values())
    return parsed


def load_reference(run: LoadedRun, directory: str | Path,
                   techniques: Mapping[str, dict] | None = None) -> dict[str, Any]:
    """The run's reference report, parsed: drafted first if the file does not exist yet."""
    path = write_reference_report(run, directory, techniques)
    return parse_reference_report(path.read_text(encoding="utf-8-sig"))
