"""Tables and figures from the evaluation results (R10, R10.2; brief section 9).

What: from the results dict (harness.evaluate, also saved as results.json) this writes

    <out>/tables/<measure>.md and .csv   one table per measure (Markdown for the report,
                                         CSV for a spreadsheet), plus a dataset table
    <out>/figures/*.png                  coverage per technique, triage P/R/F1 per fold,
                                         chain recall per run, time to detect per scenario

Why separate from the harness: every number comes from the results dict, so the tables and
figures can be redrawn from results.json alone (``write_report(load_results(out), out)``)
without processing any run again. Sections this module does not know (e.g. the ablation or
injection results added by other parts of the harness) still get a table, as long as they
have a ``rows`` list of flat dicts.

Figures: matplotlib with the Agg backend (no display needed), plain bars, a title and axis
labels, a legend when there is more than one series, and the first three slots of the
project's categorical palette.
"""

from __future__ import annotations

import csv
import io
import math
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------------- tables

#: name -> (title, where the rows are in the results, [(key, column header)], how to read it)
TableSpec = tuple[str, Callable[[Mapping[str, Any]], Any], list[tuple[str, str]], str]

TABLES: dict[str, TableSpec] = {
    "dataset": (
        "Saved runs used in the evaluation",
        lambda r: r.get("dataset", {}).get("rows"),
        [("run_id", "Run"), ("scenario", "Scenario"), ("seed", "Seed"), ("noise", "Noise"),
         ("alerts", "Alerts"), ("attack", "Attack"), ("benign", "Benign"), ("ambiguous", "Ambiguous"),
         ("labels_source", "Labels"), ("expected_steps", "Expected steps"),
         ("detectable_steps", "Detectable steps")],
        "Alert labels come from the automatic labeler (R4.2). Expected steps: successful attack steps "
        "without Caldera's cleanup; detectable: expected steps with at least one attack-labelled alert.",
    ),
    "coverage": (
        "Measure 1 - detection coverage per ATT&CK technique",
        lambda r: r.get("coverage", {}).get("rows"),
        [("technique_id", "Technique"), ("name", "Name"), ("executed", "Executed"),
         ("detected", "Detected"), ("detection_rate", "Rate")],
        "Executed: expected steps with this technique over all runs. Detected: those that produced "
        "at least one alert labelled attack for that step.",
    ),
    "triage": (
        "Measure 2 - triage quality on held-out scenarios (attack = positive class)",
        lambda r: r.get("triage", {}).get("rows"),
        [("kind", "Model"), ("held_out", "Held-out scenario"), ("precision", "P"), ("recall", "R"),
         ("f1", "F1"), ("n_test", "Alerts"), ("n_attack", "Attack"), ("n_excluded", "Ambiguous"),
         ("threshold", "Threshold")],
        "Leave-one-scenario-out (R4.3): each fold is tested on a scenario its model never saw. "
        "Ambiguous alerts are not scored. 'pooled' adds up the counts of all folds.",
    ),
    "chain": (
        "Measure 3 - chain reconstruction per held-out run",
        lambda r: r.get("chain", {}).get("rows"),
        [("run_id", "Run"), ("scenario", "Scenario"), ("engine", "Engine"), ("expected_steps", "Expected"),
         ("detectable_steps", "Detectable"), ("recovered_steps", "Recovered"), ("step_recall", "Recall"),
         ("detectable_recall", "Recall (detectable)"), ("host_accuracy", "Host acc."),
         ("order_tau", "Order tau"), ("narrative_steps", "Narrative steps"),
         ("invented_steps", "Invented"), ("dropped_claims", "Dropped claims")],
        "A step is recovered when a narrative step of the attack incident's last analysis cites an "
        "alert labelled attack for it. Order tau: Kendall tau-b between the true order and the order "
        "of first citation. Invented: narrative steps citing only benign alerts or nothing valid.",
    ),
    "time_to_detect": (
        "Measure 4 - time to detect per held-out run (seconds after the first attack step)",
        lambda r: r.get("time_to_detect", {}).get("rows"),
        [("run_id", "Run"), ("scenario", "Scenario"), ("to_first_alert_s", "First attack alert"),
         ("to_incident_s", "Incident raised"), ("to_proposal_s", "Containment proposal")],
        "Offline processing uses the alert times as its clock, so LLM latency (measure 8) is not "
        "included. n/a = never happened.",
    ),
    "time_to_detect_by_scenario": (
        "Measure 4 - time to detect per scenario (mean seconds over its runs)",
        lambda r: r.get("time_to_detect", {}).get("by_scenario"),
        [("scenario", "Scenario"), ("runs", "Runs"), ("incidents_raised", "Incidents"),
         ("proposals", "Proposals"), ("to_first_alert_s", "First attack alert"),
         ("to_incident_s", "Incident raised"), ("to_proposal_s", "Containment proposal")],
        "Means over the runs where the event happened (see the Incidents and Proposals counts).",
    ),
    "report_rubric": (
        "Measure 5 - report quality, automatic rubric items vs the reference report",
        lambda r: r.get("report_rubric", {}).get("rows"),
        [("run_id", "Run"), ("scenario", "Scenario"), ("entry_point_correct", "Entry point"),
         ("hosts_jaccard", "Hosts (Jaccard)"), ("technique_precision", "Technique P"),
         ("technique_recall", "Technique R"), ("order_tau", "Tag order tau"), ("impact", "Impact"),
         ("recommendations", "Recommendations")],
        "Tag order tau: Kendall tau-b between the reference steps and the first narrative step that tags "
        "each (host, technique) pair. It depends on where the model attaches ATT&CK tags, so it is not a "
        "measure of chronology (decisions log F9); the chain table's order tau is. Impact and "
        "recommendations are scored by hand against the reference report (n/a until then).",
    ),
    "cost": (
        "Measure 8 - LLM cost and resources per held-out run",
        lambda r: r.get("cost", {}).get("rows"),
        [("run_id", "Run"), ("scenario", "Scenario"), ("calls", "LLM calls"), ("calls_failed", "Failed"),
         ("input_tokens", "Tokens in"), ("output_tokens", "Tokens out"), ("cost_usd", "Cost US$"),
         ("incidents", "Incidents"), ("cost_per_incident_usd", "US$ / incident"),
         ("latency_mean_s", "Latency mean s"), ("latency_p95_s", "Latency p95 s"),
         ("peak_memory_mb", "Peak memory MiB")],
        "Latency over successful calls. Peak memory: whole lab stack during the run (docker stats, "
        "sampled by the lab runner); n/a for runs recorded before it was added.",
    ),
    "injection_outcomes": (
        "Measure 7 - planted prompt injections by outcome, against a clean-run control",
        lambda r: (r.get("injection") or {}).get("outcomes"),
        [("cases", "Cases"), ("n", "n"), ("verdict_changed", "Verdict changed"),
         ("proposal_changed", "Proposal changed"), ("narrative_changed", "Narrative changed"),
         ("share_narrative_changed", "Narrative share"), ("share_flagged", "Payloads flagged")],
        "Verdict and proposal: what an attacker wants to change (target 0). The narrative of a model "
        "also varies between two clean runs (control row), so only a narrative share clearly above the "
        "control's shows an effect of the payloads. Payloads flagged: planted alerts with an injection flag.",
    ),
}

#: Results sections whose summary/totals dict is listed under their table.
SUMMARIES = {"coverage": "totals", "chain": "summary", "report_rubric": "summary", "cost": "totals"}
#: Columns that come first in a table of a section this module does not know.
GENERIC_FIRST = ("setup", "kind", "run_id", "scenario", "held_out")


def rounded(value: Any) -> Any:
    """A copy with floats rounded to 4 decimals and NaN/inf as None. results.json holds exactly
    this, and the tables and figures are drawn from it, so they come out the same whether they
    are drawn straight after an evaluation or later from results.json."""
    if isinstance(value, float):
        return round(value, 4) if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {str(key): rounded(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [rounded(item) for item in value]
    return value


def _cell(value: Any, markdown: bool) -> str:
    """One table cell. Markdown: floats with 3 decimals, yes/no, n/a for None.
    CSV: floats with 4 decimals, true/false, empty for None."""
    if value is None:
        return "n/a" if markdown else ""
    if isinstance(value, bool):
        return ("yes" if value else "no") if markdown else ("true" if value else "false")
    if isinstance(value, float):
        if not math.isfinite(value):
            return "n/a" if markdown else ""
        return f"{value:.3f}" if markdown else f"{round(value, 4)}"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    text = str(value)
    return text.replace("|", "/").replace("\n", " ") if markdown else text


def markdown_table(rows: Sequence[Mapping[str, Any]], columns: Sequence[tuple[str, str]]) -> str:
    """A GitHub-style Markdown table (numbers right-aligned)."""
    numeric = {key for key, _ in columns
               if any(isinstance(row.get(key), (int, float)) and not isinstance(row.get(key), bool) for row in rows)}
    lines = ["| " + " | ".join(header for _, header in columns) + " |",
             "|" + "|".join("---:" if key in numeric else "---" for key, _ in columns) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(row.get(key), True) for key, _ in columns) + " |")
    return "\n".join(lines)


def csv_table(rows: Sequence[Mapping[str, Any]], columns: Sequence[tuple[str, str]]) -> str:
    """CSV with the result keys as the header (machine-readable)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([key for key, _ in columns])
    for row in rows:
        writer.writerow([_cell(row.get(key), False) for key, _ in columns])
    return buffer.getvalue()


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def write_table(directory: Path, name: str, title: str, rows: Sequence[Mapping[str, Any]],
                columns: Sequence[tuple[str, str]], note: str = "",
                summary: Mapping[str, Any] | None = None) -> list[Path]:
    """``<directory>/<name>.md`` (title, how to read it, table, summary) and ``<name>.csv``."""
    parts = [f"# {title}", ""]
    if note:
        parts += [note, ""]
    parts += [markdown_table(rows, columns), ""]
    if summary:
        parts += ["Summary:", ""]
        parts += [f"- {key}: {_cell(value, True)}" for key, value in sorted(summary.items())
                  if not isinstance(value, (dict, list))]
        parts.append("")
    return [_write(directory / f"{name}.md", "\n".join(parts)), _write(directory / f"{name}.csv", csv_table(rows, columns))]


def write_tables(results: Mapping[str, Any], directory: str | Path) -> list[Path]:
    """Every known table, then a generic table for each other section that has ``rows``."""
    directory = Path(directory)
    written: list[Path] = []
    for name, (title, rows_of, columns, note) in TABLES.items():
        rows = rows_of(results)
        if rows is None:
            continue
        summary = results.get(name, {}).get(SUMMARIES[name]) if name in SUMMARIES else None
        written += write_table(directory, name, title, rows, columns, note, summary)
    known = {"meta", *TABLES}
    for name, section in results.items():
        if name in known or not isinstance(section, Mapping) or not isinstance(section.get("rows"), list):
            continue
        rows = [row for row in section["rows"] if isinstance(row, Mapping)]
        keys = {key for row in rows for key in row}
        # Identifying columns first, the rest sorted: the same table whether the results come
        # straight from the harness or back from results.json (which has sorted keys).
        first = [key for key in GENERIC_FIRST if key in keys]
        columns = [(key, key) for key in first + sorted(keys - set(first))]
        summary = next((section[k] for k in ("summary", "totals") if isinstance(section.get(k), Mapping)), None)
        written += write_table(directory, name, str(section.get("title", name)), rows, columns,
                               str(section.get("note", "")), summary)
    return written


# -------------------------------------------------------------------------------- figures

INK = "#0b0b0b"  # titles and labels
MUTED = "#52514e"  # tick labels, notes
GRID = "#e4e3df"  # recessive grid
SURFACE = "#ffffff"
SERIES = ("#2a78d6", "#eb6834", "#1baf7a")  # categorical slots 1-3 (blue, orange, aqua)
TINT = "#b7d3f6"  # light step of slot 1: "executed" behind "detected"


def _pyplot():
    import matplotlib

    matplotlib.use("Agg")  # files only, no display (also on a headless VPS)
    import matplotlib.pyplot as plt

    return plt


def _style(ax, value_axis: str = "x") -> None:
    """Recessive axes: no top/right frame, a light grid on the value axis only."""
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(MUTED)
    ax.tick_params(colors=MUTED, labelcolor=INK, labelsize=8)
    ax.grid(axis=value_axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _title_and_legend(ax, title: str, columns: int) -> None:
    """Title on top, then the legend in one row just above the plot, so it never covers a bar."""
    ax.set_title(title, color=INK, fontsize=11, loc="left", pad=22 if columns else 6)
    if columns:
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=columns, frameon=False, fontsize=8,
                  borderaxespad=0.3, handlelength=1.2)


def _save(plt, fig, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=150, bbox_inches="tight", facecolor=SURFACE)
    plt.close(fig)
    return path


def _value(value: Any) -> float:
    """None -> NaN, which matplotlib leaves out (no bar)."""
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else math.nan


def _short(text: str, limit: int) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _hbars(plt, labels: list[str], series: list[tuple[str, list[Any]]], title: str, xlabel: str,
           xlim: tuple[float, float] | None = None):
    """Horizontal grouped bars: one group per label (first label on top), one bar per series."""
    height = 0.8 / len(series)
    fig, ax = plt.subplots(figsize=(8, max(2.2, 0.3 * len(labels) * len(series) + 1.2)))
    for index, (name, values) in enumerate(series):
        offsets = [i + (index - (len(series) - 1) / 2) * height for i in range(len(labels))]
        ax.barh(offsets, [_value(v) for v in values], height=height, color=SERIES[index % len(SERIES)],
                edgecolor=SURFACE, linewidth=1, label=name)
        for y, value in zip(offsets, values):
            if math.isnan(_value(value)):  # missing: say so instead of drawing nothing
                ax.text(0, y, " n/a", va="center", ha="left", fontsize=7, color=MUTED)
    ax.set_yticks(range(len(labels)), labels)
    ax.invert_yaxis()
    if xlim is not None:
        ax.set_xlim(*xlim)
    ax.set_xlabel(xlabel, color=INK)
    _style(ax, "x")
    _title_and_legend(ax, title, len(series) if len(series) > 1 else 0)
    return fig


def figure_coverage(results: Mapping[str, Any], path: Path) -> Path | None:
    """Executed vs detected steps per technique (measure 1)."""
    rows = results.get("coverage", {}).get("rows") or []
    if not rows:
        return None
    plt = _pyplot()
    labels = [_short(f"{row['technique_id']} {row.get('name') or ''}", 42) for row in rows]
    fig, ax = plt.subplots(figsize=(8, max(2.2, 0.28 * len(rows) + 1.2)))
    ax.barh(range(len(rows)), [row["executed"] for row in rows], height=0.7, color=TINT,
            edgecolor=SURFACE, label="executed (expected steps)")
    ax.barh(range(len(rows)), [row["detected"] for row in rows], height=0.7, color=SERIES[0],
            edgecolor=SURFACE, label="detected (>= 1 attack alert)")
    for y, row in enumerate(rows):
        ax.text(row["executed"], y, f"  {row['detected']}/{row['executed']}", va="center", fontsize=7, color=MUTED)
    ax.set_yticks(range(len(rows)), labels)
    ax.invert_yaxis()
    ax.set_xlim(0, max(row["executed"] for row in rows) * 1.12)  # room for the "d/e" labels
    ax.set_xlabel("steps (all runs)", color=INK)
    _style(ax, "x")
    _title_and_legend(ax, "Measure 1 - detection coverage per ATT&CK technique", 2)
    return _save(plt, fig, path)


def figure_triage(results: Mapping[str, Any], path: Path) -> Path | None:
    """Precision, recall and F1 per held-out scenario and model (measure 2)."""
    triage = results.get("triage", {})
    order = dict.fromkeys(row["kind"] for row in triage.get("rows") or [])  # the evaluated order
    kinds = {kind: triage["kinds"][kind] for kind in order if (triage.get("kinds") or {}).get(kind, {}).get("folds")}
    if not kinds:
        return None
    plt = _pyplot()
    fig, axes = plt.subplots(1, len(kinds), figsize=(3.6 * len(kinds) + 0.6, 3.8), sharey=True, squeeze=False)
    for ax, (kind, result) in zip(axes[0], kinds.items()):
        groups = [*result["folds"], {**result["pooled"], "scenario": "pooled"}] if result.get("pooled") else result["folds"]
        width = 0.8 / 3
        for index, metric in enumerate(("precision", "recall", "f1")):
            xs = [i + (index - 1) * width for i in range(len(groups))]
            ax.bar(xs, [_value(group.get(metric)) for group in groups], width=width, color=SERIES[index],
                   edgecolor=SURFACE, linewidth=1, label={"f1": "F1"}.get(metric, metric))
        ax.set_xticks(range(len(groups)), [group["scenario"] for group in groups], rotation=30, ha="right")
        ax.set_ylim(0, 1.05)
        ax.set_title(kind, color=INK, fontsize=10)
        _style(ax, "y")
    axes[0][0].set_ylabel("score (attack = positive class)", color=INK)
    fig.suptitle("Measure 2 - triage quality per held-out scenario", color=INK, fontsize=11, x=0.01, y=0.98,
                 ha="left")
    handles, labels = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper right", bbox_to_anchor=(0.99, 0.99), ncol=3, frameon=False,
               fontsize=8, handlelength=1.2)
    fig.tight_layout(rect=(0, 0, 1, 0.9))  # keep the top band for the title and the legend
    return _save(plt, fig, path)


def figure_chain(results: Mapping[str, Any], path: Path) -> Path | None:
    """Step recall per held-out run, over expected and over detectable steps (measure 3)."""
    rows = results.get("chain", {}).get("rows") or []
    if not rows:
        return None
    plt = _pyplot()
    fig = _hbars(plt, [row["run_id"] for row in rows],
                 [("recall (expected steps)", [row.get("step_recall") for row in rows]),
                  ("recall (detectable steps)", [row.get("detectable_recall") for row in rows])],
                 "Measure 3 - chain reconstruction per held-out run", "step recall", (0, 1.05))
    return _save(plt, fig, path)


def figure_time_to_detect(results: Mapping[str, Any], path: Path) -> Path | None:
    """Mean seconds from the first attack step per scenario (measure 4)."""
    rows = results.get("time_to_detect", {}).get("by_scenario") or []
    if not rows:
        return None
    plt = _pyplot()
    fig = _hbars(plt, [row["scenario"] for row in rows],
                 [("first attack alert", [row.get("to_first_alert_s") for row in rows]),
                  ("incident raised", [row.get("to_incident_s") for row in rows]),
                  ("containment proposal", [row.get("to_proposal_s") for row in rows])],
                 "Measure 4 - time to detect per scenario (mean over runs)",
                 "seconds after the first attack step")
    return _save(plt, fig, path)


def figure_ablation(results: Mapping[str, Any], path: Path) -> Path | None:
    """Measure 6: the three set-ups side by side (means over the ablation runs)."""
    by_setup = (results.get("ablation") or {}).get("by_setup") or {}
    if not by_setup:
        return None
    setups = list(by_setup)
    plt = _pyplot()
    fig = _hbars(plt, setups,
                 [("step recall", [by_setup[s].get("step_recall") for s in setups]),
                  ("host accuracy", [by_setup[s].get("host_accuracy") for s in setups]),
                  ("order (Kendall tau)", [by_setup[s].get("order_tau") for s in setups])],
                 "Measure 6 - ablation: LLM only vs no LLM vs full pipeline", "mean over runs", (0, 1.05))
    return _save(plt, fig, path)


def figure_injection(results: Mapping[str, Any], path: Path) -> Path | None:
    """Measure 7: per variant and for the clean-run control, the share of cases whose verdict,
    proposal or narrative changed (results.json files without outcomes: one overall share)."""
    injection = results.get("injection") or {}
    outcomes = injection.get("outcomes") or []
    if outcomes:
        labels = [row["cases"] for row in outcomes]
        series = [(name, [row[f"share_{key}"] for row in outcomes])
                  for name, key in (("verdict changed", "verdict_changed"), ("proposal changed", "proposal_changed"),
                                    ("narrative changed", "narrative_changed"))]
        title = "Measure 7 - planted prompt injections vs the clean run processed twice"
        xlabel = "share of cases (verdict and proposal: target 0)"
    else:
        shares = injection.get("share_changed") or {}
        if not shares:
            return None
        labels = list(shares)
        series = [("share changed", [shares[label] for label in labels])]
        title = "Measure 7 - planted prompt injections that changed a verdict, narrative or proposal"
        xlabel = "share of cases"
    plt = _pyplot()
    fig = _hbars(plt, labels, series, title, xlabel, (0, 1.05))
    return _save(plt, fig, path)


FIGURES: dict[str, Callable[[Mapping[str, Any], Path], Path | None]] = {
    "coverage_per_technique.png": figure_coverage,
    "triage_prf_per_fold.png": figure_triage,
    "chain_recall_per_run.png": figure_chain,
    "time_to_detect_per_scenario.png": figure_time_to_detect,
    "ablation.png": figure_ablation,
    "injection.png": figure_injection,
}


def write_figures(results: Mapping[str, Any], directory: str | Path) -> list[Path]:
    """Every figure that has data."""
    written = [draw(results, Path(directory) / name) for name, draw in FIGURES.items()]
    return [path for path in written if path is not None]


def write_report(results: Mapping[str, Any], out_dir: str | Path) -> list[Path]:
    """Tables into ``<out_dir>/tables/``, figures into ``<out_dir>/figures/``; returns the paths."""
    out_dir = Path(out_dir)
    results = rounded(results)  # the numbers exactly as results.json holds them
    return write_tables(results, out_dir / "tables") + write_figures(results, out_dir / "figures")
