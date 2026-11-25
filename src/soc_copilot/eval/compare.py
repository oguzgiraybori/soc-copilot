"""Two evaluations side by side on the held-out runs they share (e.g. Claude Haiku vs Sonnet).

    soc-copilot compare results/claude-haiku-5-5 results/claude-sonnet-5-5 --out results/model-comparison

What: from two results.json files (harness.evaluate), the runs both evaluated in their main pass;
per evaluation the means of measure 3 (chain reconstruction) and of the automatic items of
measure 5 (report rubric) over exactly those runs, the totals of measure 8 (calls, tokens, US$,
latency), and one row per run.

Why only the shared runs: an expensive model is compared on a few runs
(``eval --main-runs-per-scenario 1``), so the other model's numbers must come from the same runs.
The comparison is only fair if both used the same Layer 1, so ``same_triage`` says whether the
two evaluations trained the same triage folds, and ``fallbacks`` counts analyses that are not
the model's (template fallback after a failed call): those runs do not compare two models.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from soc_copilot.eval.measures import mean
from soc_copilot.eval.report import markdown_table, rounded

#: (section, key, label): means over the shared runs, in the order of the summary table.
MEAN_MEASURES: tuple[tuple[str, str, str], ...] = (
    ("chain", "step_recall", "Step recall"),
    ("chain", "detectable_recall", "Step recall (detectable steps)"),
    ("chain", "host_accuracy", "Host accuracy"),
    ("chain", "order_tau", "Order (Kendall tau)"),
    ("chain", "narrative_steps", "Narrative steps"),
    ("chain", "invented_steps", "Invented steps"),
    ("chain", "dropped_claims", "Dropped claims"),
    ("report_rubric", "entry_point_correct", "Report: entry point correct"),
    ("report_rubric", "hosts_jaccard", "Report: hosts (Jaccard)"),
    ("report_rubric", "technique_precision", "Report: technique precision"),
    ("report_rubric", "technique_recall", "Report: technique recall"),
    # Not the rubric's tag order tau: it ranks where a model attaches ATT&CK tags, so it says more
    # about tagging style than about order (decisions log F9); the chain order above is the measure.
)
#: (key, label) of the cost totals in the summary table.
COST_MEASURES: tuple[tuple[str, str], ...] = (
    ("calls", "LLM calls"),
    ("calls_failed", "Failed calls"),
    ("input_tokens", "Tokens in"),
    ("output_tokens", "Tokens out"),
    ("cost_usd", "Cost US$"),
    ("cost_per_incident_usd", "US$ per incident"),
    ("latency_mean_s", "Latency mean s"),
    ("latency_p95_max_s", "Latency p95 s (worst run)"),
)
#: (section, key, label) shown per run for both evaluations.
RUN_MEASURES: tuple[tuple[str, str, str], ...] = (
    ("chain", "step_recall", "Recall"),
    ("chain", "invented_steps", "Invented"),
    ("report_rubric", "technique_precision", "Technique P"),
    ("report_rubric", "entry_point_correct", "Entry point"),
    ("cost", "cost_usd", "US$"),
)


def label_of(results: Mapping[str, Any]) -> str:
    """The model of an evaluation (its reasoner for the template)."""
    meta = results.get("meta", {})
    return str(meta.get("model") or meta.get("reasoner") or "?")


def _rows_by_run(results: Mapping[str, Any], section: str) -> dict[str, Mapping[str, Any]]:
    return {row["run_id"]: row for row in results.get(section, {}).get("rows", [])}


def shared_runs(a: Mapping[str, Any], b: Mapping[str, Any]) -> list[str]:
    """Run ids both evaluations processed in their main pass, in the order of ``a``."""
    in_b = set(_rows_by_run(b, "chain"))
    return [run_id for run_id in _rows_by_run(a, "chain") if run_id in in_b]


def _folds(results: Mapping[str, Any]) -> list[tuple[str, str, tuple[str, ...]]]:
    return sorted((fold["held_out"], fold["triage"], tuple(fold.get("train_runs", [])))
                  for fold in results.get("meta", {}).get("folds", []))


def cost_totals(results: Mapping[str, Any], run_ids: Sequence[str]) -> dict[str, Any]:
    """Measure 8 over the given runs: sums, US$ per analysed incident, latency mean weighted by
    the successful calls of each run, and the worst run's 95th percentile."""
    wanted = set(run_ids)
    rows = [row for run_id, row in _rows_by_run(results, "cost").items() if run_id in wanted]
    sums = {key: sum(row.get(key) or 0 for row in rows)
            for key in ("calls", "calls_failed", "input_tokens", "output_tokens", "cost_usd", "incidents")}
    ok_calls = [(row.get("calls") or 0) - (row.get("calls_failed") or 0) for row in rows]
    weighted = [(row["latency_mean_s"], n) for row, n in zip(rows, ok_calls) if row.get("latency_mean_s") is not None and n]
    p95 = [row["latency_p95_s"] for row in rows if row.get("latency_p95_s") is not None]
    return {
        **sums,
        "cost_per_incident_usd": sums["cost_usd"] / sums["incidents"] if sums["incidents"] else None,
        "latency_mean_s": (sum(value * n for value, n in weighted) / sum(n for _, n in weighted)) if weighted else None,
        "latency_p95_max_s": max(p95) if p95 else None,
    }


def compare(a: Mapping[str, Any], b: Mapping[str, Any]) -> dict[str, Any]:
    """The comparison of two evaluations on their shared runs (module docstring)."""
    runs = shared_runs(a, b)
    if not runs:
        raise ValueError("the two evaluations have no held-out run in common")
    label_a, label_b = label_of(a), label_of(b)

    def means(results: Mapping[str, Any]) -> dict[tuple[str, str], float | None]:
        return {(section, key): mean(_rows_by_run(results, section).get(run_id, {}).get(key) for run_id in runs)
                for section, key, _ in MEAN_MEASURES}

    mean_a, mean_b = means(a), means(b)
    cost_a, cost_b = cost_totals(a, runs), cost_totals(b, runs)

    def difference(x: Any, y: Any) -> float | None:
        return None if x is None or y is None else float(y) - float(x)

    summary = [{"measure": label, "a": mean_a[(section, key)], "b": mean_b[(section, key)],
                "difference": difference(mean_a[(section, key)], mean_b[(section, key)])}
               for section, key, label in MEAN_MEASURES]
    summary += [{"measure": label, "a": cost_a[key], "b": cost_b[key], "difference": difference(cost_a[key], cost_b[key])}
                for key, label in COST_MEASURES]

    per_run = []
    for run_id in runs:
        chain_a, chain_b = _rows_by_run(a, "chain")[run_id], _rows_by_run(b, "chain")[run_id]
        row: dict[str, Any] = {"run_id": run_id, "scenario": chain_a.get("scenario")}
        for section, key, _ in RUN_MEASURES:
            row[f"{key}_a"] = _rows_by_run(a, section).get(run_id, {}).get(key)
            row[f"{key}_b"] = _rows_by_run(b, section).get(run_id, {}).get(key)
        row["engine_a"], row["engine_b"] = chain_a.get("engine"), chain_b.get("engine")
        per_run.append(row)

    def fallbacks(results: Mapping[str, Any]) -> list[str]:
        chain = _rows_by_run(results, "chain")
        return [run_id for run_id in runs if not str(chain[run_id].get("engine", "")).startswith("llm:")]

    return {"models": [label_a, label_b], "runs": runs, "same_triage": _folds(a) == _folds(b),
            "fallbacks": {label_a: fallbacks(a), label_b: fallbacks(b)}, "summary": summary, "per_run": per_run}


def comparison_markdown(comparison: Mapping[str, Any]) -> str:
    """The comparison as a Markdown page: what was compared, the summary, one row per run."""
    label_a, label_b = comparison["models"]
    runs = comparison["runs"]
    lines = [f"# {label_a} vs {label_b} on the same held-out runs", "",
             f"Runs ({len(runs)}): {', '.join(runs)}. Means over these runs; calls, tokens and US$ are "
             f"totals. Difference = {label_b} minus {label_a}.", ""]
    if comparison["same_triage"]:
        lines += ["Both evaluations trained the same triage folds, so Layer 1 was identical and only the "
                  "Layer 2 model differs.", ""]
    else:
        lines += ["**Warning: the two evaluations trained different triage folds, so Layer 1 differed too.**", ""]
    for model, failed in comparison["fallbacks"].items():
        if failed:
            lines += [f"**Warning: {model} fell back to the template in {len(failed)} run(s): {', '.join(failed)}.**", ""]
    lines += [markdown_table(comparison["summary"], [("measure", "Measure"), ("a", label_a), ("b", label_b),
                                                     ("difference", "Difference")]), "", "## Per run", ""]
    columns = [("run_id", "Run"), ("scenario", "Scenario")]
    for _, key, label in RUN_MEASURES:
        columns += [(f"{key}_a", f"{label} ({label_a})"), (f"{key}_b", f"{label} ({label_b})")]
    lines += [markdown_table(comparison["per_run"], columns), ""]
    return "\n".join(lines)


def write_comparison(comparison: Mapping[str, Any], out_dir: str | Path) -> list[Path]:
    """``<out_dir>/model_comparison.md`` and ``.json``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md, js = out / "model_comparison.md", out / "model_comparison.json"
    md.write_text(comparison_markdown(comparison), encoding="utf-8", newline="\n")
    js.write_text(json.dumps(rounded(comparison), indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return [md, js]
