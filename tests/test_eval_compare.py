"""Two evaluations side by side (soc_copilot.eval.compare): only the shared runs count, the
triage must be the same, and a template fallback is reported instead of passing as the model."""

from __future__ import annotations

import json

import pytest

from soc_copilot.cli import main
from soc_copilot.eval import save_results
from soc_copilot.eval.compare import compare, comparison_markdown, cost_totals, shared_runs, write_comparison

FOLDS = [{"held_out": "s1", "triage": "logreg-loso-s1", "threshold": 0.5, "train_runs": ["r3"]},
         {"held_out": "s2", "triage": "logreg-loso-s2", "threshold": 0.5, "train_runs": ["r1", "r2"]}]


def evaluation(model: str, runs: dict[str, dict], folds=FOLDS) -> dict:
    """A results dict with chain, report rubric and cost rows for ``runs`` (run_id -> values)."""
    def rows(keys):
        return [{"run_id": run_id, "scenario": values["scenario"], **{k: values[k] for k in keys if k in values}}
                for run_id, values in runs.items()]

    return {
        "meta": {"model": model, "reasoner": "anthropic", "folds": folds},
        "chain": {"rows": [{**row, "engine": runs[row["run_id"]].get("engine", f"llm:anthropic/{model}")}
                           for row in rows(("step_recall", "invented_steps", "narrative_steps"))]},
        "report_rubric": {"rows": rows(("technique_precision", "entry_point_correct"))},
        "cost": {"rows": rows(("calls", "calls_failed", "input_tokens", "output_tokens", "cost_usd", "incidents",
                               "latency_mean_s", "latency_p95_s"))},
    }


def run(scenario, recall, invented, precision, entry, usd, calls, failed, latency, p95, incidents=1, **extra):
    return {"scenario": scenario, "step_recall": recall, "invented_steps": invented, "narrative_steps": 9,
            "technique_precision": precision, "entry_point_correct": entry, "cost_usd": usd, "calls": calls,
            "calls_failed": failed, "input_tokens": 1000 * calls, "output_tokens": 100 * calls,
            "incidents": incidents, "latency_mean_s": latency, "latency_p95_s": p95, **extra}


HAIKU = evaluation("claude-haiku-5-5", {
    "r1": run("s1", 0.9, 0, 0.5, True, 0.02, 8, 0, 7.0, 9.0),
    "r2": run("s1", 0.6, 2, 0.4, True, 0.01, 4, 0, 8.0, 10.0),
    "r3": run("s2", 0.8, 1, 0.6, False, 0.03, 10, 0, 6.0, 8.0, incidents=2),
})
SONNET = evaluation("claude-sonnet-5-5", {  # the expensive model on a subset of the runs
    "r2": run("s1", 0.8, 0, 0.8, True, 0.25, 4, 1, 13.0, 15.0),
    "r3": run("s2", 0.9, 1, 0.7, True, 0.55, 10, 0, 12.0, 20.0, incidents=2),
})


def test_only_the_runs_both_evaluated_are_compared():
    assert shared_runs(HAIKU, SONNET) == ["r2", "r3"]
    comparison = compare(HAIKU, SONNET)
    summary = {row["measure"]: row for row in comparison["summary"]}
    recall = summary["Step recall"]
    assert recall["a"] == pytest.approx(0.7) and recall["b"] == pytest.approx(0.85)  # r1 left out
    assert recall["difference"] == pytest.approx(0.15)
    assert summary["Report: entry point correct"]["a"] == pytest.approx(0.5)
    assert summary["Report: entry point correct"]["b"] == pytest.approx(1.0)
    assert summary["Cost US$"]["a"] == pytest.approx(0.04) and summary["Cost US$"]["b"] == pytest.approx(0.80)
    assert [row["run_id"] for row in comparison["per_run"]] == ["r2", "r3"]
    assert comparison["per_run"][0]["step_recall_a"] == 0.6 and comparison["per_run"][0]["step_recall_b"] == 0.8
    assert comparison["same_triage"] and comparison["fallbacks"] == {"claude-haiku-5-5": [], "claude-sonnet-5-5": []}


def test_cost_totals_weight_latency_by_successful_calls():
    totals = cost_totals(SONNET, ["r2", "r3"])
    assert (totals["calls"], totals["calls_failed"], totals["incidents"]) == (14, 1, 3)
    assert totals["cost_per_incident_usd"] == pytest.approx(0.80 / 3)
    assert totals["latency_mean_s"] == pytest.approx((13.0 * 3 + 12.0 * 10) / 13)  # r2 had 3 successful calls
    assert totals["latency_p95_max_s"] == 20.0


def test_a_different_triage_or_a_template_fallback_is_flagged():
    other_folds = [{**FOLDS[0], "train_runs": ["r3", "r4"]}, FOLDS[1]]
    fell_back = evaluation("claude-sonnet-5-5", {
        "r2": run("s1", 0.8, 0, 0.8, True, 0.25, 4, 4, None, None, engine="template (llm failed: HTTP 529)"),
    }, folds=other_folds)
    comparison = compare(HAIKU, fell_back)
    assert not comparison["same_triage"]
    assert comparison["fallbacks"]["claude-sonnet-5-5"] == ["r2"]
    page = comparison_markdown(comparison)
    assert "different triage folds" in page and "fell back to the template in 1 run(s): r2" in page


def test_no_shared_run_is_an_error():
    alone = evaluation("claude-sonnet-5-5", {"r9": run("s3", 0.5, 0, 0.5, True, 0.1, 2, 0, 10.0, 11.0)})
    with pytest.raises(ValueError, match="no held-out run in common"):
        compare(HAIKU, alone)


def test_compare_command_prints_and_writes_the_comparison(tmp_path, capsys):
    save_results(HAIKU, tmp_path / "haiku")
    save_results(SONNET, tmp_path / "sonnet")
    assert main(["compare", str(tmp_path / "haiku"), str(tmp_path / "sonnet"), "--out", str(tmp_path / "cmp")]) == 0
    printed = capsys.readouterr().out
    assert "# claude-haiku-5-5 vs claude-sonnet-5-5 on the same held-out runs" in printed
    assert "same triage folds" in printed
    data = json.loads((tmp_path / "cmp" / "model_comparison.json").read_text(encoding="utf-8"))
    assert data["runs"] == ["r2", "r3"]
    assert write_comparison(compare(HAIKU, SONNET), tmp_path / "again")[0].name == "model_comparison.md"
