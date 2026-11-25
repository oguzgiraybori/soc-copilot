"""The evaluation harness end to end on small synthetic runs (soc_copilot.eval, R10, R10.2).

Loading runs (labels on the fly), reference reports (drafted once, never overwritten),
``process_run(out_dir=...)``, the leave-one-scenario-out loop, results.json, tables, figures,
and the record -> replay path for LLM answers. No network and no API key anywhere: the "real
model" in the replay test is a MockProvider passed in as the provider.
"""

from __future__ import annotations

import json

import pytest

from soc_copilot.eval import evaluate, load_results, load_run, load_runs
from soc_copilot.eval.datasets import expected_steps
from soc_copilot.eval.harness import RESULTS_FILE, Layer2, read_recordings
from soc_copilot.eval.reference import (
    IMPACT_PLACEHOLDER,
    RECOMMENDATIONS_PLACEHOLDER,
    draft_reference_report,
    load_reference,
    parse_reference_report,
    write_reference_report,
)
from soc_copilot.eval.report import write_report, write_tables
from soc_copilot.labeling import label_alerts
from soc_copilot.pipeline import process_run
from soc_copilot.reasoning import MockProvider, TemplateReasoner, echo_analysis
from soc_copilot.reasoning.budget import call_cost
from soc_copilot.runs import EVENTS_FILE, LABELS_FILE, RunDir
from soc_copilot.synth import save_synthetic_run
from soc_copilot.triage import RuleBaselineTriage

TABLES = ("dataset", "coverage", "triage", "chain", "time_to_detect", "time_to_detect_by_scenario",
          "report_rubric", "cost")
FIGURES = ("coverage_per_technique.png", "triage_prf_per_fold.png", "chain_recall_per_run.png",
           "time_to_detect_per_scenario.png")
RUN_IDS = ["syn-a-0001", "syn-a-0002", "syn-b-0003"]


@pytest.fixture(scope="module")
def runs_root(tmp_path_factory):
    """Three saved synthetic runs: two of scenario syn-a, one of syn-b."""
    root = tmp_path_factory.mktemp("runs")
    for seed, scenario in ((1, "syn-a"), (2, "syn-a"), (3, "syn-b")):
        save_synthetic_run(root, seed, scenario=scenario)
    return root


@pytest.fixture(scope="module")
def template_eval(runs_root, tmp_path_factory):
    """One full evaluation with the default settings (template reasoner, logreg triage)."""
    out = tmp_path_factory.mktemp("results")
    return out, evaluate(runs_root, out)


# ---------------------------------------------------------------------------- loading runs


def test_load_runs_labels_on_the_fly_without_touching_the_run(tmp_path):
    run = save_synthetic_run(tmp_path, 5)
    (run.path / LABELS_FILE).unlink()

    [loaded] = load_runs(tmp_path)
    assert loaded.labels_source == "computed"
    expected = label_alerts(loaded.alerts, run.read_ground_truth(), run.read_benign(), run.meta.hosts)
    assert [label.model_dump() for label in loaded.labels] == [label.model_dump() for label in expected]
    assert not (run.path / LABELS_FILE).exists()  # nothing written into the saved run
    assert [alert.ts for alert in loaded.alerts] == sorted(alert.ts for alert in loaded.alerts)


def test_load_run_uses_labels_jsonl_when_present(tmp_path):
    run = save_synthetic_run(tmp_path, 5)
    assert load_run(run.path).labels_source == "file"
    assert load_run(run.path, relabel=True).labels_source == "computed"


# ---------------------------------------------------------------------- reference reports


def test_reference_report_is_drafted_from_ground_truth_and_parsed_back(tmp_path):
    run = load_run(save_synthetic_run(tmp_path, 4).path)
    steps = expected_steps(run)
    parsed = parse_reference_report(draft_reference_report(run))

    assert parsed["entry_host"] == "web-01"
    assert parsed["hosts"] == ["web-01", "db-01", "sink-01"]  # lateral target, then the exfil sink
    assert parsed["techniques"] == list(dict.fromkeys(step.technique_id for step in steps))
    assert parsed["steps"] == [{"host": step.host, "technique_id": step.technique_id} for step in steps]
    assert parsed["human_sections_written"] is False  # impact and recommendations still TODO


def test_reference_report_is_never_overwritten(tmp_path):
    run = load_run(save_synthetic_run(tmp_path / "runs", 4).path)
    path = write_reference_report(run, tmp_path / "refs")
    edited = (path.read_text(encoding="utf-8")
              .replace("- host: web-01", "- host: db-01")
              .replace(IMPACT_PLACEHOLDER, "Customer data was copied to sink-01.")
              .replace(RECOMMENDATIONS_PLACEHOLDER, "- Isolate db-01 and rotate root's SSH key."))
    path.write_text(edited, encoding="utf-8")

    assert write_reference_report(run, tmp_path / "refs") == path
    assert path.read_text(encoding="utf-8") == edited  # the manual edit is kept
    reference = load_reference(run, tmp_path / "refs")
    assert reference["entry_host"] == "db-01"
    assert reference["human_sections_written"] is True


# ----------------------------------------------------------------- process_run(out_dir=...)


def test_process_run_out_dir_leaves_the_saved_run_untouched(tmp_path):
    run = save_synthetic_run(tmp_path / "runs", 6)
    work = tmp_path / "work"
    reasoner = TemplateReasoner(sorted(run.meta.hosts))

    result = process_run(run, reasoner, triage=RuleBaselineTriage(), out_dir=work)
    assert not (run.path / EVENTS_FILE).exists()
    events = RunDir(work).read_events()
    assert len(events) == result.events > 0
    assert any(event.type == "analysis" for event in events)
    with pytest.raises(FileExistsError):  # the overwrite rule holds in out_dir too
        process_run(run, reasoner, triage=RuleBaselineTriage(), out_dir=work)


# ------------------------------------------------------------------------- the harness


def test_evaluate_writes_results_tables_and_figures(template_eval):
    out, results = template_eval
    assert load_results(out)["meta"]["runs"] == 3
    for name in TABLES:
        assert (out / "tables" / f"{name}.md").read_text(encoding="utf-8").startswith("# ")
        assert (out / "tables" / f"{name}.csv").is_file()
    for name in FIGURES:
        assert (out / "figures" / name).read_bytes().startswith(b"\x89PNG")
    assert sorted(path.stem for path in (out / "reference_reports").iterdir()) == RUN_IDS


def test_evaluate_holds_out_whole_scenarios(template_eval):
    """Leave-one-scenario-out: each fold's triage model never saw the held-out scenario."""
    _, results = template_eval
    folds = {fold["held_out"]: fold for fold in results["meta"]["folds"]}
    assert folds["syn-a"]["train_runs"] == ["syn-b-0003"]
    assert folds["syn-b"]["train_runs"] == ["syn-a-0001", "syn-a-0002"]
    triage_of = {row["run_id"]: row["triage"] for row in results["chain"]["rows"]}
    assert triage_of == {"syn-a-0001": "logreg-loso-syn-a", "syn-a-0002": "logreg-loso-syn-a",
                         "syn-b-0003": "logreg-loso-syn-b"}


def test_evaluate_on_a_few_runs_per_scenario_keeps_the_full_folds(runs_root, tmp_path):
    """runs_per_scenario=1 (a cheap model comparison): measures 3-5 and 8 on the first run of
    every scenario only, but each fold trains on the same runs as a full evaluation."""
    results = evaluate(runs_root, tmp_path, runs_per_scenario=1, write=False)
    assert [row["run_id"] for row in results["chain"]["rows"]] == ["syn-a-0001", "syn-b-0003"]
    assert [row["run_id"] for row in results["cost"]["rows"]] == ["syn-a-0001", "syn-b-0003"]
    folds = {fold["held_out"]: fold["train_runs"] for fold in results["meta"]["folds"]}
    assert folds == {"syn-a": ["syn-b-0003"], "syn-b": ["syn-a-0001", "syn-a-0002"]}
    assert results["meta"]["runs"] == 3 and results["meta"]["runs_per_scenario"] == 1
    assert not (tmp_path / "work" / "full" / "syn-a-0002").exists()


def test_evaluate_measures_every_held_out_run(template_eval, runs_root):
    out, results = template_eval
    for measure in ("chain", "time_to_detect", "report_rubric", "cost"):
        assert [row["run_id"] for row in results[measure]["rows"]] == RUN_IDS
    for row in results["chain"]["rows"]:
        assert row["engine"] == "template"
        assert row["step_recall"] > 0.5 and 0 <= row["host_accuracy"] <= 1
    for row in results["time_to_detect"]["rows"]:
        assert row["to_incident_s"] is not None
        assert row["to_proposal_s"] is not None and row["to_proposal_s"] >= row["to_incident_s"]
    for row in results["report_rubric"]["rows"]:
        # The template's entry point is the incident's earliest kept alert, which can be benign
        # noise that correlation put in front of the attack: right on some runs, not all.
        assert row["entry_point"] in ("web-01", "db-01")
        assert row["entry_point_correct"] == (row["entry_point"] == "web-01")
        assert row["impact"] is None and row["recommendations"] is None
    assert results["cost"]["totals"]["calls"] == 0  # the template makes no LLM call
    assert results["coverage"]["totals"]["steps_executed"] == sum(
        len(expected_steps(run)) for run in load_runs(runs_root))
    # The saved runs were not touched: each run's outputs are in the work folder.
    for run_id in RUN_IDS:
        assert not (runs_root / run_id / EVENTS_FILE).exists()
        assert RunDir(out / "work" / "full" / run_id).read_events()


def test_evaluate_is_deterministic_and_tables_redraw_from_results_json(template_eval, runs_root):
    out, _ = template_eval
    before = {path.name: path.read_bytes() for path in (out / "tables").iterdir()}
    first = (out / RESULTS_FILE).read_bytes()

    write_report(load_results(out), out)  # redraw from results.json only
    assert {path.name: path.read_bytes() for path in (out / "tables").iterdir()} == before

    evaluate(runs_root, out)  # again from scratch, into the same folder
    assert (out / RESULTS_FILE).read_bytes() == first


def test_unknown_sections_still_get_a_table(tmp_path):
    """Other parts of the harness (ablation, injection) can add sections with ``rows``."""
    results = {"ablation": {"title": "Measure 6 - ablation",
                            "rows": [{"setup": "full", "run_id": "r1", "step_recall": 0.5},
                                     {"setup": "no-llm", "run_id": "r1", "step_recall": None}]}}
    write_tables(results, tmp_path)
    table = (tmp_path / "ablation.md").read_text(encoding="utf-8")
    assert table.startswith("# Measure 6 - ablation")
    assert "| full | r1 | 0.500 |" in table and "| no-llm | r1 | n/a |" in table
    assert (tmp_path / "ablation.csv").read_text(encoding="utf-8").splitlines()[0] == "setup,run_id,step_recall"


# ------------------------------------------------------------------ record, then replay


def test_a_real_model_evaluation_is_recorded_and_replayed_offline(runs_root, tmp_path):
    """reasoner="gemini" with a stand-in provider (a MockProvider priced as Gemini 3.8 Flash):
    every answer is recorded; reasoner="recorded" then gives the same chain and the original
    cost without calling anything."""
    model = "gemini-3.8-flash"
    live = evaluate(runs_root, tmp_path / "live", reasoner="gemini",
                    provider=MockProvider(echo_analysis, model=model), triage_kinds=("baseline",))
    recordings = tmp_path / "live" / "llm_recordings" / f"{model}.json"
    data = json.loads(recordings.read_text(encoding="utf-8"))
    assert data["model"] == model and data["records"]

    calls = live["cost"]["totals"]["calls"]
    assert calls > 0 and live["cost"]["totals"]["calls_failed"] == 0
    assert live["cost"]["totals"]["cost_usd"] == pytest.approx(calls * call_cost(model, 1000, 500))
    assert all(row["engine"] == f"llm:mock/{model}" for row in live["chain"]["rows"])

    replay = evaluate(runs_root, tmp_path / "replay", reasoner="recorded", recordings=recordings,
                      triage_kinds=("baseline",), write=False)
    assert all(row["engine"] == f"llm:recorded/{model}" for row in replay["chain"]["rows"])
    keys = ("step_recall", "host_accuracy", "order_tau", "invented_steps", "recovered")
    assert [{k: row[k] for k in keys} for row in replay["chain"]["rows"]] == \
           [{k: row[k] for k in keys} for row in live["chain"]["rows"]]
    for key in ("calls", "input_tokens", "output_tokens", "cost_usd"):
        assert replay["cost"]["totals"][key] == pytest.approx(live["cost"]["totals"][key])
    assert not (tmp_path / "replay" / RESULTS_FILE).exists()  # write=False


def test_answers_to_repeated_prompts_replay_exactly_as_the_live_evaluation_got_them(runs_root, tmp_path):
    """One recorder shared by two passes over the same runs (as the main pass and the injection
    control are): a model that answers a repeated prompt differently gets both passes replayed
    exactly, through one replayer shared the same way."""
    model = "gemini-3.8-flash"
    asked: dict[str, int] = {}

    def varying(system, user, schema, purpose):  # the second answer to a prompt keeps one step only
        output = echo_analysis(system, user, schema, purpose)
        asked[user] = asked.get(user, 0) + 1
        if asked[user] > 1:
            output["narrative"] = output["narrative"][:1]
        return output

    keys = ("step_recall", "narrative_steps", "invented_steps", "recovered")

    def chain(results):
        return [{k: row[k] for k in keys} for row in results["chain"]["rows"]]

    live = Layer2("gemini", model, provider=MockProvider(varying, model=model), recordings_dir=tmp_path / "rec")
    first, second = (chain(evaluate(runs_root, tmp_path / name, "gemini", layer2=live, triage_kinds=("baseline",),
                                    write=False)) for name in ("one", "two"))
    assert first != second  # the stand-in model really answered differently the second time
    assert live.save_recordings() == tmp_path / "rec" / f"{model}.json"

    replay = Layer2("recorded", model, recordings_dir=tmp_path / "rec")
    again = [chain(evaluate(runs_root, tmp_path / f"replay-{name}", "recorded", layer2=replay,
                            triage_kinds=("baseline",), write=False)) for name in ("one", "two")]
    assert again == [first, second]


def test_recordings_of_format_1_are_still_read(tmp_path):
    path = tmp_path / "old.json"
    call = {"id": "llm-1", "ts": "2026-11-25T05:00:00Z", "provider": "anthropic", "model": "m",
            "purpose": "incident_analysis", "cost_usd": 0.002}
    path.write_text(json.dumps({"format": "soc-copilot-llm-recordings/1", "model": "m",
                                "records": {"k1": {"output": {"a": 1}, "call": call}}}), encoding="utf-8")
    answers, calls, model = read_recordings(path)
    assert answers == {"k1": [{"a": 1}]} and calls["k1"][0].cost_usd == 0.002 and model == "m"


def test_recorded_reasoner_needs_a_recordings_file(runs_root, tmp_path):
    with pytest.raises(FileNotFoundError, match="no LLM recordings"):
        evaluate(runs_root, tmp_path, reasoner="recorded", write=False)


def test_recorded_reasoner_replays_the_default_claude_model_unless_told_otherwise(tmp_path):
    # Claude Haiku is the default model (D18), so its recordings are what "recorded" replays.
    with pytest.raises(FileNotFoundError, match="claude-haiku-5-5.json"):
        Layer2("recorded", recordings_dir=tmp_path)
    with pytest.raises(FileNotFoundError, match="claude-sonnet-5-5.json"):
        Layer2("recorded", "claude-sonnet-5-5", recordings_dir=tmp_path)


def test_mock_reasoner_exercises_the_llm_path_for_free(runs_root, tmp_path):
    results = evaluate(runs_root, tmp_path, reasoner="mock", triage_kinds=("baseline",), write=False)
    assert all(row["engine"] == "llm:mock/mock" for row in results["chain"]["rows"])
    totals = results["cost"]["totals"]
    assert totals["calls"] > 0 and totals["cost_usd"] == 0  # the mock model has no price
    assert totals["input_tokens"] == 1000 * totals["calls"]
    assert results["meta"]["recordings"] is None  # nothing recorded for an offline reasoner
