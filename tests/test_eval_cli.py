"""`soc-copilot eval` end to end on tiny synthetic runs (R10.2): one command writes results.json,
every table and every figure. Mock LLM only: no network, no API key, no cost."""

from __future__ import annotations

import json

from soc_copilot.cli import main
from soc_copilot.synth import save_synthetic_run


def test_eval_command_regenerates_everything(tmp_path, capsys):
    runs = tmp_path / "runs"
    for scenario, seeds in (("syn-a", (1, 2)), ("syn-b", (3, 4))):
        for seed in seeds:
            save_synthetic_run(runs, seed, scenario=scenario)
    out = tmp_path / "results"
    code = main(["eval", "--runs", str(runs), "--out", str(out), "--reasoner", "mock", "--ablation", "--injection"])
    assert code == 0
    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    for section in ("coverage", "triage", "chain", "time_to_detect", "report_rubric", "cost", "ablation", "injection"):
        assert section in results, section
    assert {row["setup"] for row in results["ablation"]["rows"]} == {"llm-only", "no-llm", "full"}
    assert set(results["injection"]["share_changed"]) == {"end-to-end", "llm-layer"}
    assert [row["cases"] for row in results["injection"]["outcomes"]] == \
           ["end-to-end", "llm-layer", "control (clean-repeat)"]
    tables = {p.stem for p in (out / "tables").glob("*.md")}
    assert {"coverage", "triage", "chain", "ablation", "injection", "injection_outcomes"} <= tables
    assert len(list((out / "figures").glob("*.png"))) >= 4
    printed = capsys.readouterr().out
    assert "coverage:" in printed and "injection control (clean-repeat): verdict changed 0/" in printed
