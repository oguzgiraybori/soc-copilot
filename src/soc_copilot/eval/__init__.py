"""The evaluation harness (ARCHITECTURE 4.10; R10, brief section 9).

One call regenerates measures 1-5 and 8 from the saved runs, with tables and figures (R10.2):

    from soc_copilot.eval import evaluate
    results = evaluate("runs", "results")    # template reasoner: offline, no LLM spend

Modules:
    datasets   saved runs loaded once: alerts, ground truth, labels; expected / detectable steps
    measures   the measures as pure functions (1 coverage, 2 triage, 3 chain, 4 time to detect,
               5 report rubric, 8 cost)
    reference  reference reports drafted from ground truth, edited by hand (measure 5)
    harness    the leave-one-scenario-out loop: train triage, process held-out runs, measure
    report     Markdown/CSV tables and PNG figures from the results dict
"""

from soc_copilot.eval.datasets import LoadedRun, detectable_steps, expected_steps, load_run, load_runs
from soc_copilot.eval.harness import evaluate, load_results, save_results
from soc_copilot.eval.reference import draft_reference_report, load_reference, parse_reference_report

__all__ = [
    "LoadedRun",
    "detectable_steps",
    "draft_reference_report",
    "evaluate",
    "expected_steps",
    "load_reference",
    "load_results",
    "load_run",
    "load_runs",
    "parse_reference_report",
    "save_results",
]
