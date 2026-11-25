"""Saved runs, loaded once for the evaluation (R10, brief section 9; R2.5, R4.2).

What: ``load_runs(root)`` reads every saved run under ``root`` (ARCHITECTURE 4.2) into a
``LoadedRun``: its alerts in time order, its ground-truth steps, its benign actions and the
automatic alert labels. A few helpers answer the questions every measure asks:

    expected_steps(run)    the steps the Copilot should find
    attack_alerts(run)     ground-truth step id -> ids of the alerts labelled "attack" for it
    detectable_steps(run)  expected steps that produced at least one attack alert
    triage_dataset(run)    (scenario, alerts, labels) for training / leave-one-scenario-out

Why a separate module: the measures (measures.py) stay pure functions over these objects, so
they can be tested on small hand-made runs, and the harness reads each run from disk only once.

Rules:
* Expected steps = steps that ran successfully and are not Caldera's end-of-operation cleanup
  (tactic "cleanup", set by lab/run_scenario.py). Cleanup (deleting staged files, stopping
  agents) is attacker activity, so the labeler still uses it, but it is not a step of the
  scenario. Step 0 of a lab run is the assumed-breach foothold on web-01 (T1105): a real
  attacker action, so it counts.
* Labels come from labels.jsonl (R4.2). A run without that file is labelled on the fly with
  ``labeling.label_alerts``; nothing is ever written into a saved run.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from soc_copilot.labeling import label_alerts
from soc_copilot.models import Alert, AlertLabel, BenignAction, GroundTruthStep, RunMeta
from soc_copilot.runs import RunDir, list_runs
from soc_copilot.triage import Dataset

#: Tactic the lab runner gives Caldera's cleanup links (lab/run_scenario.py).
CLEANUP_TACTIC = "cleanup"


@dataclass
class LoadedRun:
    """One saved run in memory. Treat it as read-only: the measures share it."""

    run: RunDir
    meta: RunMeta
    alerts: list[Alert]  # sorted by time (stable: equal times keep the file order)
    steps: list[GroundTruthStep]  # as recorded, sorted by ``order``
    benign: list[BenignAction]
    labels: list[AlertLabel]
    labels_source: str = "file"  # "file" (labels.jsonl) or "computed" (labelled on the fly)

    @property
    def run_id(self) -> str:
        return self.run.run_id  # the folder name, unique under the runs root

    @property
    def scenario(self) -> str:
        return self.meta.scenario

    @property
    def hosts(self) -> dict[str, str]:
        """Range host name -> IP (meta.json)."""
        return dict(self.meta.hosts)

    @cached_property
    def label_of(self) -> dict[str, AlertLabel]:
        """Alert id -> its label."""
        return {label.alert_id: label for label in self.labels}

    @cached_property
    def alert_of(self) -> dict[str, Alert]:
        """Alert id -> the alert."""
        return {alert.id: alert for alert in self.alerts}

    @cached_property
    def _name_of_ip(self) -> dict[str, str]:
        return {ip: name for name, ip in self.meta.hosts.items()}

    def host_name(self, host: str) -> str:
        """A host given by IP (a step's target, or a model's answer) -> its range name."""
        return self._name_of_ip.get(host, host)


def load_run(path: str | Path | RunDir, relabel: bool = False) -> LoadedRun:
    """Read one saved run. ``relabel=True`` ignores labels.jsonl and labels again."""
    run = path if isinstance(path, RunDir) else RunDir.open(path)
    meta = run.meta
    alerts = sorted(run.read_alerts(), key=lambda alert: alert.ts)  # same order as process_run
    steps = sorted(run.read_ground_truth(), key=lambda step: step.order)
    benign = run.read_benign()
    labels = [] if relabel else run.read_labels()
    source = "file"
    if not labels and alerts:
        labels = label_alerts(alerts, steps, benign, meta.hosts)
        source = "computed"
    return LoadedRun(run=run, meta=meta, alerts=alerts, steps=steps, benign=benign, labels=labels,
                     labels_source=source)


def is_dataset(run: RunDir) -> bool:
    """True for an attack run with ground truth. Live sessions (runs/live-*, scenario "live")
    are recordings of the dashboard, not datasets: without ground truth every alert would be
    labelled benign and distort training and evaluation."""
    return run.meta.scenario != "live" and bool(run.read_ground_truth())


def load_runs(root: str | Path, relabel: bool = False) -> list[LoadedRun]:
    """Every saved attack run under ``root``, oldest first (``runs.list_runs`` order). Folders
    without meta.json (``_discarded/``) and live sessions without ground truth are skipped."""
    return [load_run(run, relabel=relabel) for run in list_runs(root) if is_dataset(run)]


def is_cleanup(step: GroundTruthStep) -> bool:
    """Caldera's end-of-operation cleanup link (not a scenario step)."""
    return step.tactic == CLEANUP_TACTIC or step.ability_name.endswith("(cleanup)")


def expected_steps(run: LoadedRun) -> list[GroundTruthStep]:
    """The scenario's steps that ran: outcome "success", not cleanup; in time order."""
    steps = [step for step in run.steps if step.outcome == "success" and not is_cleanup(step)]
    return sorted(steps, key=lambda step: (step.ts_start, step.order))


def attack_alerts(run: LoadedRun) -> dict[str, list[str]]:
    """Ground-truth step id -> ids of the alerts labelled "attack" for that step (time order).

    Ambiguous alerts are left out: the labeler could not tell whether they belong to the attack.
    """
    by_step: dict[str, list[str]] = {}
    for alert in run.alerts:
        label = run.label_of.get(alert.id)
        if label is not None and label.label == "attack":
            for step_id in label.step_ids:
                by_step.setdefault(step_id, []).append(alert.id)
    return by_step


def detectable_steps(run: LoadedRun) -> list[GroundTruthStep]:
    """Expected steps with at least one attack-labelled alert: what Layer 2 could possibly cite."""
    found = attack_alerts(run)
    return [step for step in expected_steps(run) if step.step_id in found]


def triage_dataset(run: LoadedRun) -> Dataset:
    """(scenario, alerts in time order, labels): one dataset of ``soc_copilot.triage``."""
    return run.scenario, run.alerts, run.labels


def label_counts(run: LoadedRun) -> dict[str, int]:
    """How many alerts got each label (attack / benign / ambiguous)."""
    counts = {"attack": 0, "benign": 0, "ambiguous": 0}
    for label in run.labels:
        counts[label.label] = counts.get(label.label, 0) + 1
    return counts


def scenarios(runs: Iterable[LoadedRun]) -> list[str]:
    """The distinct scenario ids, sorted (the order of every per-scenario table and fold)."""
    return sorted({run.scenario for run in runs})


def pick_runs(runs: Sequence[LoadedRun], runs_per_scenario: int | None) -> list[LoadedRun]:
    """The first ``runs_per_scenario`` runs of every scenario (all of them if None)."""
    picked: list[LoadedRun] = []
    for scenario in scenarios(runs):
        of_scenario = [run for run in runs if run.scenario == scenario]
        picked += of_scenario if runs_per_scenario is None else of_scenario[:runs_per_scenario]
    return picked
