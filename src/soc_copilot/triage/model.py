"""Layer 1 triage model: is this alert part of an attack? (R4)

``TriageModel`` wraps a scikit-learn Pipeline (``AlertVectorizer`` -> classifier) and a
decision threshold. Every alert gets a score P(attack) between 0 and 1; alerts with
``score >= threshold`` are *kept* and go on to correlation, the others are *set aside*
(still shown on the dashboard, R7.2).

* R4.1 a trained classifier: logistic regression by default (fast, and its weights can
  be read and explained, see ``top_features``); a random forest for comparison.
* R4.2 labels come from the labeler (ground truth). "ambiguous" alerts are replayed as
  context but never used as training or test rows.
* R4.3 testing holds out whole scenarios (``leave_one_scenario_out``), never random alerts.
* R4.4 with logistic regression, scoring one alert is one small sparse dot product:
  about 0.4 ms on the laptop, far below 5 ms. The random forest walks 100 trees per
  alert (about 6 ms each on the laptop): fine for the comparison and batch evaluation,
  and one more reason the explainable logistic regression is the live default.
* ``RuleBaselineTriage`` needs no training: used before a model exists, and as the
  baseline the classifier is compared with.

Security note: ``TriageModel.load`` uses joblib, which is pickle. Only load model files
this project wrote itself.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from soc_copilot.models import Alert, AlertLabel, TriagedAlert
from soc_copilot.triage.features import AlertVectorizer, FeatureExtractor, run_features

#: One labeled saved run: (scenario id, its alerts, the labeler's labels for them).
Dataset = tuple[str, list[Alert], list[AlertLabel]]

#: The default threshold keeps at least this share of the training attack alerts ...
TARGET_RECALL = 0.95
#: ... and is never higher than this (see ``choose_threshold``).
MAX_THRESHOLD = 0.5

_SAVE_FORMAT = "soc-copilot-triage/1"


class TriageModel:
    """A trained triage classifier plus its threshold and a live context.

    ``context`` holds the per-host burst/novelty state used by ``triage()``; call
    ``reset_context()`` when a new run or replay starts.
    """

    def __init__(self, pipeline: Pipeline, threshold: float, version: str) -> None:
        self.pipeline = pipeline
        self.threshold = float(threshold)
        self.version = version
        self.context = FeatureExtractor()

    def score(self, alert: Alert) -> float:
        """P(attack-related) for ``alert`` given the current context, without recording it."""
        return self._scores([self.context.features(alert)])[0]

    def triage(self, alert: Alert) -> TriagedAlert:
        """Score ``alert``, decide kept / set aside, and record it in the context (live path)."""
        score = self._scores([self.context.extract(alert)])[0]
        return TriagedAlert(
            alert=alert, score=score, kept=score >= self.threshold, model_version=self.version
        )

    def reset_context(self) -> None:
        """Forget the burst/novelty context (start of a new run or replay)."""
        self.context.reset()

    def score_run(self, alerts: list[Alert]) -> list[float]:
        """Scores of a whole saved run, replayed in time order from a fresh context.

        For offline evaluation; aligned with ``alerts``; does not touch ``self.context``.
        """
        return self._scores(run_features(alerts)) if alerts else []

    def top_features(self, n: int = 20) -> list[tuple[str, float]]:
        """The ``n`` features with the largest absolute weight, largest first (for the report).

        Logistic regression: the signed coefficient (> 0 pushes towards "attack", < 0
        towards "benign"; all features are 0..1, so weights compare directly). Random
        forest: the feature importance (always >= 0, no direction). Zero weights are skipped.
        """
        classifier = self.pipeline.named_steps["clf"]
        if hasattr(classifier, "coef_"):
            weights = classifier.coef_[0]
        else:
            weights = classifier.feature_importances_
        names = self.pipeline.named_steps["features"].get_feature_names_out()
        order = np.argsort(-np.abs(weights), kind="stable")[:n]
        return [(str(names[i]), float(weights[i])) for i in order if weights[i] != 0]

    def save(self, path: str | Path) -> None:
        """Write the pipeline, threshold and version to ``path`` (joblib). The context is not saved."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "format": _SAVE_FORMAT,
            "pipeline": self.pipeline,
            "threshold": self.threshold,
            "version": self.version,
            "sklearn_version": sklearn.__version__,  # a model must be loaded with the same version
        }
        joblib.dump(data, path, compress=3)

    @classmethod
    def load(cls, path: str | Path) -> TriageModel:
        """Load a model written by ``save()``, with a fresh context. Only load our own files."""
        data = joblib.load(Path(path))
        if not isinstance(data, dict) or data.get("format") != _SAVE_FORMAT:
            raise ValueError(f"{path} is not a SOC Copilot triage model")
        return cls(data["pipeline"], data["threshold"], data["version"])

    def _scores(self, feature_dicts: list[dict[str, Any]]) -> list[float]:
        # Labels are 0 = benign and 1 = attack, so column 1 of predict_proba is P(attack).
        return [float(p) for p in self.pipeline.predict_proba(feature_dicts)[:, 1]]


class RuleBaselineTriage:
    """No-training triage: keep alerts with ``rule_level >= min_level`` or an ATT&CK mapping.

    Used before a trained model exists, and as the baseline the classifier must beat.
    Same interface as ``TriageModel``; the score is 1.0 (keep) or 0.0 (set aside).
    """

    def __init__(self, min_level: int = 7) -> None:
        self.min_level = min_level
        self.threshold = 0.5
        self.version = "rule-baseline"

    def score(self, alert: Alert) -> float:
        return 1.0 if alert.rule_level >= self.min_level or alert.mitre_ids else 0.0

    def triage(self, alert: Alert) -> TriagedAlert:
        score = self.score(alert)
        return TriagedAlert(
            alert=alert, score=score, kept=score >= self.threshold, model_version=self.version
        )

    def reset_context(self) -> None:
        """Nothing to forget: the baseline keeps no context."""

    def score_run(self, alerts: list[Alert]) -> list[float]:
        return [self.score(a) for a in alerts]


# ------------------------------------------------------------------------ training


def build_pipeline(kind: str = "logreg") -> Pipeline:
    """An untrained pipeline: ``AlertVectorizer`` -> classifier.

    Both classifiers use ``class_weight="balanced"``: attack alerts are a small minority,
    and without re-weighting a model could look good by calling everything benign.
    """
    if kind == "logreg":
        classifier: Any = LogisticRegression(class_weight="balanced", max_iter=1000)
    elif kind == "rf":
        classifier = RandomForestClassifier(
            n_estimators=100, class_weight="balanced", random_state=0
        )
    else:
        raise ValueError(f"unknown model kind {kind!r} (use 'logreg' or 'rf')")
    return Pipeline([("features", AlertVectorizer()), ("clf", classifier)])


def choose_threshold(
    labels: Sequence[int],
    scores: Sequence[float],
    target_recall: float = TARGET_RECALL,
    max_threshold: float = MAX_THRESHOLD,
) -> float:
    """The highest threshold that still keeps ``target_recall`` of the attack alerts,
    but never above ``max_threshold``.

    Why recall first: missing an attack alert is worse than keeping a benign one. A
    dropped alert never reaches correlation, the incident or the analyst; a kept benign
    alert only costs a little attention (and a few LLM tokens). So we first demand that
    95 % of the attack alerts are kept, and only then take the highest threshold that
    does this, which gives the best precision at that recall.

    Why the cap: these are training scores, and they are optimistic, because the model
    has already seen these very alerts (a random forest scores its own training alerts
    close to 0 or 1). A threshold above 0.5, the natural cut of a class-balanced model,
    would mostly cost recall on attacks the model has not seen.

    ``labels``: 1 = attack, 0 = benign; ``scores``: P(attack) for the same alerts.
    """
    attack_scores = sorted((s for s, y in zip(scores, labels) if y == 1), reverse=True)
    if not attack_scores:
        raise ValueError("no attack alerts: cannot choose a threshold")
    # How many attack alerts must stay above the threshold (the epsilon guards against
    # float noise such as 0.55 * 100 = 55.00000000000001, which would round up to 56).
    must_keep = max(1, math.ceil(target_recall * len(attack_scores) - 1e-9))
    return float(min(attack_scores[must_keep - 1], max_threshold))


def train(
    datasets: list[Dataset],
    kind: str = "logreg",
    threshold: float | None = None,
    *,
    version: str | None = None,
) -> TriageModel:
    """Train a triage model on labeled runs (R4.1, R4.2).

    Features are computed by replaying each run in time order through a fresh
    ``FeatureExtractor``, exactly like live triage. "ambiguous" and unlabeled alerts stay
    in the replay (they are context for later alerts) but are not training rows. If
    ``threshold`` is None it is chosen on the training data with ``choose_threshold``.
    """
    X, y, _excluded = _labeled_rows(datasets)
    return _fit(X, y, kind, threshold, version)


def _fit(
    X: list[dict[str, Any]],
    y: list[int],
    kind: str,
    threshold: float | None,
    version: str | None,
) -> TriageModel:
    if not 0 < sum(y) < len(y):
        raise ValueError("training data needs both attack and benign alerts")
    pipeline = build_pipeline(kind)
    pipeline.fit(X, y)
    if threshold is None:
        threshold = choose_threshold(y, pipeline.predict_proba(X)[:, 1])
    if version is None:
        version = f"{kind}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    return TriageModel(pipeline, threshold, version)


def _labeled_rows(datasets: list[Dataset]) -> tuple[list[dict[str, Any]], list[int], int]:
    """Feature rows of every alert with a clear label (y: 1 = attack, 0 = benign).

    Each run is replayed through a fresh extractor in time order (same as live).
    Returns (X, y, number of ambiguous or unlabeled alerts left out).
    """
    X: list[dict[str, Any]] = []
    y: list[int] = []
    excluded = 0
    for _scenario, alerts, labels in datasets:
        label_of = {lab.alert_id: lab.label for lab in labels}
        for alert, feats in zip(alerts, run_features(alerts)):
            label = label_of.get(alert.id)
            if label in ("attack", "benign"):
                X.append(feats)
                y.append(1 if label == "attack" else 0)
            else:
                excluded += 1
    return X, y, excluded


# ---------------------------------------------------------------------- evaluation


def leave_one_scenario_out(datasets: list[Dataset], kind: str = "logreg") -> dict[str, Any]:
    """Held-out-scenario evaluation of the triage classifier (R4.3, evaluation measure 2).

    For every scenario: train on the runs of all *other* scenarios (threshold chosen on
    that training data, as ``train`` does), then score the runs of the held-out one.
    All runs of a scenario are always held out together.

    Why never a random split of alerts: the alerts of one run are near-copies of each
    other (same commands, rules and hosts, seconds apart). A random split puts copies of
    the test alerts into the training set, so the score would measure memory, not
    detection. Holding out a whole scenario asks the real question: does triage keep the
    alerts of an attack it has never seen?

    Returns ``{"kind", "folds", "pooled"}``. Each fold is ``{"scenario", "precision",
    "recall", "f1", "n_test", "n_attack", "n_excluded", "threshold", "tp", "fp", "fn",
    "tn"}``; "attack" is the positive class; ``n_excluded`` counts ambiguous/unlabeled
    alerts, which are not scored. ``pooled`` is micro-averaged: the counts of all folds
    are added up and precision/recall/F1 computed once from the sums.
    """
    scenarios = list(dict.fromkeys(scenario for scenario, _, _ in datasets))  # first-seen order
    if len(scenarios) < 2:
        raise ValueError("leave-one-scenario-out needs runs of at least two scenarios")
    # Features do not depend on the model, so each run is replayed only once.
    runs = [(dataset[0], *_labeled_rows([dataset])) for dataset in datasets]

    folds: list[dict[str, Any]] = []
    for held_out in scenarios:
        X_train: list[dict[str, Any]] = []
        y_train: list[int] = []
        X_test: list[dict[str, Any]] = []
        y_test: list[int] = []
        n_excluded = 0
        for scenario, X, y, excluded in runs:
            if scenario == held_out:
                X_test += X
                y_test += y
                n_excluded += excluded
            else:
                X_train += X
                y_train += y
        model = _fit(X_train, y_train, kind, threshold=None, version=f"{kind}-loso-{held_out}")
        kept = [s >= model.threshold for s in model._scores(X_test)] if X_test else []
        folds.append(
            {
                "scenario": held_out,
                **_metrics(*_confusion(y_test, kept)),
                "n_excluded": n_excluded,
                "threshold": model.threshold,
            }
        )

    totals = [sum(fold[key] for fold in folds) for key in ("tp", "fp", "fn", "tn")]
    pooled = {**_metrics(*totals), "n_excluded": sum(fold["n_excluded"] for fold in folds)}
    return {"kind": kind, "folds": folds, "pooled": pooled}


def evaluate_triage(
    triager: TriageModel | RuleBaselineTriage, datasets: list[Dataset]
) -> dict[str, Any]:
    """Precision/recall/F1 of any triager on labeled runs, through the live code path.

    Each run is replayed in time order through ``triager.triage()`` after
    ``reset_context()`` (so the triager's context is reset). Ambiguous/unlabeled alerts
    are replayed but not scored. Use it for the rule baseline, or to check a trained
    model on new runs. Returns the same keys as a ``leave_one_scenario_out`` fold,
    without "scenario" and "threshold".
    """
    labels_true: list[int] = []
    kept: list[bool] = []
    excluded = 0
    for _scenario, alerts, labels in datasets:
        label_of = {lab.alert_id: lab.label for lab in labels}
        triager.reset_context()
        for alert in sorted(alerts, key=lambda a: a.ts):
            result = triager.triage(alert)
            label = label_of.get(alert.id)
            if label in ("attack", "benign"):
                labels_true.append(1 if label == "attack" else 0)
                kept.append(result.kept)
            else:
                excluded += 1
    return {**_metrics(*_confusion(labels_true, kept)), "n_excluded": excluded}


def _confusion(labels: Sequence[int], kept: Sequence[bool]) -> tuple[int, int, int, int]:
    """(tp, fp, fn, tn) with "attack" (1) as the positive class and "kept" as the prediction."""
    tp = sum(1 for y, k in zip(labels, kept) if y == 1 and k)
    fp = sum(1 for y, k in zip(labels, kept) if y == 0 and k)
    fn = sum(1 for y, k in zip(labels, kept) if y == 1 and not k)
    tn = sum(1 for y, k in zip(labels, kept) if y == 0 and not k)
    return tp, fp, fn, tn


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    """Precision, recall and F1 from counts (0.0 where undefined, e.g. no attack alerts)."""
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "n_test": tp + fp + fn + tn,
        "n_attack": tp + fn,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }
