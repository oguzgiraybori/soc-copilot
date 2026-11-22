"""Layer 1, triage (R4): score every alert and keep the attack-related ones for correlation.

``features.py`` is what the classifier looks at; ``model.py`` is training, the
recall-first threshold, leave-one-scenario-out evaluation and the rule baseline.
"""

from soc_copilot.triage.features import (
    AlertVectorizer,
    FeatureExtractor,
    alert_tokens,
    run_features,
    tokenize,
)
from soc_copilot.triage.model import (
    Dataset,
    RuleBaselineTriage,
    TriageModel,
    build_pipeline,
    choose_threshold,
    evaluate_triage,
    leave_one_scenario_out,
    train,
)

__all__ = [
    "AlertVectorizer",
    "Dataset",
    "FeatureExtractor",
    "RuleBaselineTriage",
    "TriageModel",
    "alert_tokens",
    "build_pipeline",
    "choose_threshold",
    "evaluate_triage",
    "leave_one_scenario_out",
    "run_features",
    "tokenize",
    "train",
]
