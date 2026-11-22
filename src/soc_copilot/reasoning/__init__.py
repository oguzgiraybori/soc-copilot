"""Layer 2 reasoning engine (R6, R9): explains a correlated incident with verified citations.

Main entry points (see docs/ARCHITECTURE.md section 4.7):

    LLMReasoner(provider, ledger, allowlist).analyze(incident, alerts) -> IncidentAnalysis
    TemplateReasoner(allowlist).analyze(incident, alerts)              -> IncidentAnalysis (no LLM)
    LLMOnlyAnalyzer(provider, ledger).analyze_raw(alerts)              -> IncidentAnalysis (ablation)
"""

from soc_copilot.reasoning.budget import PRICES, BudgetExceeded, SpendLedger, call_cost, estimate_cost
from soc_copilot.reasoning.engine import LLMOnlyAnalyzer, LLMReasoner, TemplateReasoner, incident_severity
from soc_copilot.reasoning.prompt import build_messages, build_raw_messages
from soc_copilot.reasoning.providers import (
    AnthropicProvider,
    LLMProvider,
    MockProvider,
    OllamaProvider,
    RecordedProvider,
    RecordingProvider,
    echo_analysis,
    prompt_key,
    read_api_key,
)
from soc_copilot.reasoning.schema import AnalysisOutput, output_schema
from soc_copilot.reasoning.verify import Verified, detect_injection, load_attack_techniques, verify

__all__ = [
    "PRICES",
    "AnalysisOutput",
    "AnthropicProvider",
    "BudgetExceeded",
    "LLMOnlyAnalyzer",
    "LLMProvider",
    "LLMReasoner",
    "MockProvider",
    "OllamaProvider",
    "RecordedProvider",
    "RecordingProvider",
    "SpendLedger",
    "TemplateReasoner",
    "Verified",
    "build_messages",
    "build_raw_messages",
    "call_cost",
    "detect_injection",
    "echo_analysis",
    "estimate_cost",
    "incident_severity",
    "load_attack_techniques",
    "output_schema",
    "prompt_key",
    "read_api_key",
    "verify",
]
