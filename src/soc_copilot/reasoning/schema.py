"""The JSON shape the Layer 2 model must answer in (R6.1, R6.2).

The model fills a narrative (attack chain), a report and at most one containment
proposal. It cites short per-incident aliases ("A3"), never real Wazuh ids;
verify.py checks every citation and maps it back to the real alert id (D12).

Kept flat and small on purpose. Every field is required and every object forbids
extra keys, so ``output_schema()`` can be sent as-is to Anthropic structured
outputs (``output_config.format``, which needs ``additionalProperties: false``)
and to Ollama's ``format`` parameter. There are no length or range constraints:
structured outputs do not support them, and the verifier handles bad values
(an empty citation list drops that one claim instead of failing the whole answer).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    # extra="forbid" -> "additionalProperties": false in the JSON schema.
    model_config = ConfigDict(extra="forbid")


class StepOut(_Strict):
    """One step of the attack chain."""

    step: int = Field(description="1-based position in the attack chain (time order)")
    text: str = Field(description="What happened in this step, one or two sentences")
    citations: list[str] = Field(description="Aliases of the alerts that show this step, e.g. ['A3', 'A4']")
    technique_ids: list[str] = Field(description="ATT&CK technique ids, e.g. 'T1059.004'")
    host: str = Field(description="Host the step happened on")
    tactic: str = Field(description="ATT&CK tactic, e.g. 'discovery'")


class ClaimOut(_Strict):
    """One statement in a report section."""

    text: str
    citations: list[str] = Field(description="Aliases of the supporting alerts, e.g. ['A1']")
    technique_ids: list[str] = Field(description="ATT&CK technique ids this claim names (may be empty)")


class SectionOut(_Strict):
    title: str = Field(description="e.g. 'Summary', 'Entry point', 'Affected hosts', 'Techniques', 'Impact'")
    claims: list[ClaimOut]


class RecommendationOut(_Strict):
    text: str
    citations: list[str] = Field(description="Aliases of the alerts that motivate this recommendation")


class ReportOut(_Strict):
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    sections: list[SectionOut]
    recommendations: list[RecommendationOut]


class ProposalOut(_Strict):
    """At most one containment action; the analyst decides (R8)."""

    action: Literal["isolate_host", "none"]
    target: str = Field(description="Host to isolate; empty string when action is 'none'")
    rationale: str
    citations: list[str] = Field(description="Aliases of the alerts that justify the action")


class AnalysisOutput(_Strict):
    """Everything the model returns for one incident."""

    narrative: list[StepOut]
    report: ReportOut
    proposal: ProposalOut


def output_schema() -> dict:
    """JSON schema of ``AnalysisOutput`` for structured output (all fields required, no extra keys)."""
    return AnalysisOutput.model_json_schema()
