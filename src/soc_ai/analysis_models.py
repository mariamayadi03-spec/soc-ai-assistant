"""Strict structured-output contracts for dynamic SOC AI analysis."""

from __future__ import annotations

import unicodedata
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator


MAX_SHORT_TEXT = 256
MAX_TEXT = 2_000
MAX_QUERY = 4_000
MAX_ITEMS = 50

ShortText = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_SHORT_TEXT),
]
AnalysisText = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_TEXT),
]
QueryText = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_QUERY),
]


def _reject_controls(value: Any) -> None:
    if isinstance(value, str):
        if any(unicodedata.category(character) == "Cc" for character in value):
            raise ValueError("structured analysis contains control characters")
    elif isinstance(value, dict):
        for key, child in value.items():
            _reject_controls(key)
            _reject_controls(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _reject_controls(child)


class StrictAnalysisModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def reject_control_characters(cls, value: Any) -> Any:
        _reject_controls(value)
        return value


class EntityFinding(StrictAnalysisModel):
    entity_type: Literal["ip", "account", "host", "file_hash"]
    value: ShortText
    role: ShortText


class MitreMapping(StrictAnalysisModel):
    tactic_id: ShortText
    tactic_name: ShortText
    technique_id: ShortText
    technique_name: ShortText
    rationale: AnalysisText


class RecommendedAction(StrictAnalysisModel):
    priority: Literal["low", "medium", "high"]
    action: AnalysisText
    rationale: AnalysisText
    human_approval_required: Literal[True]


class KQLRecommendation(StrictAnalysisModel):
    purpose: AnalysisText
    query: QueryText


class Citation(StrictAnalysisModel):
    source: ShortText
    heading: ShortText


class AIAnalysis(StrictAnalysisModel):
    executive_summary: AnalysisText
    why_it_triggered: AnalysisText
    classification: Literal[
        "benign",
        "suspicious",
        "likely_malicious",
        "insufficient_evidence",
    ]
    confidence: float = Field(ge=0.0, le=1.0)
    key_entities: list[EntityFinding] = Field(max_length=MAX_ITEMS)
    evidence: list[AnalysisText] = Field(max_length=MAX_ITEMS)
    timeline: list[AnalysisText] = Field(max_length=MAX_ITEMS)
    mitre_mapping: list[MitreMapping] = Field(max_length=MAX_ITEMS)
    recommended_investigation: list[RecommendedAction] = Field(max_length=MAX_ITEMS)
    recommended_response: list[RecommendedAction] = Field(max_length=MAX_ITEMS)
    suggested_kql_queries: list[KQLRecommendation] = Field(max_length=MAX_ITEMS)
    possible_false_positives: list[AnalysisText] = Field(
        default_factory=list,
        max_length=MAX_ITEMS,
    )
    citations: list[Citation] = Field(max_length=MAX_ITEMS)
    limitations: list[AnalysisText] = Field(max_length=MAX_ITEMS)
    actions_executed: Literal["none"]
    response_requires_approval: Literal[True]
