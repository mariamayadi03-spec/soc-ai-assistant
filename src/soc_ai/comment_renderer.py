"""Deterministic plain-text rendering for validated advisory analysis."""

from __future__ import annotations

import hashlib
import re
import unicodedata

from pydantic import BaseModel, ConfigDict, Field

from .analysis_validator import AnalysisValidationResult


MAX_COMMENT_CHARACTERS = 20_000


class CommentRenderError(RuntimeError):
    pass


class RenderedComment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    text: str = Field(min_length=1, max_length=MAX_COMMENT_CHARACTERS)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def _clean(value: str) -> str:
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        character
        for character in normalized
        if character == "\n" or unicodedata.category(character) != "Cc"
    )


def _bullets(values: list[str]) -> str:
    return "\n".join(f"- {_clean(value)}" for value in values) or "- None documented"


def render_advisory_comment(result: AnalysisValidationResult) -> RenderedComment:
    if not result.valid_for_advisory or result.sanitized_analysis is None or result.analysis_hash is None:
        raise CommentRenderError("ANALYSIS_NOT_VALIDATED")
    analysis = result.sanitized_analysis
    trace = f"[SOC-AI-TRACE: advisory-v2-{result.analysis_hash[:16]}]"
    entities = [
        f"{item.entity_type}: {item.value} ({item.role})"
        for item in analysis.key_entities
    ]
    mitre = [
        f"{item.tactic_id} {item.tactic_name}; technique {item.technique_id} {item.technique_name}; {item.rationale}"
        for item in analysis.mitre_mapping
    ]
    investigation = [
        f"[{item.priority}] {item.action} — {item.rationale}"
        for item in analysis.recommended_investigation
    ]
    response = [
        f"[{item.priority}] {item.action} — {item.rationale} (analyst approval required)"
        for item in analysis.recommended_response
    ]
    citations = [f"{item.source} | {item.heading}" for item in analysis.citations]
    text = f"""AI TRIAGE - ADVISORY
{trace}

Summary:
{analysis.executive_summary}

Why triggered:
{analysis.why_it_triggered}

Classification and confidence:
{analysis.classification} ({analysis.confidence:.2f})

Related entities:
{_bullets(entities)}

Evidence:
{_bullets(analysis.evidence)}

Timeline:
{_bullets(analysis.timeline)}

MITRE ATT&CK mapping:
{_bullets(mitre)}

Recommended investigation:
{_bullets(investigation)}

Recommended response (analyst approval required):
{_bullets(response)}

Citations:
{_bullets(citations)}

Limitations:
{_bullets(analysis.limitations)}

Actions executed:
None. No action was executed by the AI. All remediation requires analyst approval.
"""
    normalized = _clean(text).strip() + "\n"
    if len(normalized) > MAX_COMMENT_CHARACTERS:
        raise CommentRenderError("COMMENT_SIZE_REJECTED")
    if re.search(r"/subscriptions/", normalized, re.IGNORECASE) or re.search(
        r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
        normalized,
        re.IGNORECASE,
    ):
        raise CommentRenderError("COMMENT_IDENTIFIER_REJECTED")
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return RenderedComment(text=normalized, sha256=digest)
