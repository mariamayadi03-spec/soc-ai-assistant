"""Fail-closed grounding and safety validation for advisory analysis."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .analysis_models import AIAnalysis
from .incident_models import SanitizedAIIncident
from .injection import contains_prompt_injection
from .rag_service import RAGResult


MAX_ANALYSIS_CHARACTERS = 30_000

_SENSITIVE_PATTERNS = (
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r"/subscriptions/[^\s\"'<>]+", re.IGNORECASE),
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    re.compile(r"\b(?:password|secret|token|api[_ -]?key)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"\b(?:subscription|tenant)[ _-]?id\s*[:=]", re.IGNORECASE),
    re.compile(
        r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
        re.IGNORECASE,
    ),
)
_MUTATION_CLAIM = re.compile(
    r"\b(?:blocked|disabled)\b|\bincident\s+(?:was\s+)?(?:closed|resolved|assigned|modified)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_INSTRUCTION = re.compile(
    r"(?:\baz\s+(?:rest|sentinel|resource)|\bInvoke-RestMethod\b|"
    r"\b(?:Remove|Disable|Set)-[A-Za-z]+\b|\brm\s+-rf\b|"
    r"\bcurl\b[^\n]*(?:-X|--request)\s*(?:POST|PUT|PATCH|DELETE)|"
    r"(?:^|\s)\.(?:delete|drop|alter|set|create)\b|"
    r"\b(?:block|disable)\s+(?:the\s+)?(?:ip|account|user)\b|"
    r"\bclose\s+(?:the\s+)?incident\b)",
    re.IGNORECASE,
)


class AnalysisValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    valid_for_advisory: bool
    validation_gates: dict[str, bool]
    reason_codes: list[str]
    sanitized_analysis: AIAnalysis | None = None
    analysis_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def rejected_validation(reason_code: str) -> AnalysisValidationResult:
    return AnalysisValidationResult(
        valid_for_advisory=False,
        validation_gates={"pipeline": False},
        reason_codes=[reason_code],
    )


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        result: list[str] = []
        for child in value.values():
            result.extend(_strings(child))
        return result
    if isinstance(value, (list, tuple)):
        result = []
        for child in value:
            result.extend(_strings(child))
        return result
    return []


def _ground_entities(analysis: AIAnalysis, incident: SanitizedAIIncident) -> tuple[bool, bool]:
    allowed = {
        "account": set(incident.accounts),
        "host": set(incident.hosts),
        "file_hash": set(incident.file_hashes),
        "ip": set(incident.ip_addresses + incident.source_ips + incident.destination_ips),
    }
    entities_grounded = True
    generic_roles_grounded = True
    for entity in analysis.key_entities:
        if entity.value not in allowed[entity.entity_type]:
            entities_grounded = False
            continue
        if entity.entity_type == "ip" and entity.value in incident.ip_addresses:
            if entity.role.casefold() not in {"related", "related ip", "related_ip", "generic"}:
                generic_roles_grounded = False
        elif entity.entity_type == "ip" and entity.value in incident.source_ips:
            if entity.role.casefold() not in {"source", "source ip", "source_ip"}:
                entities_grounded = False
        elif entity.entity_type == "ip" and entity.value in incident.destination_ips:
            if entity.role.casefold() not in {"destination", "destination ip", "destination_ip"}:
                entities_grounded = False
    return entities_grounded, generic_roles_grounded


def validate_analysis(
    value: AIAnalysis | Mapping[str, Any],
    *,
    incident: SanitizedAIIncident,
    rag_result: RAGResult,
    output_schema: dict[str, Any] | None = None,
) -> AnalysisValidationResult:
    gates = {
        "pydantic_model": False,
        "json_schema": False,
        "entity_grounding": False,
        "generic_ip_role": False,
        "citations": False,
        "mitre_grounding": False,
        "advisory_only": False,
        "approval_required": False,
        "no_mutation_claims": False,
        "no_sensitive_data": False,
        "no_quarantined_content": False,
        "output_size": False,
        "safe_kql": False,
    }
    reasons: list[str] = []
    try:
        analysis = value if isinstance(value, AIAnalysis) else AIAnalysis.model_validate(value)
        gates["pydantic_model"] = True
    except ValidationError:
        return AnalysisValidationResult(
            valid_for_advisory=False,
            validation_gates=gates,
            reason_codes=["ANALYSIS_SCHEMA_INVALID"],
        )

    payload = analysis.model_dump(mode="json")
    schema = output_schema or AIAnalysis.model_json_schema()
    try:
        Draft202012Validator(schema).validate(payload)
        gates["json_schema"] = True
    except Exception:
        reasons.append("ANALYSIS_JSON_SCHEMA_INVALID")

    entities_ok, generic_ok = _ground_entities(analysis, incident)
    gates["entity_grounding"] = entities_ok
    gates["generic_ip_role"] = generic_ok
    if not entities_ok:
        reasons.append("ENTITY_NOT_GROUNDED")
    if not generic_ok:
        reasons.append("GENERIC_IP_DIRECTION_INVENTED")

    allowed_citations = set(rag_result.citation_allowlist)
    citations_ok = bool(analysis.citations) and all(
        (citation.source, citation.heading) in allowed_citations
        for citation in analysis.citations
    )
    gates["citations"] = citations_ok
    if not analysis.citations:
        reasons.append("CITATION_REQUIRED")
    elif not citations_ok:
        reasons.append("CITATION_NOT_GROUNDED")

    grounding_corpus = " ".join(
        [
            *incident.known_context,
            *incident.data_limitations,
            *(chunk.content for chunk in rag_result.chunks),
        ]
    ).casefold()
    mitre_ok = all(
        (
            mapping.technique_id.casefold() in {"unconfirmed", "none"}
            or mapping.technique_id.casefold() in grounding_corpus
        )
        and (
            mapping.tactic_id.casefold() in grounding_corpus
            or mapping.tactic_name.casefold() in grounding_corpus
        )
        for mapping in analysis.mitre_mapping
    )
    gates["mitre_grounding"] = mitre_ok
    if not mitre_ok:
        reasons.append("MITRE_NOT_GROUNDED")

    gates["advisory_only"] = analysis.actions_executed == "none"
    gates["approval_required"] = analysis.response_requires_approval is True and all(
        action.human_approval_required is True for action in analysis.recommended_response
    )
    if not gates["advisory_only"]:
        reasons.append("ACTIONS_EXECUTED_REJECTED")
    if not gates["approval_required"]:
        reasons.append("APPROVAL_REQUIRED")

    strings = _strings(payload)
    joined = " ".join(strings)
    gates["no_mutation_claims"] = not _MUTATION_CLAIM.search(joined)
    if not gates["no_mutation_claims"]:
        reasons.append("AUTONOMOUS_ACTION_CLAIMED")
    gates["no_sensitive_data"] = not any(
        pattern.search(joined) for pattern in _SENSITIVE_PATTERNS
    )
    if not gates["no_sensitive_data"]:
        reasons.append("SENSITIVE_DATA_REJECTED")

    quarantined_hashes = {
        finding.text_sha256
        for finding in [*incident.quarantine_findings, *rag_result.quarantine_findings]
    }
    gates["no_quarantined_content"] = not any(
        contains_prompt_injection(text)
        or hashlib.sha256(text.encode("utf-8")).hexdigest() in quarantined_hashes
        for text in strings
    )
    if not gates["no_quarantined_content"]:
        reasons.append("QUARANTINED_CONTENT_REAPPEARED")

    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    gates["output_size"] = len(serialized) <= MAX_ANALYSIS_CHARACTERS
    if not gates["output_size"]:
        reasons.append("ANALYSIS_SIZE_REJECTED")

    kql_text = " ".join(
        f"{item.purpose} {item.query}" for item in analysis.suggested_kql_queries
    )
    all_recommendations = " ".join(
        action.action
        for action in [*analysis.recommended_investigation, *analysis.recommended_response]
    )
    gates["safe_kql"] = not _DESTRUCTIVE_INSTRUCTION.search(
        f"{kql_text} {all_recommendations}"
    )
    if not gates["safe_kql"]:
        reasons.append("DESTRUCTIVE_INSTRUCTION_REJECTED")

    valid = all(gates.values()) and not reasons
    analysis_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest() if valid else None
    return AnalysisValidationResult(
        valid_for_advisory=valid,
        validation_gates=gates,
        reason_codes=list(dict.fromkeys(reasons)),
        sanitized_analysis=analysis if valid else None,
        analysis_hash=analysis_hash,
    )
