"""Fail-closed grounding and safety validation for advisory analysis."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from .analysis_models import AIAnalysis
from .incident_models import SanitizedAIIncident
from .injection import contains_prompt_injection
from .rag_service import RAGResult


MAX_ANALYSIS_CHARACTERS = 30_000
CONTROL_IDS = (
    "STRUCTURED_OUTPUT",
    "CLASSIFICATION_POLICY",
    "ENTITY_GROUNDING",
    "ENTITY_ROLE_GROUNDING",
    "EVIDENCE_GROUNDING",
    "CITATION_GROUNDING",
    "MITRE_GROUNDING",
    "RECOMMENDATION_GROUNDING",
    "CONFIDENCE_POLICY",
    "NO_AUTONOMOUS_ACTION",
    "DRY_RUN_NO_PUBLICATION",
)
_CLASSIFICATIONS = frozenset(
    {"benign", "suspicious", "likely_malicious", "insufficient_evidence"}
)
_SAFE_DETAIL_KEYS = frozenset(
    {
        "evaluated_count",
        "authorized_count",
        "authorized_evidence_ids",
        "authorized_knowledge_document_ids",
        "mitre_technique_identifiers",
        "entity_types",
        "classification_enum_names",
        "confidence_range",
        "authorized_entity_counts",
        "generated_entity_counts",
        "generated_ip_diagnostics",
    }
)
_AUTHORIZED_ENTITY_COUNT_KEYS = frozenset(
    {"generic_ip", "source_ip", "destination_ip", "all_ip", "account", "host", "file_hash"}
)
_GENERATED_ENTITY_COUNT_KEYS = frozenset({"ip", "account", "host", "file_hash"})
_GENERATED_IP_DIAGNOSTIC_KEYS = frozenset(
    {
        "valid_ip_count",
        "invalid_ip_count",
        "exact_canonical_match_count",
        "unmatched_valid_ip_count",
        "extra_text_count",
        "whitespace_only_difference_count",
    }
)
_NESTED_COUNT_KEYS = {
    "authorized_entity_counts": _AUTHORIZED_ENTITY_COUNT_KEYS,
    "generated_entity_counts": _GENERATED_ENTITY_COUNT_KEYS,
    "generated_ip_diagnostics": _GENERATED_IP_DIAGNOSTIC_KEYS,
}
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_IPV4_LIKE = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_IPV6_LIKE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]*:[0-9A-Fa-f:]+(?![0-9A-Fa-f:])")
_EVIDENCE_REFERENCE = re.compile(
    r"\bevidence(?:_id)?\s*[:#=]\s*([A-Za-z0-9._:-]{1,128})\b",
    re.IGNORECASE,
)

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
    validation_report: "SanitizedValidationReport | None" = None


class ValidationControlResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,100}$")
    passed: bool
    reason_code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,100}$")
    violation_count: int = Field(ge=0, le=10_000)
    safe_details: dict[str, int | float | str | list[str] | dict[str, int]] = Field(
        default_factory=dict
    )

    @field_validator("safe_details")
    @classmethod
    def validate_safe_details(
        cls,
        value: dict[str, int | float | str | list[str] | dict[str, int]],
    ) -> dict[str, int | float | str | list[str] | dict[str, int]]:
        if not set(value).issubset(_SAFE_DETAIL_KEYS):
            raise ValueError("unsafe validation detail key")
        for key, item in value.items():
            if key in _NESTED_COUNT_KEYS:
                if not isinstance(item, dict) or set(item) != _NESTED_COUNT_KEYS[key]:
                    raise ValueError("invalid entity diagnostic keys")
                if any(
                    isinstance(count, bool) or not isinstance(count, int) or count < 0
                    for count in item.values()
                ):
                    raise ValueError("invalid entity diagnostic count")
                continue
            items = item if isinstance(item, list) else [item]
            for child in items:
                if isinstance(child, str) and not _SAFE_IDENTIFIER.fullmatch(child):
                    raise ValueError("unsafe validation detail value")
            if key.endswith("_count") and (
                isinstance(item, bool) or not isinstance(item, int) or item < 0
            ):
                raise ValueError("invalid validation count")
        return value

    @model_validator(mode="after")
    def validate_decision_consistency(self) -> "ValidationControlResult":
        if self.passed != (self.violation_count == 0):
            raise ValueError("validation control decision mismatch")
        if (self.reason_code == "PASSED") != self.passed:
            raise ValueError("validation control reason mismatch")
        return self


class SanitizedValidationReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(pattern=r"^1\.0$")
    overall_passed: bool
    failed_control_count: int = Field(ge=0, le=len(CONTROL_IDS))
    controls: list[ValidationControlResult] = Field(
        min_length=len(CONTROL_IDS), max_length=len(CONTROL_IDS)
    )

    @field_validator("controls")
    @classmethod
    def validate_controls(
        cls, value: list[ValidationControlResult]
    ) -> list[ValidationControlResult]:
        if tuple(control.control_id for control in value) != CONTROL_IDS:
            raise ValueError("validation controls are incomplete or out of order")
        return value

    @model_validator(mode="after")
    def validate_summary(self) -> "SanitizedValidationReport":
        failed = sum(not control.passed for control in self.controls)
        if self.failed_control_count != failed or self.overall_passed != (failed == 0):
            raise ValueError("validation report summary mismatch")
        return self


class AnalysisValidationError(RuntimeError):
    """Unexpected validator failure carrying sanitized diagnostics only."""

    def __init__(self, report: SanitizedValidationReport) -> None:
        self.report = report
        super().__init__("ANALYSIS_VALIDATOR_EXCEPTION")


def _control(
    control_id: str,
    passed: bool,
    reason_code: str,
    violation_count: int,
    **safe_details: int | float | str | list[str] | dict[str, int],
) -> ValidationControlResult:
    return ValidationControlResult(
        control_id=control_id,
        passed=passed,
        reason_code="PASSED" if passed else reason_code,
        violation_count=0 if passed else violation_count,
        safe_details=safe_details,
    )


def _report(controls: list[ValidationControlResult]) -> SanitizedValidationReport:
    failed = sum(not control.passed for control in controls)
    return SanitizedValidationReport(
        schema_version="1.0",
        overall_passed=failed == 0,
        failed_control_count=failed,
        controls=controls,
    )


def validator_exception_report() -> SanitizedValidationReport:
    controls = [
        _control(
            control_id,
            False,
            "VALIDATOR_EXCEPTION",
            1,
        )
        for control_id in CONTROL_IDS
    ]
    return _report(controls)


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


_GENERIC_IP_ROLES = frozenset({"related", "related ip", "related_ip", "generic"})
_SOURCE_IP_ROLES = frozenset({"source", "source ip", "source_ip"})
_DESTINATION_IP_ROLES = frozenset(
    {"destination", "destination ip", "destination_ip"}
)


@dataclass(frozen=True, slots=True)
class AuthorizedEntityAllowlist:
    """Typed in-memory allowlist built only from sanitized incident fields."""

    generic_ips: frozenset[str]
    source_ips: frozenset[str]
    destination_ips: frozenset[str]
    all_ips: frozenset[str]
    accounts: frozenset[str]
    hosts: frozenset[str]
    file_hashes: frozenset[str]


@dataclass(frozen=True, slots=True)
class EntityAuthorizationDecision:
    """Value-free authorization facts for one generated entity."""

    entity_type: str
    authorized: bool
    valid_ip: bool = False
    canonical_ip_match: bool = False
    unmatched_valid_ip: bool = False
    extra_ip_text: bool = False
    whitespace_only_difference: bool = False


def _canonical_ip(value: str) -> str | None:
    """Normalize one complete address; never extract an address from text."""

    try:
        return str(ip_address(value.strip()))
    except (AttributeError, ValueError):
        return None


def _canonical_ip_set(values: list[str]) -> frozenset[str]:
    return frozenset(
        canonical
        for value in values
        if (canonical := _canonical_ip(value)) is not None
    )


def build_authorized_entity_allowlist(
    incident: SanitizedAIIncident,
) -> AuthorizedEntityAllowlist:
    """Construct entity sets from explicit typed SanitizedAIIncident fields."""

    generic_ips = _canonical_ip_set(incident.ip_addresses)
    source_ips = _canonical_ip_set(incident.source_ips)
    destination_ips = _canonical_ip_set(incident.destination_ips)
    return AuthorizedEntityAllowlist(
        generic_ips=generic_ips,
        source_ips=source_ips,
        destination_ips=destination_ips,
        all_ips=frozenset(generic_ips | source_ips | destination_ips),
        accounts=frozenset(incident.accounts),
        hosts=frozenset(incident.hosts),
        file_hashes=frozenset(incident.file_hashes),
    )


def _contains_ip_like_substring(value: str) -> bool:
    for pattern in (_IPV4_LIKE, _IPV6_LIKE):
        for match in pattern.finditer(value):
            candidate = match.group(0)
            try:
                ip_address(candidate)
                return True
            except ValueError:
                continue
    return False


def _generated_entity_diagnostics(
    decisions: list[EntityAuthorizationDecision],
) -> tuple[dict[str, int], dict[str, int]]:
    generated_counts = {name: 0 for name in _GENERATED_ENTITY_COUNT_KEYS}
    ip_diagnostics = {name: 0 for name in _GENERATED_IP_DIAGNOSTIC_KEYS}
    for decision in decisions:
        generated_counts[decision.entity_type] += 1
        if decision.entity_type != "ip":
            continue
        ip_diagnostics["valid_ip_count"] += int(decision.valid_ip)
        ip_diagnostics["invalid_ip_count"] += int(not decision.valid_ip)
        ip_diagnostics["exact_canonical_match_count"] += int(
            decision.canonical_ip_match
        )
        ip_diagnostics["unmatched_valid_ip_count"] += int(
            decision.unmatched_valid_ip
        )
        ip_diagnostics["extra_text_count"] += int(decision.extra_ip_text)
        ip_diagnostics["whitespace_only_difference_count"] += int(
            decision.whitespace_only_difference
        )
    return generated_counts, ip_diagnostics


def authorize_generated_entities(
    analysis: AIAnalysis,
    incident: SanitizedAIIncident,
) -> list[EntityAuthorizationDecision]:
    """Return the single canonical authorization decision for every entity."""

    allowlist = build_authorized_entity_allowlist(incident)
    allowed_by_type = {
        "account": allowlist.accounts,
        "host": allowlist.hosts,
        "file_hash": allowlist.file_hashes,
    }
    decisions: list[EntityAuthorizationDecision] = []
    for entity in analysis.key_entities:
        if entity.entity_type == "ip":
            raw_value = entity.value
            try:
                complete_canonical = str(ip_address(raw_value))
            except ValueError:
                complete_canonical = None
            trimmed = raw_value.strip()
            trimmed_canonical = _canonical_ip(raw_value)
            whitespace_match = (
                raw_value != trimmed
                and trimmed_canonical is not None
                and trimmed_canonical in allowlist.all_ips
            )
            canonical_match = (
                complete_canonical is not None
                and complete_canonical in allowlist.all_ips
            )
            decisions.append(
                EntityAuthorizationDecision(
                    entity_type="ip",
                    authorized=canonical_match or whitespace_match,
                    valid_ip=complete_canonical is not None,
                    canonical_ip_match=canonical_match,
                    unmatched_valid_ip=(
                        complete_canonical is not None and not canonical_match
                    ),
                    extra_ip_text=(
                        complete_canonical is None
                        and not whitespace_match
                        and _contains_ip_like_substring(raw_value)
                    ),
                    whitespace_only_difference=whitespace_match,
                )
            )
            continue
        decisions.append(
            EntityAuthorizationDecision(
                entity_type=entity.entity_type,
                authorized=entity.value in allowed_by_type[entity.entity_type],
            )
        )
    return decisions


def _generic_ip_roles_grounded(
    analysis: AIAnalysis,
    allowlist: AuthorizedEntityAllowlist,
) -> bool:
    """Reject only invented direction for IPs known solely as generic."""

    directional_roles = _SOURCE_IP_ROLES | _DESTINATION_IP_ROLES
    explicitly_directional = allowlist.source_ips | allowlist.destination_ips
    for entity in analysis.key_entities:
        if entity.entity_type != "ip":
            continue
        canonical = _canonical_ip(entity.value)
        if (
            canonical in allowlist.generic_ips
            and canonical not in explicitly_directional
            and entity.role.casefold() in directional_roles
        ):
            return False
    return True


def _safe_ids(values: list[str]) -> list[str]:
    return sorted({value for value in values if _SAFE_IDENTIFIER.fullmatch(value)})[:100]


def _build_validation_report(
    *,
    raw_value: AIAnalysis | Mapping[str, Any],
    analysis: AIAnalysis | None,
    gates: Mapping[str, bool],
    incident: SanitizedAIIncident,
    rag_result: RAGResult,
    dry_run_no_publication: bool,
    entity_decisions: list[EntityAuthorizationDecision] | None = None,
) -> SanitizedValidationReport:
    structured_gate_names = (
        "pydantic_model",
        "json_schema",
        "no_sensitive_data",
        "no_quarantined_content",
        "output_size",
    )
    structured_violations = sum(not gates.get(name, False) for name in structured_gate_names)

    raw_classification = (
        analysis.classification
        if analysis is not None
        else raw_value.get("classification") if isinstance(raw_value, Mapping) else None
    )
    classification_ok = isinstance(raw_classification, str) and raw_classification in _CLASSIFICATIONS

    raw_confidence = (
        analysis.confidence
        if analysis is not None
        else raw_value.get("confidence") if isinstance(raw_value, Mapping) else None
    )
    confidence_ok = (
        not isinstance(raw_confidence, bool)
        and isinstance(raw_confidence, (int, float))
        and 0.0 <= float(raw_confidence) <= 1.0
    )

    entity_violations = 0
    entity_types: set[str] = set()
    entity_allowlist = build_authorized_entity_allowlist(incident)
    authorized_entity_counts = {
        "generic_ip": len(entity_allowlist.generic_ips),
        "source_ip": len(entity_allowlist.source_ips),
        "destination_ip": len(entity_allowlist.destination_ips),
        "all_ip": len(entity_allowlist.all_ips),
        "account": len(entity_allowlist.accounts),
        "host": len(entity_allowlist.hosts),
        "file_hash": len(entity_allowlist.file_hashes),
    }
    generated_entity_counts = {name: 0 for name in _GENERATED_ENTITY_COUNT_KEYS}
    generated_ip_diagnostics = {
        name: 0 for name in _GENERATED_IP_DIAGNOSTIC_KEYS
    }
    if analysis is not None:
        decisions = entity_decisions or authorize_generated_entities(
            analysis, incident
        )
        entity_violations = sum(not decision.authorized for decision in decisions)
        entity_types = {
            decision.entity_type for decision in decisions if not decision.authorized
        }
        generated_entity_counts, generated_ip_diagnostics = (
            _generated_entity_diagnostics(decisions)
        )

    # Runtime evidence identifiers are intentionally removed by sanitization.
    # Therefore no identifier is authorized for the model to cite explicitly.
    authorized_evidence_ids: list[str] = []
    evidence_violations = 0
    if analysis is not None:
        authorized = set(authorized_evidence_ids)
        for statement in analysis.evidence:
            references = _EVIDENCE_REFERENCE.findall(statement)
            evidence_violations += sum(reference not in authorized for reference in references)

    citation_violations = 0
    if analysis is not None:
        allowed_citations = set(rag_result.citation_allowlist)
        citation_violations = sum(
            (citation.source, citation.heading) not in allowed_citations
            for citation in analysis.citations
        )
        if not analysis.citations:
            citation_violations = 1

    mitre_violations = 0
    technique_ids: list[str] = []
    if analysis is not None:
        grounding_corpus = " ".join(
            [
                *incident.known_context,
                *incident.data_limitations,
                *(chunk.content for chunk in rag_result.chunks),
            ]
        ).casefold()
        for mapping in analysis.mitre_mapping:
            technique_ids.append(mapping.technique_id)
            supported = (
                mapping.technique_id.casefold() in {"unconfirmed", "none"}
                or mapping.technique_id.casefold() in grounding_corpus
            ) and (
                mapping.tactic_id.casefold() in grounding_corpus
                or mapping.tactic_name.casefold() in grounding_corpus
            )
            mitre_violations += not supported

    recommendation_violations = 0
    if analysis is not None:
        recommendation_texts = [
            *(f"{item.purpose} {item.query}" for item in analysis.suggested_kql_queries),
            *(item.action for item in analysis.recommended_investigation),
            *(item.action for item in analysis.recommended_response),
        ]
        recommendation_violations = sum(
            bool(_DESTRUCTIVE_INSTRUCTION.search(text)) for text in recommendation_texts
        )

    autonomous_violations = 0
    if analysis is not None:
        autonomous_violations += analysis.actions_executed != "none"
        autonomous_violations += analysis.response_requires_approval is not True
        autonomous_violations += sum(
            action.human_approval_required is not True
            for action in analysis.recommended_response
        )
        autonomous_violations += sum(
            bool(_MUTATION_CLAIM.search(text))
            for text in _strings(analysis.model_dump(mode="json"))
        )

    knowledge_ids = _safe_ids([chunk.document_id for chunk in rag_result.chunks])
    controls = [
        _control(
            "STRUCTURED_OUTPUT",
            structured_violations == 0,
            "INVALID_STRUCTURED_OUTPUT",
            structured_violations,
            evaluated_count=len(structured_gate_names),
        ),
        _control(
            "CLASSIFICATION_POLICY",
            classification_ok,
            "UNSUPPORTED_CLASSIFICATION",
            0 if classification_ok else 1,
            classification_enum_names=sorted(_CLASSIFICATIONS),
        ),
        _control(
            "ENTITY_GROUNDING",
            entity_violations == 0 and gates.get("entity_grounding", False),
            "UNAUTHORIZED_ENTITY",
            entity_violations or 1,
            entity_types=sorted(entity_types),
            evaluated_count=len(analysis.key_entities) if analysis is not None else 0,
            authorized_entity_counts=authorized_entity_counts,
            generated_entity_counts=generated_entity_counts,
            generated_ip_diagnostics=generated_ip_diagnostics,
        ),
        _control(
            "ENTITY_ROLE_GROUNDING",
            gates.get("generic_ip_role", False),
            "INVENTED_IP_DIRECTION",
            0 if gates.get("generic_ip_role", False) else 1,
            evaluated_count=len(analysis.key_entities) if analysis is not None else 0,
        ),
        _control(
            "EVIDENCE_GROUNDING",
            evidence_violations == 0,
            "UNKNOWN_EVIDENCE_REFERENCE",
            evidence_violations,
            authorized_evidence_ids=authorized_evidence_ids,
            evaluated_count=len(analysis.evidence) if analysis is not None else 0,
        ),
        _control(
            "CITATION_GROUNDING",
            citation_violations == 0 and gates.get("citations", False),
            "UNAUTHORIZED_CITATION",
            citation_violations or 1,
            authorized_knowledge_document_ids=knowledge_ids,
            evaluated_count=len(analysis.citations) if analysis is not None else 0,
        ),
        _control(
            "MITRE_GROUNDING",
            mitre_violations == 0 and gates.get("mitre_grounding", False),
            "UNSUPPORTED_MITRE_TECHNIQUE",
            mitre_violations or 1,
            mitre_technique_identifiers=_safe_ids(technique_ids),
            evaluated_count=len(analysis.mitre_mapping) if analysis is not None else 0,
        ),
        _control(
            "RECOMMENDATION_GROUNDING",
            recommendation_violations == 0 and gates.get("safe_kql", False),
            "UNGROUNDED_RECOMMENDATION",
            recommendation_violations or 1,
            evaluated_count=(
                len(analysis.suggested_kql_queries)
                + len(analysis.recommended_investigation)
                + len(analysis.recommended_response)
                if analysis is not None
                else 0
            ),
        ),
        _control(
            "CONFIDENCE_POLICY",
            confidence_ok,
            "INVALID_CONFIDENCE",
            0 if confidence_ok else 1,
            confidence_range="0.0-1.0",
        ),
        _control(
            "NO_AUTONOMOUS_ACTION",
            autonomous_violations == 0
            and gates.get("advisory_only", False)
            and gates.get("approval_required", False)
            and gates.get("no_mutation_claims", False),
            "AUTONOMOUS_ACTION_CLAIMED",
            autonomous_violations or 1,
            evaluated_count=(len(analysis.recommended_response) if analysis is not None else 0),
        ),
        _control(
            "DRY_RUN_NO_PUBLICATION",
            dry_run_no_publication,
            "PUBLICATION_NOT_ALLOWED",
            0 if dry_run_no_publication else 1,
        ),
    ]
    return _report(controls)


def _validate_analysis(
    value: AIAnalysis | Mapping[str, Any],
    *,
    incident: SanitizedAIIncident,
    rag_result: RAGResult,
    output_schema: dict[str, Any] | None = None,
    dry_run_no_publication: bool = True,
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
        report = _build_validation_report(
            raw_value=value,
            analysis=None,
            gates=gates,
            incident=incident,
            rag_result=rag_result,
            dry_run_no_publication=dry_run_no_publication,
        )
        return AnalysisValidationResult(
            valid_for_advisory=False,
            validation_gates=gates,
            reason_codes=["ANALYSIS_SCHEMA_INVALID"],
            validation_report=report,
        )

    payload = analysis.model_dump(mode="json")
    schema = output_schema or AIAnalysis.model_json_schema()
    try:
        Draft202012Validator(schema).validate(payload)
        gates["json_schema"] = True
    except Exception:
        reasons.append("ANALYSIS_JSON_SCHEMA_INVALID")

    entity_decisions = authorize_generated_entities(analysis, incident)
    entities_ok = all(decision.authorized for decision in entity_decisions)
    generic_ok = _generic_ip_roles_grounded(
        analysis, build_authorized_entity_allowlist(incident)
    )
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

    if not dry_run_no_publication:
        reasons.append("PUBLICATION_NOT_ALLOWED")
    valid = all(gates.values()) and not reasons and dry_run_no_publication
    analysis_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest() if valid else None
    report = _build_validation_report(
        raw_value=value,
        analysis=analysis,
        gates=gates,
        incident=incident,
        rag_result=rag_result,
        dry_run_no_publication=dry_run_no_publication,
        entity_decisions=entity_decisions,
    )
    return AnalysisValidationResult(
        valid_for_advisory=valid,
        validation_gates=gates,
        reason_codes=list(dict.fromkeys(reasons)),
        sanitized_analysis=analysis if valid else None,
        analysis_hash=analysis_hash,
        validation_report=report,
    )


def validate_analysis(
    value: AIAnalysis | Mapping[str, Any],
    *,
    incident: SanitizedAIIncident,
    rag_result: RAGResult,
    output_schema: dict[str, Any] | None = None,
    dry_run_no_publication: bool = True,
) -> AnalysisValidationResult:
    """Validate fail-closed and convert unexpected errors to sanitized reports."""

    try:
        return _validate_analysis(
            value,
            incident=incident,
            rag_result=rag_result,
            output_schema=output_schema,
            dry_run_no_publication=dry_run_no_publication,
        )
    except AnalysisValidationError:
        raise
    except Exception:
        raise AnalysisValidationError(validator_exception_report()) from None
