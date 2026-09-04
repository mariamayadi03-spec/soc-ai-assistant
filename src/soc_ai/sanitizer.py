"""Fail-closed incident minimization and prompt-injection quarantine."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from copy import deepcopy
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .incident_models import (
    MAX_QUARANTINE_FINDINGS,
    QuarantineFinding,
    RuntimeEvidence,
    RuntimeIncident,
    SanitizedAIIncident,
    SanitizedEvidence,
)
from .injection import quarantine_text


FORBIDDEN_KEYS = {
    "password",
    "passwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "connection_string",
    "tenant_id",
    "subscription_id",
}

OPERATIONAL_IDENTIFIER_KEYS = {"tenant_id", "subscription_id"}

_CREDENTIAL_VALUE_PATTERNS = (
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(
        r"\b(?:password|passwd|client[_ -]?secret|api[_ -]?key|"
        r"access[_ -]?token|refresh[_ -]?token)\s*[:=]\s*\S+",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:AccountKey|SharedAccessKey|SharedAccessSignature|"
        r"DefaultEndpointsProtocol)\s*=",
        re.IGNORECASE,
    ),
    re.compile(r"\bAuthorization\s*:\s*\S+", re.IGNORECASE),
)

_ARM_RESOURCE_PATTERN = re.compile(
    r"(?i)/subscriptions/[0-9a-f-]{36}/[^\s\"'<>]+"
)
_LABELED_AZURE_ID_PATTERN = re.compile(
    r"(?i)\b(?:subscription|tenant)[ _-]?id\s*[:=]\s*"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_SENTINEL_PORTAL_URL_PATTERN = re.compile(
    r"(?i)https?://(?:portal\.azure\.com|security\.microsoft\.com)/\S+"
)
_PERSONAL_EMAIL_PATTERN = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"
)

SecurityReason = Literal[
    "CREDENTIAL_KEY_REJECTED",
    "CREDENTIAL_VALUE_REJECTED",
    "CONNECTION_INFORMATION_REJECTED",
    "AUTHORIZATION_DATA_REJECTED",
    "OPERATIONAL_IDENTIFIER_REMOVED",
    "PERSONAL_EMAIL_REMOVED",
    "SENTINEL_PORTAL_URL_REMOVED",
    "RUNTIME_VALIDATION_FAILED",
    "SANITIZATION_GUARANTEE_FAILED",
]


class SecurityFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    field_path: str = Field(min_length=1, max_length=500)
    value_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    reason_code: SecurityReason


class SanitizationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sanitized_incident: SanitizedAIIncident | None
    quarantine_findings: list[QuarantineFinding] = Field(
        max_length=MAX_QUARANTINE_FINDINGS
    )
    security_findings: list[SecurityFinding]
    safe_to_process: bool


def _stable_hash(value: Any) -> str:
    serialized = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _safe_path_component(value: Any) -> str:
    component = re.sub(r"[^A-Za-z0-9_-]+", "_", str(value)).strip("_")
    return (component[:64] or "field").casefold()


def _reason_for_key(normalized_key: str) -> SecurityReason:
    if normalized_key in OPERATIONAL_IDENTIFIER_KEYS:
        return "OPERATIONAL_IDENTIFIER_REMOVED"
    if normalized_key == "connection_string":
        return "CONNECTION_INFORMATION_REJECTED"
    if normalized_key == "authorization":
        return "AUTHORIZATION_DATA_REJECTED"
    return "CREDENTIAL_KEY_REJECTED"


def detect_sensitive_data(
    value: Any,
    current_path: str = "root",
) -> list[SecurityFinding]:
    """Return paths, hashes, and reason codes without exposing values."""

    findings: list[SecurityFinding] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized_key = str(key).strip().casefold()
            field_path = f"{current_path}.{_safe_path_component(key)}"
            if normalized_key in FORBIDDEN_KEYS:
                findings.append(
                    SecurityFinding(
                        field_path=field_path,
                        value_sha256=_stable_hash(child),
                        reason_code=_reason_for_key(normalized_key),
                    )
                )
                continue
            findings.extend(detect_sensitive_data(child, field_path))
        return findings

    if isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            findings.extend(
                detect_sensitive_data(child, f"{current_path}[{index}]")
            )
        return findings

    if isinstance(value, str) and any(
        pattern.search(value) for pattern in _CREDENTIAL_VALUE_PATTERNS
    ):
        findings.append(
            SecurityFinding(
                field_path=current_path,
                value_sha256=_stable_hash(value),
                reason_code="CREDENTIAL_VALUE_REJECTED",
            )
        )
    return findings


def _remove_forbidden_keys(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _remove_forbidden_keys(child)
            for key, child in value.items()
            if str(key).strip().casefold() not in FORBIDDEN_KEYS
        }
    if isinstance(value, list):
        return [_remove_forbidden_keys(child) for child in value]
    if isinstance(value, tuple):
        return tuple(_remove_forbidden_keys(child) for child in value)
    return value


def _blocking_sensitive_finding(finding: SecurityFinding) -> bool:
    return finding.reason_code not in {"OPERATIONAL_IDENTIFIER_REMOVED"}


def _append_security_finding(
    findings: list[SecurityFinding],
    field_path: str,
    rejected_value: str,
    reason_code: SecurityReason,
) -> None:
    finding = SecurityFinding(
        field_path=field_path,
        value_sha256=_stable_hash(rejected_value),
        reason_code=reason_code,
    )
    identity = (finding.field_path, finding.value_sha256, finding.reason_code)
    if all(
        (item.field_path, item.value_sha256, item.reason_code) != identity
        for item in findings
    ):
        findings.append(finding)


def _redact_model_text(
    value: str,
    field_path: str,
    security_findings: list[SecurityFinding],
    control_plane_ids: tuple[str, ...],
) -> str:
    text = " ".join(value.split())

    replacements = (
        (
            _ARM_RESOURCE_PATTERN,
            "[REDACTED:OPERATIONAL_IDENTIFIER]",
            "OPERATIONAL_IDENTIFIER_REMOVED",
        ),
        (
            _LABELED_AZURE_ID_PATTERN,
            "[REDACTED:OPERATIONAL_IDENTIFIER]",
            "OPERATIONAL_IDENTIFIER_REMOVED",
        ),
        (
            _SENTINEL_PORTAL_URL_PATTERN,
            "[REDACTED:SENTINEL_PORTAL_URL]",
            "SENTINEL_PORTAL_URL_REMOVED",
        ),
        (
            _PERSONAL_EMAIL_PATTERN,
            "[REDACTED:PERSONAL_EMAIL]",
            "PERSONAL_EMAIL_REMOVED",
        ),
    )
    for pattern, marker, reason in replacements:
        matches = list(pattern.finditer(text))
        for match in matches:
            _append_security_finding(
                security_findings,
                field_path,
                match.group(0),
                reason,
            )
        text = pattern.sub(marker, text)

    for identifier in control_plane_ids:
        if identifier and identifier.casefold() in text.casefold():
            _append_security_finding(
                security_findings,
                field_path,
                identifier,
                "OPERATIONAL_IDENTIFIER_REMOVED",
            )
            text = re.sub(
                re.escape(identifier),
                "[REDACTED:OPERATIONAL_IDENTIFIER]",
                text,
                flags=re.IGNORECASE,
            )
    return text


def _sanitize_and_quarantine_text(
    value: str,
    field_path: str,
    security_findings: list[SecurityFinding],
    quarantine_findings: list[QuarantineFinding],
    control_plane_ids: tuple[str, ...],
) -> str:
    redacted = _redact_model_text(
        value,
        field_path,
        security_findings,
        control_plane_ids,
    )
    sanitized, finding = quarantine_text(redacted, field_path)
    if finding is not None:
        quarantine_findings.append(finding)
    return sanitized


def _sanitize_entity_list(
    values: list[str],
    base_path: str,
    security_findings: list[SecurityFinding],
    control_plane_ids: tuple[str, ...],
) -> list[str]:
    sanitized: list[str] = []
    for index, value in enumerate(values):
        path = f"{base_path}[{index}]"
        redacted = _redact_model_text(
            value,
            path,
            security_findings,
            control_plane_ids,
        )
        if redacted.startswith("[REDACTED:"):
            continue
        sanitized.append(redacted)
    return sanitized


def _sanitize_evidence(
    evidence: RuntimeEvidence,
    index: int,
    security_findings: list[SecurityFinding],
    quarantine_findings: list[QuarantineFinding],
    control_plane_ids: tuple[str, ...],
) -> SanitizedEvidence:
    base_path = f"root.evidence[{index}]"
    observation = _sanitize_and_quarantine_text(
        evidence.observation,
        f"{base_path}.observation",
        security_findings,
        quarantine_findings,
        control_plane_ids,
    )

    auxiliary_markers: list[str] = []
    for field_name in ("commands", "urls", "comments"):
        for item_index, item in enumerate(getattr(evidence, field_name)):
            processed = _sanitize_and_quarantine_text(
                item,
                f"{base_path}.{field_name}[{item_index}]",
                security_findings,
                quarantine_findings,
                control_plane_ids,
            )
            if processed.startswith("[QUARANTINED:"):
                auxiliary_markers.append(processed)

    if auxiliary_markers:
        observation = " ".join([observation, *auxiliary_markers])

    device_action = None
    if evidence.device_action is not None:
        device_action = _sanitize_and_quarantine_text(
            evidence.device_action,
            f"{base_path}.device_action",
            security_findings,
            quarantine_findings,
            control_plane_ids,
        )

    return SanitizedEvidence(
        event_time_utc=evidence.event_time_utc,
        observation=observation,
        source_ip=evidence.source_ip,
        destination_ip=evidence.destination_ip,
        destination_port=evidence.destination_port,
        device_action=device_action,
    )


def _payload_contains_forbidden_data(
    incident: SanitizedAIIncident,
    control_plane_ids: tuple[str, ...],
) -> bool:
    payload = incident.model_dump_json()
    if any(identifier.casefold() in payload.casefold() for identifier in control_plane_ids):
        return True
    forbidden_patterns = (
        _ARM_RESOURCE_PATTERN,
        _LABELED_AZURE_ID_PATTERN,
        _SENTINEL_PORTAL_URL_PATTERN,
        _PERSONAL_EMAIL_PATTERN,
        *_CREDENTIAL_VALUE_PATTERNS,
    )
    return any(pattern.search(payload) for pattern in forbidden_patterns)


def sanitize_runtime_incident(
    runtime_incident: RuntimeIncident | Mapping[str, Any],
) -> SanitizationResult:
    """Produce a minimized AI incident or a fail-closed sanitized result."""

    raw_value: Any
    if isinstance(runtime_incident, RuntimeIncident):
        raw_value = runtime_incident.model_dump(mode="json")
    else:
        raw_value = deepcopy(dict(runtime_incident))

    security_findings = detect_sensitive_data(raw_value)
    stripped_value = _remove_forbidden_keys(raw_value)

    try:
        runtime = (
            runtime_incident
            if isinstance(runtime_incident, RuntimeIncident)
            else RuntimeIncident.model_validate(stripped_value)
        )
    except ValidationError:
        security_findings.append(
            SecurityFinding(
                field_path="root",
                value_sha256=_stable_hash(stripped_value),
                reason_code="RUNTIME_VALIDATION_FAILED",
            )
        )
        return SanitizationResult(
            sanitized_incident=None,
            quarantine_findings=[],
            security_findings=security_findings,
            safe_to_process=False,
        )

    if any(_blocking_sensitive_finding(item) for item in security_findings):
        return SanitizationResult(
            sanitized_incident=None,
            quarantine_findings=[],
            security_findings=security_findings,
            safe_to_process=False,
        )

    quarantine_findings: list[QuarantineFinding] = []
    control_plane_ids = (
        str(runtime.incident_resource_name),
        *(str(item) for item in runtime.analytic_rule_resource_names),
    )

    title = _sanitize_and_quarantine_text(
        runtime.title,
        "root.title",
        security_findings,
        quarantine_findings,
        control_plane_ids,
    )
    description = None
    if runtime.description is not None:
        description = _sanitize_and_quarantine_text(
            runtime.description,
            "root.description",
            security_findings,
            quarantine_findings,
            control_plane_ids,
        )

    known_context = [
        _sanitize_and_quarantine_text(
            item,
            f"root.known_context[{index}]",
            security_findings,
            quarantine_findings,
            control_plane_ids,
        )
        for index, item in enumerate(runtime.known_context)
    ]
    data_limitations = [
        _sanitize_and_quarantine_text(
            item,
            f"root.data_limitations[{index}]",
            security_findings,
            quarantine_findings,
            control_plane_ids,
        )
        for index, item in enumerate(runtime.data_limitations)
    ]
    try:
        evidence = [
            _sanitize_evidence(
                item,
                index,
                security_findings,
                quarantine_findings,
                control_plane_ids,
            )
            for index, item in enumerate(runtime.evidence)
        ]

        sanitized_incident = SanitizedAIIncident(
            incident_number=runtime.incident_number,
            title=title,
            description=description,
            severity=runtime.severity,
            status=runtime.status,
            created_time_utc=runtime.created_time_utc,
            accounts=_sanitize_entity_list(
                runtime.accounts,
                "root.accounts",
                security_findings,
                control_plane_ids,
            ),
            hosts=_sanitize_entity_list(
                runtime.hosts,
                "root.hosts",
                security_findings,
                control_plane_ids,
            ),
            source_ips=runtime.source_ips,
            destination_ips=runtime.destination_ips,
            ip_addresses=runtime.ip_addresses,
            file_hashes=runtime.file_hashes,
            evidence=evidence,
            known_context=known_context,
            data_limitations=data_limitations,
            quarantine_findings=quarantine_findings,
        )
    except ValidationError:
        security_findings.append(
            SecurityFinding(
                field_path="root",
                value_sha256=_stable_hash("sanitization-validation"),
                reason_code="SANITIZATION_GUARANTEE_FAILED",
            )
        )
        return SanitizationResult(
            sanitized_incident=None,
            quarantine_findings=quarantine_findings,
            security_findings=security_findings,
            safe_to_process=False,
        )

    if _payload_contains_forbidden_data(sanitized_incident, control_plane_ids):
        security_findings.append(
            SecurityFinding(
                field_path="root",
                value_sha256=_stable_hash("sanitization-guarantee"),
                reason_code="SANITIZATION_GUARANTEE_FAILED",
            )
        )
        return SanitizationResult(
            sanitized_incident=None,
            quarantine_findings=quarantine_findings,
            security_findings=security_findings,
            safe_to_process=False,
        )

    return SanitizationResult(
        sanitized_incident=sanitized_incident,
        quarantine_findings=quarantine_findings,
        security_findings=security_findings,
        safe_to_process=True,
    )
