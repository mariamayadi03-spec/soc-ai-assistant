"""Allowlist-only adapter from Sentinel REST payloads to RuntimeIncident."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from ipaddress import ip_address
from typing import Any, Protocol
from uuid import UUID

from pydantic import ValidationError

from .incident_models import RuntimeEvidence, RuntimeIncident
from .models import DispatchMessage
from .sanitizer import sanitize_runtime_incident
from .sentinel_types import (
    AdapterFinding,
    AnalyticsRuleAuthorizationResult,
    AuthorizedIncidentResult,
)


_UUID_PATTERN = (
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_ALERT_RULE_ARM_RE = re.compile(
    rf"^/subscriptions/{_UUID_PATTERN}/resourceGroups/[^/]+/"
    rf"providers/Microsoft\.OperationalInsights/workspaces/[^/]+/"
    rf"providers/Microsoft\.SecurityInsights/alertRules/({_UUID_PATTERN})$",
    re.IGNORECASE,
)
_HASH_RE = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$")


class SentinelIncidentReader(Protocol):
    def get_incident(self, incident_resource_name: UUID | str) -> dict[str, Any]: ...
    def list_incident_alerts(self, incident_resource_name: UUID | str) -> dict[str, Any]: ...
    def list_incident_entities(self, incident_resource_name: UUID | str) -> dict[str, Any]: ...
    def list_incident_comments(self, incident_resource_name: UUID | str) -> dict[str, Any]: ...


def _unauthorized(reason_code: str) -> AnalyticsRuleAuthorizationResult:
    return AnalyticsRuleAuthorizationResult(
        authorized=False,
        reason_code=reason_code,
        matched_rule_name=None,
    )


def authorize_related_analytic_rules(
    related_analytic_rule_ids: Any,
    approved_rule_id: UUID | str,
) -> AnalyticsRuleAuthorizationResult:
    """Validate full Sentinel alert-rule ARM IDs and return only the match name."""

    try:
        approved_name = str(UUID(str(approved_rule_id)))
    except (TypeError, ValueError, AttributeError):
        return _unauthorized("APPROVED_RULE_NOT_PRESENT")

    if related_analytic_rule_ids is None:
        return _unauthorized("RELATED_ANALYTIC_RULE_IDS_MISSING")
    if not isinstance(related_analytic_rule_ids, list):
        return _unauthorized("RELATED_ANALYTIC_RULE_ID_INVALID")
    if not related_analytic_rule_ids:
        return _unauthorized("RELATED_ANALYTIC_RULE_IDS_EMPTY")

    extracted_names: list[str] = []
    for resource_id in related_analytic_rule_ids:
        if not isinstance(resource_id, str):
            return _unauthorized("RELATED_ANALYTIC_RULE_ID_INVALID")
        match = _ALERT_RULE_ARM_RE.fullmatch(resource_id)
        if match is None:
            return _unauthorized("RELATED_ANALYTIC_RULE_ID_INVALID")
        try:
            extracted_names.append(str(UUID(match.group(1))))
        except ValueError:
            return _unauthorized("RELATED_ANALYTIC_RULE_ID_INVALID")

    matched = next(
        (
            name
            for name in extracted_names
            if name.casefold() == approved_name.casefold()
        ),
        None,
    )
    if matched is None:
        return _unauthorized("APPROVED_RULE_NOT_PRESENT")
    return AnalyticsRuleAuthorizationResult(
        authorized=True,
        reason_code="AUTHORIZED",
        matched_rule_name=matched,
    )


def _has_control(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _bounded_text(value: Any, maximum: int) -> str | None:
    if not isinstance(value, str) or _has_control(value):
        return None
    normalized = " ".join(value.split())
    if not normalized:
        return None
    return normalized[:maximum]


def _sequence(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def _collection(payload: Mapping[str, Any], *names: str) -> list[Any]:
    for name in names:
        value = payload.get(name)
        if isinstance(value, list):
            return value
    return []


def _safe_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalize_severity(value: Any) -> str:
    allowed = {
        "informational": "Informational",
        "low": "Low",
        "medium": "Medium",
        "high": "High",
    }
    return allowed.get(str(value).casefold(), "Unknown")


def _normalize_status(value: Any) -> str:
    allowed = {"new": "New", "active": "Active", "closed": "Closed"}
    return allowed.get(str(value).casefold(), "Unknown")


def _extract_alert_evidence(payload: Mapping[str, Any]) -> list[RuntimeEvidence]:
    evidence: list[RuntimeEvidence] = []
    for index, item in enumerate(_collection(payload, "value", "alerts")[:100]):
        if not isinstance(item, Mapping):
            continue
        properties = item.get("properties")
        values = properties if isinstance(properties, Mapping) else item
        name = _bounded_text(values.get("alertDisplayName"), 300)
        if name is None:
            continue

        observation_parts = [f"Alert: {name}"]
        scalar_fields = (
            ("severity", "severity"),
            ("status", "status"),
            ("productName", "product"),
        )
        for key, label in scalar_fields:
            selected = _bounded_text(values.get(key), 128)
            if selected:
                observation_parts.append(f"{label}: {selected}")
        for key, label in (("tactics", "tactics"), ("techniques", "techniques")):
            selected = [
                text
                for entry in _sequence(values.get(key))[:20]
                if (text := _bounded_text(entry, 128)) is not None
            ]
            if selected:
                observation_parts.append(f"{label}: {', '.join(selected)}")

        event_time = next(
            (
                values.get(key)
                for key in ("startTimeUtc", "timeGenerated", "endTimeUtc")
                if values.get(key) is not None
            ),
            None,
        )
        digest = _safe_hash({"index": index, "observation": observation_parts})[:20]
        try:
            evidence.append(
                RuntimeEvidence(
                    evidence_id=f"alert-{digest}",
                    source_table="SecurityAlert",
                    event_time_utc=event_time,
                    observation="; ".join(observation_parts)[:2000],
                )
            )
        except ValidationError:
            continue
    return evidence


def _extract_entities(
    payload: Mapping[str, Any],
) -> tuple[dict[str, list[str]], list[AdapterFinding]]:
    selected = {
        "accounts": [],
        "hosts": [],
        "source_ips": [],
        "destination_ips": [],
        "ip_addresses": [],
        "file_hashes": [],
    }
    findings: list[AdapterFinding] = []

    for index, item in enumerate(_collection(payload, "entities", "value")[:500]):
        if not isinstance(item, Mapping):
            continue
        kind = str(item.get("kind", "")).casefold()
        properties = item.get("properties")
        if not isinstance(properties, Mapping):
            continue

        if kind in {"ip", "ipaddress"}:
            raw_address = properties.get("address")
            try:
                address = str(ip_address(str(raw_address).strip()))
            except (AttributeError, ValueError):
                findings.append(
                    AdapterFinding(
                        field_path=f"entities[{index}].properties.address",
                        reason_code="INVALID_IP_ENTITY_EXCLUDED",
                        value_sha256=_safe_hash(raw_address),
                    )
                )
                continue
            explicit_role = str(
                properties.get("direction", properties.get("role", ""))
            ).casefold()
            if explicit_role in {"source", "sourceip", "source_ip"}:
                selected["source_ips"].append(address)
            elif explicit_role in {
                "destination",
                "destinationip",
                "destination_ip",
            }:
                selected["destination_ips"].append(address)
            else:
                selected["ip_addresses"].append(address)
        elif kind == "account":
            account = _bounded_text(
                properties.get("accountName", properties.get("name")),
                256,
            )
            if account is not None and "@" not in account:
                selected["accounts"].append(account)
        elif kind == "host":
            host = _bounded_text(properties.get("hostName"), 256)
            if host is not None:
                selected["hosts"].append(host)
        elif kind in {"filehash", "file_hash"}:
            hash_value = _bounded_text(properties.get("hashValue"), 128)
            algorithm = _bounded_text(properties.get("algorithm"), 32)
            if hash_value is not None and algorithm is not None:
                normalized_hash = hash_value.casefold()
                if _HASH_RE.fullmatch(normalized_hash):
                    selected["file_hashes"].append(normalized_hash)

    return (
        {key: list(dict.fromkeys(values))[:100] for key, values in selected.items()},
        findings,
    )


def _comment_count(payload: Mapping[str, Any]) -> int:
    return min(len(_collection(payload, "value", "comments")), 10_000)


def retrieve_authorized_runtime_incident(
    dispatch_message: DispatchMessage | Mapping[str, Any],
    client: SentinelIncidentReader,
    approved_rule_id: UUID | str,
    *,
    workspace_alias: str = "sentinel-workspace",
) -> AuthorizedIncidentResult:
    """Retrieve, authorize, minimize, and sanitize one dispatched incident."""

    try:
        dispatch = DispatchMessage.model_validate(dispatch_message)
    except ValidationError:
        return AuthorizedIncidentResult(
            authorization=_unauthorized("DISPATCH_INVALID")
        )

    incident_payload = client.get_incident(dispatch.incident_resource_name)
    if not isinstance(incident_payload, Mapping):
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_RESPONSE_MALFORMED")
        )

    try:
        retrieved_name = UUID(str(incident_payload.get("name")))
    except (TypeError, ValueError, AttributeError):
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_RESPONSE_MALFORMED")
        )
    if retrieved_name != dispatch.incident_resource_name:
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_RESOURCE_NAME_MISMATCH")
        )

    properties = incident_payload.get("properties")
    if not isinstance(properties, Mapping):
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_RESPONSE_MALFORMED")
        )
    incident_number = properties.get("incidentNumber")
    if (
        isinstance(incident_number, bool)
        or not isinstance(incident_number, int)
        or incident_number != dispatch.incident_number
    ):
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_NUMBER_MISMATCH")
        )

    authorization = authorize_related_analytic_rules(
        properties.get("relatedAnalyticRuleIds"),
        approved_rule_id,
    )
    if not authorization.authorized:
        return AuthorizedIncidentResult(authorization=authorization)

    alerts_payload = client.list_incident_alerts(dispatch.incident_resource_name)
    entities_payload = client.list_incident_entities(dispatch.incident_resource_name)
    comments_payload = client.list_incident_comments(dispatch.incident_resource_name)
    if not all(
        isinstance(payload, Mapping)
        for payload in (alerts_payload, entities_payload, comments_payload)
    ):
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_RESPONSE_MALFORMED")
        )

    entities, adapter_findings = _extract_entities(entities_payload)
    tactics_container = properties.get("additionalData")
    tactics = []
    if isinstance(tactics_container, Mapping):
        tactics = [
            text
            for value in _sequence(tactics_container.get("tactics"))[:20]
            if (text := _bounded_text(value, 128)) is not None
        ]
    known_context = [f"Incident tactics: {', '.join(tactics)}"] if tactics else []
    data_limitations = [
        "Related IP direction was not explicitly provided by Sentinel."
    ] if entities["ip_addresses"] else []

    title = _bounded_text(properties.get("title"), 300)
    description = _bounded_text(properties.get("description"), 4000)
    try:
        runtime = RuntimeIncident(
            incident_resource_name=retrieved_name,
            incident_number=incident_number,
            workspace_alias=workspace_alias,
            title=title,
            description=description,
            severity=_normalize_severity(properties.get("severity")),
            status=_normalize_status(properties.get("status")),
            created_time_utc=properties.get("createdTimeUtc"),
            analytic_rule_resource_names=[
                UUID(authorization.matched_rule_name)
            ],
            evidence=_extract_alert_evidence(alerts_payload),
            known_context=known_context,
            data_limitations=data_limitations,
            **entities,
        )
    except (ValidationError, TypeError, ValueError):
        return AuthorizedIncidentResult(
            authorization=_unauthorized("INCIDENT_RESPONSE_MALFORMED"),
            adapter_findings=adapter_findings,
            comment_count=_comment_count(comments_payload),
        )

    sanitization = sanitize_runtime_incident(runtime)
    return AuthorizedIncidentResult(
        authorization=authorization,
        runtime_incident=runtime,
        sanitization_result=sanitization,
        adapter_findings=adapter_findings,
        comment_count=_comment_count(comments_payload),
    )
