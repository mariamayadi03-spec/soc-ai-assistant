"""Development-only, controlled live read smoke test for Microsoft Sentinel."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from jsonschema import Draft202012Validator, FormatChecker

from soc_ai.auth import (
    DevelopmentAuthenticationError,
    DevelopmentTransportError,
    create_development_credential,
    create_development_transport,
)
from soc_ai.config import ConfigurationError, load_sentinel_read_config
from soc_ai.models import DispatchMessage, calculate_idempotency_key
from soc_ai.sentinel_adapter import retrieve_authorized_runtime_incident
from soc_ai.sentinel_client import SENTINEL_API_VERSION, SentinelReadClient
from soc_ai.sentinel_types import (
    SentinelAuthenticationError,
    SentinelAuthorizationError,
    SentinelNotFoundError,
    SentinelReadError,
)


ROOT_DIR = Path(__file__).resolve().parents[1]
SANITIZED_SCHEMA_PATH = ROOT_DIR / "schemas" / "sanitized_ai_incident.schema.json"

_BEARER_PATTERN = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_ARM_PATTERN = re.compile(r"/subscriptions/[^\s\"'<>]+", re.IGNORECASE)
_LABELED_AZURE_ID_PATTERN = re.compile(
    r"\b(?:subscription|tenant)[ _-]?id\s*[:=]\s*"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_PORTAL_PATTERN = re.compile(
    r"https?://(?:portal\.azure\.com|security\.microsoft\.com)/\S+",
    re.IGNORECASE,
)


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("INVALID_ARGUMENT")


def build_parser() -> argparse.ArgumentParser:
    parser = SafeArgumentParser(
        description="Development-only read-only Microsoft Sentinel smoke test."
    )
    parser.add_argument("--incident-resource-name", required=True)
    parser.add_argument("--incident-number", required=True)
    parser.add_argument("--auth", default="azure-cli")
    return parser


def _print_failure(output: Callable[[str], None], reason_code: str) -> int:
    output(f"[FAIL] {reason_code}")
    return 1


def _printable_result_is_safe(
    result: Mapping[str, Any],
    forbidden_values: Sequence[str],
) -> bool:
    serialized = json.dumps(
        result,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    normalized = serialized.casefold()
    if any(value and value.casefold() in normalized for value in forbidden_values):
        return False
    return not any(
        pattern.search(serialized)
        for pattern in (
            _BEARER_PATTERN,
            _ARM_PATTERN,
            _LABELED_AZURE_ID_PATTERN,
            _PORTAL_PATTERN,
        )
    )


def _validate_sanitized_schema(value: Mapping[str, Any]) -> None:
    schema = json.loads(SANITIZED_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(
        schema,
        format_checker=FormatChecker(),
    ).validate(value)


def _authorization_failure_code(reason_code: str) -> str:
    if reason_code in {
        "INCIDENT_RESOURCE_NAME_MISMATCH",
        "INCIDENT_NUMBER_MISMATCH",
        "DISPATCH_INVALID",
    }:
        return "INCIDENT_BINDING_FAILED"
    if reason_code in {
        "RELATED_ANALYTIC_RULE_IDS_MISSING",
        "RELATED_ANALYTIC_RULE_IDS_EMPTY",
        "RELATED_ANALYTIC_RULE_ID_INVALID",
        "APPROVED_RULE_NOT_PRESENT",
    }:
        return "ANALYTIC_RULE_NOT_AUTHORIZED"
    return "SENTINEL_RESPONSE_INVALID"


def run_smoke_test(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    credential_factory: Callable[[str], Any] = create_development_credential,
    transport_factory: Callable[[], Any] = create_development_transport,
    client_factory: Callable[..., Any] = SentinelReadClient,
    output: Callable[[str], None] = print,
) -> int:
    """Execute the smoke test; dependencies are injectable for offline tests."""

    try:
        arguments = build_parser().parse_args(argv)
        if arguments.auth != "azure-cli":
            return _print_failure(output, "AZURE_AUTHENTICATION_FAILED")
        incident_resource_name = UUID(arguments.incident_resource_name)
        if "/" in arguments.incident_resource_name:
            raise ValueError
        incident_number = int(arguments.incident_number)
        if incident_number <= 0 or str(incident_number) != arguments.incident_number.strip():
            raise ValueError
    except (ValueError, TypeError, argparse.ArgumentError):
        return _print_failure(output, "INCIDENT_BINDING_FAILED")
    except SystemExit:
        return _print_failure(output, "INCIDENT_BINDING_FAILED")

    try:
        config = load_sentinel_read_config(environ)
    except ConfigurationError:
        return _print_failure(output, "CONFIGURATION_INVALID")

    dispatch = DispatchMessage(
        schema_version="2.0",
        event_type="sentinel.incident.created",
        source_playbook="PB-03-Enrich-Threat-Intelligence",
        incident_resource_name=incident_resource_name,
        incident_number=incident_number,
        enqueued_at_utc=datetime.now(timezone.utc),
        correlation_id=uuid4(),
        idempotency_key=calculate_idempotency_key(
            config.workspace_alias,
            incident_resource_name,
        ),
    )

    try:
        credential = credential_factory(arguments.auth)
        transport = transport_factory()
        client = client_factory(
            credential=credential,
            transport=transport,
            subscription_id=config.subscription_id,
            resource_group=config.resource_group,
            workspace_name=config.workspace_name,
        )
        result = retrieve_authorized_runtime_incident(
            dispatch,
            client,
            config.approved_rule_id,
            workspace_alias=config.workspace_alias,
        )
    except (DevelopmentAuthenticationError, SentinelAuthenticationError):
        return _print_failure(output, "AZURE_AUTHENTICATION_FAILED")
    except SentinelAuthorizationError:
        return _print_failure(output, "SENTINEL_ACCESS_DENIED")
    except SentinelNotFoundError:
        return _print_failure(output, "INCIDENT_NOT_FOUND")
    except (DevelopmentTransportError, SentinelReadError):
        return _print_failure(output, "SENTINEL_RESPONSE_INVALID")
    except Exception:
        return _print_failure(output, "SENTINEL_RESPONSE_INVALID")

    if not result.authorization.authorized:
        return _print_failure(
            output,
            _authorization_failure_code(result.authorization.reason_code),
        )
    if result.runtime_incident is None or result.sanitization_result is None:
        return _print_failure(output, "SENTINEL_RESPONSE_INVALID")
    sanitization = result.sanitization_result
    if not sanitization.safe_to_process or sanitization.sanitized_incident is None:
        return _print_failure(output, "SANITIZATION_REJECTED")

    sanitized = sanitization.sanitized_incident
    try:
        _validate_sanitized_schema(sanitized.model_dump(mode="json"))
    except Exception:
        return _print_failure(output, "SANITIZATION_REJECTED")

    summary = {
        "api_version": SENTINEL_API_VERSION,
        "incident_number": sanitized.incident_number,
        "incident_title": sanitized.title,
        "severity": sanitized.severity,
        "status": sanitized.status,
        "alert_count": len(sanitized.evidence),
        "entity_counts": {
            "account": len(sanitized.accounts),
            "host": len(sanitized.hosts),
            "generic_ip": len(sanitized.ip_addresses),
            "source_ip": len(sanitized.source_ips),
            "destination_ip": len(sanitized.destination_ips),
            "file_hash": len(sanitized.file_hashes),
        },
        "comment_count": result.comment_count,
        "analytic_rule_authorization": "passed",
        "sanitization": "passed",
        "prompt_injection_finding_count": len(sanitization.quarantine_findings),
        "security_finding_count": len(sanitization.security_findings),
        "safe_to_process": sanitization.safe_to_process,
        "result": "READY",
    }
    forbidden_values = (
        str(config.subscription_id),
        str(incident_resource_name),
        str(config.approved_rule_id),
    )
    if not _printable_result_is_safe(summary, forbidden_values):
        return _print_failure(output, "OUTPUT_REDACTION_FAILED")

    output(f"[READY] {json.dumps(summary, sort_keys=True, ensure_ascii=True)}")
    return 0


def main() -> int:
    return run_smoke_test(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
