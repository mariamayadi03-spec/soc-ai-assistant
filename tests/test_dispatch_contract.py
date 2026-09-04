import json
from datetime import timedelta, timezone
from pathlib import Path
from uuid import UUID

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError

from soc_ai.models import DispatchMessage, calculate_idempotency_key


INCIDENT_ID = "11111111-2222-4333-8444-555555555555"
SECOND_INCIDENT_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
CORRELATION_ID = "99999999-8888-4777-8666-555555555555"
VALID_HASH = "a" * 64


def canonical_message() -> dict:
    return {
        "schema_version": "2.0",
        "event_type": "sentinel.incident.created",
        "source_playbook": "PB-03-Enrich-Threat-Intelligence",
        "incident_resource_name": INCIDENT_ID,
        "incident_number": 168,
        "enqueued_at_utc": "2026-09-02T12:30:00Z",
        "correlation_id": CORRELATION_ID,
        "idempotency_key": VALID_HASH,
    }


def test_valid_canonical_dispatch_message() -> None:
    message = DispatchMessage.model_validate(canonical_message())

    assert message.incident_resource_name == UUID(INCIDENT_ID)
    assert message.incident_number == 168
    assert message.enqueued_at_utc.utcoffset() == timedelta(0)


def test_checked_in_json_schema_accepts_only_contract_fields() -> None:
    schema_path = (
        Path(__file__).parents[1]
        / "schemas"
        / "dispatch_message.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    expected_fields = set(canonical_message())

    Draft202012Validator.check_schema(schema)
    assert set(schema["required"]) == expected_fields
    assert set(schema["properties"]) == expected_fields
    assert schema["additionalProperties"] is False
    Draft202012Validator(
        schema,
        format_checker=FormatChecker(),
    ).validate(canonical_message())


def test_unknown_property_is_rejected() -> None:
    payload = canonical_message()
    payload["unexpected"] = "synthetic"

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


def test_full_arm_resource_id_is_rejected() -> None:
    payload = canonical_message()
    payload["incident_resource_name"] = (
        "/subscriptions/00000000-0000-4000-8000-000000000000/"
        "resourceGroups/synthetic/providers/example/incidents/"
        + INCIDENT_ID
    )

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


def test_invalid_incident_resource_uuid_is_rejected() -> None:
    payload = canonical_message()
    payload["incident_resource_name"] = "not-a-uuid"

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


@pytest.mark.parametrize("incident_number", [0, -1])
def test_nonpositive_incident_number_is_rejected(incident_number: int) -> None:
    payload = canonical_message()
    payload["incident_number"] = incident_number

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


def test_timestamp_without_timezone_is_rejected() -> None:
    payload = canonical_message()
    payload["enqueued_at_utc"] = "2026-09-02T12:30:00"

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


def test_non_utc_timestamp_is_normalized_to_utc() -> None:
    payload = canonical_message()
    payload["enqueued_at_utc"] = "2026-09-02T14:30:00+02:00"

    message = DispatchMessage.model_validate(payload)

    assert message.enqueued_at_utc.isoformat() == "2026-09-02T12:30:00+00:00"
    assert message.enqueued_at_utc.tzinfo == timezone.utc


def test_invalid_correlation_uuid_is_rejected() -> None:
    payload = canonical_message()
    payload["correlation_id"] = "invalid-correlation-id"

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


@pytest.mark.parametrize(
    "invalid_hash",
    [
        "A" * 64,
        "a" * 63,
        "g" * 64,
    ],
)
def test_invalid_idempotency_hash_is_rejected(invalid_hash: str) -> None:
    payload = canonical_message()
    payload["idempotency_key"] = invalid_hash

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


def test_control_characters_are_rejected() -> None:
    payload = canonical_message()
    payload["source_playbook"] = "PB-03-Enrich-Threat-Intelligence\n"

    with pytest.raises(ValidationError):
        DispatchMessage.model_validate(payload)


def test_idempotency_generation_is_deterministic() -> None:
    first = calculate_idempotency_key("synthetic-workspace", INCIDENT_ID)
    second = calculate_idempotency_key(
        "  SYNTHETIC-WORKSPACE  ",
        UUID(INCIDENT_ID),
    )

    assert first == second
    assert len(first) == 64
    assert first == first.lower()


def test_different_incidents_have_different_idempotency_keys() -> None:
    first = calculate_idempotency_key("synthetic-workspace", INCIDENT_ID)
    second = calculate_idempotency_key(
        "synthetic-workspace",
        SECOND_INCIDENT_ID,
    )

    assert first != second
