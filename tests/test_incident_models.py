import json
from copy import deepcopy
from datetime import timedelta, timezone
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError as SchemaError
from pydantic import ValidationError

from soc_ai.incident_models import (
    MAX_EVIDENCE_COUNT,
    MAX_ENTITY_COUNT,
    MAX_TITLE_LENGTH,
    RuntimeIncident,
)
from soc_ai.sanitizer import sanitize_runtime_incident


ROOT = Path(__file__).parents[1]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "synthetic_runtime_incident.json"


def runtime_payload() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_valid_runtime_incident() -> None:
    incident = RuntimeIncident.model_validate(runtime_payload())

    assert incident.incident_number == 168
    assert incident.source_ips == ["198.51.100.25"]
    assert incident.destination_ips == ["10.0.0.5"]


def test_unknown_runtime_property_is_rejected() -> None:
    payload = runtime_payload()
    payload["raw_log_table"] = [{"unbounded": "raw data"}]

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_invalid_ip_is_rejected() -> None:
    payload = runtime_payload()
    payload["source_ips"] = ["999.999.999.999"]

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_entities_are_deduplicated_while_preserving_order() -> None:
    payload = runtime_payload()
    payload["accounts"] = [" First-User ", "first-user", "Second-User"]
    payload["hosts"] = ["Host-A", " host-a ", "Host-B"]
    payload["source_ips"] = ["198.51.100.25", "198.51.100.25", "10.0.0.5"]

    incident = RuntimeIncident.model_validate(payload)

    assert incident.accounts == ["First-User", "Second-User"]
    assert incident.hosts == ["Host-A", "Host-B"]
    assert incident.source_ips == ["198.51.100.25", "10.0.0.5"]


def test_surrounding_whitespace_is_trimmed() -> None:
    payload = runtime_payload()
    payload["title"] = "  Synthetic incident title  "
    payload["evidence"][0]["observation"] = "  Synthetic observation  "

    incident = RuntimeIncident.model_validate(payload)

    assert incident.title == "Synthetic incident title"
    assert incident.evidence[0].observation == "Synthetic observation"


def test_timestamps_are_normalized_to_utc() -> None:
    incident = RuntimeIncident.model_validate(runtime_payload())

    assert incident.created_time_utc.isoformat() == "2026-09-02T12:30:00+00:00"
    assert incident.created_time_utc.tzinfo == timezone.utc
    assert incident.created_time_utc.utcoffset() == timedelta(0)


def test_oversized_title_is_rejected() -> None:
    payload = runtime_payload()
    payload["title"] = "x" * (MAX_TITLE_LENGTH + 1)

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_oversized_evidence_list_is_rejected() -> None:
    payload = runtime_payload()
    template = payload["evidence"][0]
    payload["evidence"] = [deepcopy(template) for _ in range(MAX_EVIDENCE_COUNT + 1)]

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_oversized_ip_array_is_rejected_before_deduplication() -> None:
    payload = runtime_payload()
    payload["source_ips"] = ["198.51.100.25"] * (MAX_ENTITY_COUNT + 1)

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_malformed_file_hash_is_rejected() -> None:
    payload = runtime_payload()
    payload["file_hashes"] = ["not-a-valid-hash"]

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_control_characters_are_rejected() -> None:
    payload = runtime_payload()
    payload["description"] = "Synthetic description\nwith control data"

    with pytest.raises(ValidationError):
        RuntimeIncident.model_validate(payload)


def test_checked_in_schemas_accept_valid_models_and_reject_additional_properties() -> None:
    runtime = RuntimeIncident.model_validate(runtime_payload())
    result = sanitize_runtime_incident(runtime)
    assert result.sanitized_incident is not None

    runtime_schema = json.loads(
        (ROOT / "schemas" / "runtime_incident.schema.json").read_text(
            encoding="utf-8"
        )
    )
    ai_schema = json.loads(
        (ROOT / "schemas" / "sanitized_ai_incident.schema.json").read_text(
            encoding="utf-8"
        )
    )
    runtime_validator = Draft202012Validator(
        runtime_schema,
        format_checker=FormatChecker(),
    )
    ai_validator = Draft202012Validator(
        ai_schema,
        format_checker=FormatChecker(),
    )

    runtime_document = runtime.model_dump(mode="json")
    ai_document = result.sanitized_incident.model_dump(mode="json")
    assert set(runtime_schema["properties"]) == set(runtime_document)
    assert set(ai_schema["properties"]) == set(ai_document)
    assert runtime_schema["properties"]["title"]["maxLength"] == MAX_TITLE_LENGTH
    assert runtime_schema["properties"]["evidence"]["maxItems"] == MAX_EVIDENCE_COUNT
    runtime_validator.validate(runtime_document)
    ai_validator.validate(ai_document)

    invalid_runtime = {**runtime_document, "unexpected": "rejected"}
    invalid_ai = {**ai_document, "unexpected": "rejected"}
    with pytest.raises(SchemaError):
        runtime_validator.validate(invalid_runtime)
    with pytest.raises(SchemaError):
        ai_validator.validate(invalid_ai)
