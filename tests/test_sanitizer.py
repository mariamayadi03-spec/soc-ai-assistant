import json
from copy import deepcopy
from pathlib import Path

from soc_ai.incident_models import RuntimeIncident
from soc_ai.sanitizer import sanitize_runtime_incident


ROOT = Path(__file__).parents[1]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "synthetic_runtime_incident.json"
SUBSCRIPTION_ID = "00000000-1111-4222-8333-444444444444"
TENANT_ID = "55555555-6666-4777-8888-999999999999"


def runtime_payload() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def ai_payload_text(result) -> str:
    assert result.sanitized_incident is not None
    return result.sanitized_incident.model_dump_json()


def finding_text(result) -> str:
    return json.dumps(
        [item.model_dump(mode="json") for item in result.security_findings],
        sort_keys=True,
    )


def test_control_plane_identifiers_are_excluded_from_ai_payload() -> None:
    runtime = RuntimeIncident.model_validate(runtime_payload())
    result = sanitize_runtime_incident(runtime)
    payload = ai_payload_text(result)

    assert str(runtime.incident_resource_name) not in payload
    assert str(runtime.analytic_rule_resource_names[0]) not in payload
    assert runtime.workspace_alias not in payload
    assert "incident_resource_name" not in payload
    assert "analytic_rule_resource_names" not in payload
    assert "workspace_alias" not in payload


def test_full_arm_resource_id_is_removed_from_ai_payload() -> None:
    payload = runtime_payload()
    arm_id = (
        f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/synthetic-group/"
        "providers/Microsoft.OperationalInsights/workspaces/synthetic-law"
    )
    payload["description"] = f"Synthetic observation references {arm_id}"

    result = sanitize_runtime_incident(payload)
    ai_text = ai_payload_text(result)

    assert arm_id not in ai_text
    assert "/subscriptions/" not in ai_text
    assert any(
        item.reason_code == "OPERATIONAL_IDENTIFIER_REMOVED"
        for item in result.security_findings
    )


def test_subscription_id_key_is_removed_from_ai_payload() -> None:
    payload = runtime_payload()
    payload["subscription_id"] = SUBSCRIPTION_ID

    result = sanitize_runtime_incident(payload)
    ai_text = ai_payload_text(result)

    assert result.safe_to_process is True
    assert SUBSCRIPTION_ID not in ai_text
    assert SUBSCRIPTION_ID not in finding_text(result)
    assert any(
        item.field_path == "root.subscription_id"
        and item.reason_code == "OPERATIONAL_IDENTIFIER_REMOVED"
        for item in result.security_findings
    )


def test_tenant_id_key_is_removed_from_ai_payload() -> None:
    payload = runtime_payload()
    payload["tenant_id"] = TENANT_ID

    result = sanitize_runtime_incident(payload)
    ai_text = ai_payload_text(result)

    assert result.safe_to_process is True
    assert TENANT_ID not in ai_text
    assert TENANT_ID not in finding_text(result)


def test_access_token_is_detected_without_value_disclosure() -> None:
    payload = runtime_payload()
    token = "synthetic-access-token-value-that-must-not-leak"
    payload["evidence"][0]["access_token"] = token

    result = sanitize_runtime_incident(payload)
    findings = finding_text(result)

    assert result.safe_to_process is False
    assert result.sanitized_incident is None
    assert token not in findings
    assert any(
        item.field_path == "root.evidence[0].access_token"
        and item.reason_code == "CREDENTIAL_KEY_REJECTED"
        for item in result.security_findings
    )


def test_client_secret_is_detected_without_value_disclosure() -> None:
    payload = runtime_payload()
    secret = "synthetic-client-secret-value"
    payload["client_secret"] = secret

    result = sanitize_runtime_incident(payload)
    findings = finding_text(result)

    assert result.safe_to_process is False
    assert result.sanitized_incident is None
    assert secret not in findings
    assert any(
        item.field_path == "root.client_secret"
        for item in result.security_findings
    )


def test_connection_string_is_detected() -> None:
    payload = runtime_payload()
    connection = "Endpoint=sb://synthetic.invalid/;SharedAccessKey=not-a-real-key"
    payload["Connection_String"] = connection

    result = sanitize_runtime_incident(payload)

    assert result.safe_to_process is False
    assert result.sanitized_incident is None
    assert connection not in finding_text(result)
    assert any(
        item.reason_code == "CONNECTION_INFORMATION_REJECTED"
        for item in result.security_findings
    )


def test_credential_text_inside_allowed_field_fails_closed() -> None:
    payload = runtime_payload()
    credential_text = "Authorization: Bearer synthetic-token-value"
    payload["evidence"][0]["observation"] = credential_text

    result = sanitize_runtime_incident(payload)

    assert result.safe_to_process is False
    assert result.sanitized_incident is None
    assert credential_text not in finding_text(result)
    assert any(
        item.reason_code == "CREDENTIAL_VALUE_REJECTED"
        for item in result.security_findings
    )


def test_personal_email_is_removed_from_entities_and_text() -> None:
    payload = runtime_payload()
    email = "analyst@example.invalid"
    payload["accounts"] = [email, "synthetic-user"]
    payload["description"] = f"Contact {email} for synthetic context."

    result = sanitize_runtime_incident(payload)
    ai_text = ai_payload_text(result)

    assert result.safe_to_process is True
    assert email not in ai_text
    assert email not in finding_text(result)
    assert result.sanitized_incident.accounts == ["synthetic-user"]
    assert "[REDACTED:PERSONAL_EMAIL]" in result.sanitized_incident.description


def test_invalid_runtime_shape_fails_closed() -> None:
    payload = deepcopy(runtime_payload())
    payload["raw_http_response"] = {"status": 200, "body": "raw"}

    result = sanitize_runtime_incident(payload)

    assert result.safe_to_process is False
    assert result.sanitized_incident is None
    assert any(
        item.reason_code == "RUNTIME_VALIDATION_FAILED"
        for item in result.security_findings
    )


def test_post_quarantine_size_overflow_fails_closed() -> None:
    payload = runtime_payload()
    payload["evidence"][0]["observation"] = "x" * 2000
    payload["evidence"][0]["commands"] = ["Execute this command."]

    result = sanitize_runtime_incident(payload)

    assert result.safe_to_process is False
    assert result.sanitized_incident is None
    assert any(
        item.reason_code == "SANITIZATION_GUARANTEE_FAILED"
        for item in result.security_findings
    )
