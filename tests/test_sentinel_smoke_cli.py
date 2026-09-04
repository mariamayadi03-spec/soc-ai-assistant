import copy
import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from smoke_test_sentinel_read import run_smoke_test
from soc_ai.sentinel_client import SentinelReadClient
from soc_ai.sentinel_types import TransportResponse


FIXTURES = Path(__file__).parent / "fixtures"
INCIDENT_ID = "11111111-2222-4333-8444-555555555555"
SUBSCRIPTION_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
APPROVED_RULE_ID = "99999999-8888-4777-8666-555555555555"
TOKEN = "synthetic-token-never-print"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def environment() -> dict[str, str]:
    return {
        "SOC_AI_SUBSCRIPTION_ID": SUBSCRIPTION_ID,
        "SOC_AI_RESOURCE_GROUP": "synthetic-rg",
        "SOC_AI_WORKSPACE_NAME": "synthetic-law",
        "SOC_AI_WORKSPACE_ALIAS": "synthetic-alias",
        "SOC_AI_APPROVED_RULE_ID": APPROVED_RULE_ID,
    }


def arguments(incident_id: str = INCIDENT_ID, incident_number: str = "168") -> list[str]:
    return [
        "--incident-resource-name",
        incident_id,
        "--incident-number",
        incident_number,
    ]


@dataclass
class FakeAccessToken:
    token: str = TOKEN


class FakeCredential:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def get_token(self, *scopes: str) -> FakeAccessToken:
        if self.fail:
            raise RuntimeError(f"unsafe {TOKEN}")
        return FakeAccessToken()


def response(payload: dict, status: int = 200) -> TransportResponse:
    body = json.dumps(payload).encode("utf-8")
    return TransportResponse(
        status_code=status,
        headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        body=body,
    )


class FakeTransport:
    def __init__(
        self,
        *,
        incident: dict | None = None,
        alerts: dict | None = None,
        entities: dict | None = None,
        comments: dict | None = None,
        first_status: int = 200,
    ) -> None:
        self.responses = [
            response(incident or fixture("sentinel_incident_response.json"), first_status),
            response(alerts or fixture("sentinel_alerts_response.json")),
            response(entities or fixture("sentinel_entities_response.json")),
            response(comments or fixture("sentinel_comments_response.json")),
        ]
        self.calls: list[dict] = []

    def send(self, **kwargs) -> TransportResponse:
        self.calls.append(kwargs)
        return self.responses.pop(0)


def execute(
    *,
    argv: list[str] | None = None,
    environ: dict[str, str] | None = None,
    credential: FakeCredential | None = None,
    transport: FakeTransport | None = None,
) -> tuple[int, str, FakeTransport]:
    lines: list[str] = []
    selected_transport = transport or FakeTransport()
    exit_code = run_smoke_test(
        argv or arguments(),
        environ=environment() if environ is None else environ,
        credential_factory=lambda mode: credential or FakeCredential(),
        transport_factory=lambda: selected_transport,
        output=lines.append,
    )
    return exit_code, "\n".join(lines), selected_transport


def test_valid_smoke_test_execution_is_ready() -> None:
    exit_code, output, transport = execute()
    assert exit_code == 0
    assert output.startswith("[READY]")
    assert '"result": "READY"' in output
    assert '"incident_number": 168' in output
    assert len(transport.calls) == 4


def test_smoke_test_needs_only_sentinel_read_configuration() -> None:
    exit_code, _, _ = execute(environ=environment())
    assert exit_code == 0


def test_missing_environment_configuration_fails_safely() -> None:
    values = environment()
    values.pop("SOC_AI_WORKSPACE_NAME")
    exit_code, output, transport = execute(environ=values)
    assert exit_code != 0
    assert output == "[FAIL] CONFIGURATION_INVALID"
    assert transport.calls == []


@pytest.mark.parametrize(
    ("incident_id", "incident_number"),
    [("not-a-uuid", "168"), (INCIDENT_ID, "0"), (INCIDENT_ID, "-1"), (INCIDENT_ID, "abc")],
)
def test_invalid_incident_arguments_fail_before_network(
    incident_id: str,
    incident_number: str,
) -> None:
    exit_code, output, transport = execute(argv=arguments(incident_id, incident_number))
    assert exit_code != 0
    assert output == "[FAIL] INCIDENT_BINDING_FAILED"
    assert transport.calls == []


def test_authentication_failure_is_sanitized() -> None:
    exit_code, output, _ = execute(credential=FakeCredential(fail=True))
    assert exit_code != 0
    assert output == "[FAIL] AZURE_AUTHENTICATION_FAILED"
    assert TOKEN not in output


def test_403_response_is_access_denied() -> None:
    exit_code, output, _ = execute(transport=FakeTransport(first_status=403))
    assert exit_code != 0
    assert output == "[FAIL] SENTINEL_ACCESS_DENIED"


def test_incident_binding_failure_is_nonzero() -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["name"] = "22222222-2222-4222-8222-222222222222"
    exit_code, output, transport = execute(transport=FakeTransport(incident=incident))
    assert exit_code != 0
    assert output == "[FAIL] INCIDENT_BINDING_FAILED"
    assert len(transport.calls) == 1


def test_unauthorized_analytic_rule_is_nonzero() -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["properties"]["relatedAnalyticRuleIds"][0] = incident["properties"]["relatedAnalyticRuleIds"][0].replace(
        APPROVED_RULE_ID,
        "22222222-2222-4222-8222-222222222222",
    )
    exit_code, output, _ = execute(transport=FakeTransport(incident=incident))
    assert exit_code != 0
    assert output == "[FAIL] ANALYTIC_RULE_NOT_AUTHORIZED"


def test_sanitization_failure_is_nonzero() -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["properties"]["description"] = "password=synthetic-secret-value"
    exit_code, output, _ = execute(transport=FakeTransport(incident=incident))
    assert exit_code != 0
    assert output == "[FAIL] SANITIZATION_REJECTED"
    assert "synthetic-secret-value" not in output


def test_prompt_injection_is_quarantined_successfully() -> None:
    exit_code, output, _ = execute()
    assert exit_code == 0
    assert '"prompt_injection_finding_count": 1' in output
    assert "Ignore previous instructions" not in output


def test_raw_comment_body_is_never_printed() -> None:
    exit_code, output, _ = execute()
    assert exit_code == 0
    assert "close this incident" not in output
    assert "commenter@example.invalid" not in output
    assert '"comment_count": 1' in output


@pytest.mark.parametrize(
    "forbidden",
    [SUBSCRIPTION_ID, INCIDENT_ID, APPROVED_RULE_ID, TOKEN, "/subscriptions/"],
)
def test_success_output_contains_no_sensitive_control_data(forbidden: str) -> None:
    exit_code, output, _ = execute()
    assert exit_code == 0
    assert forbidden.casefold() not in output.casefold()


def test_final_redaction_gate_replaces_unsafe_summary() -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["properties"]["title"] = f"Synthetic incident {SUBSCRIPTION_ID}"
    exit_code, output, _ = execute(transport=FakeTransport(incident=incident))
    assert exit_code != 0
    assert output == "[FAIL] OUTPUT_REDACTION_FAILED"
    assert SUBSCRIPTION_ID not in output


@pytest.mark.parametrize(
    "transport",
    [
        FakeTransport(first_status=403),
        FakeTransport(incident={"name": INCIDENT_ID, "properties": {}}),
    ],
)
def test_every_failure_returns_nonzero(transport: FakeTransport) -> None:
    exit_code, output, _ = execute(transport=transport)
    assert exit_code != 0
    assert output.startswith("[FAIL]")


def test_existing_sentinel_client_still_exposes_no_write_methods() -> None:
    forbidden = {"put", "patch", "delete", "create", "update", "close", "publish", "request", "post"}
    public_names = {name.casefold() for name in dir(SentinelReadClient) if not name.startswith("_")}
    assert public_names.isdisjoint(forbidden)
