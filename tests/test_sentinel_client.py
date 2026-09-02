import json
from dataclasses import dataclass

import pytest

from soc_ai.sentinel_client import SentinelReadClient
from soc_ai.sentinel_types import (
    ARM_TOKEN_SCOPE,
    SentinelAuthenticationError,
    SentinelAuthorizationError,
    SentinelNotFoundError,
    SentinelResponseError,
    SentinelTransientError,
    SentinelValidationError,
    TransportResponse,
)


INCIDENT_ID = "11111111-2222-4333-8444-555555555555"
SUBSCRIPTION_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
SECRET_TOKEN = "synthetic-secret-token-never-disclose"


@dataclass
class FakeToken:
    token: str = SECRET_TOKEN


class FakeCredential:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.scopes: list[tuple[str, ...]] = []

    def get_token(self, *scopes: str) -> FakeToken:
        self.scopes.append(scopes)
        if self.error:
            raise self.error
        return FakeToken()


class FakeTransport:
    def __init__(
        self,
        response: TransportResponse | None = None,
        error: Exception | None = None,
    ) -> None:
        self.response = response or json_response({"value": []})
        self.error = error
        self.calls: list[dict] = []

    def send(self, **kwargs) -> TransportResponse:
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.response


def json_response(value: object, status: int = 200) -> TransportResponse:
    body = json.dumps(value).encode()
    return TransportResponse(
        status_code=status,
        headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        body=body,
    )


def client(
    *,
    response: TransportResponse | None = None,
    transport_error: Exception | None = None,
    credential: FakeCredential | None = None,
    **kwargs,
) -> tuple[SentinelReadClient, FakeTransport, FakeCredential]:
    transport = FakeTransport(response, transport_error)
    selected_credential = credential or FakeCredential()
    instance = SentinelReadClient(
        credential=selected_credential,
        transport=transport,
        subscription_id=SUBSCRIPTION_ID,
        resource_group="synthetic-rg",
        workspace_name="synthetic-law",
        **kwargs,
    )
    return instance, transport, selected_credential


@pytest.mark.parametrize(
    ("method_name", "http_method", "suffix", "body"),
    [
        ("get_incident", "GET", "", None),
        ("list_incident_alerts", "POST", "/alerts", b"{}"),
        ("list_incident_entities", "POST", "/entities", b"{}"),
        ("list_incident_comments", "GET", "/comments", None),
    ],
)
def test_only_supported_read_operations_use_expected_endpoint(
    method_name: str,
    http_method: str,
    suffix: str,
    body: bytes | None,
) -> None:
    instance, transport, credential = client()

    getattr(instance, method_name)(INCIDENT_ID)

    call = transport.calls[0]
    assert call["method"] == http_method
    assert call["body"] == body
    assert call["url"].endswith(
        f"/incidents/{INCIDENT_ID}{suffix}?api-version=2025-09-01"
    )
    assert call["allow_redirects"] is False
    assert call["connect_timeout"] > 0
    assert call["read_timeout"] > 0
    assert call["max_response_bytes"] == 2_000_000
    assert credential.scopes == [(ARM_TOKEN_SCOPE,)]


def test_authorization_header_is_transport_only() -> None:
    instance, transport, _ = client()
    instance.get_incident(INCIDENT_ID)
    assert transport.calls[0]["headers"]["Authorization"] == f"Bearer {SECRET_TOKEN}"


@pytest.mark.parametrize("value", ["not-a-uuid", "/subscriptions/synthetic/incidents/x"])
def test_incident_resource_name_must_be_uuid(value: str) -> None:
    instance, transport, _ = client()
    with pytest.raises(SentinelValidationError) as error:
        instance.get_incident(value)
    assert error.value.reason_code == "INCIDENT_RESOURCE_NAME_INVALID"
    assert transport.calls == []


def test_subscription_id_must_be_uuid() -> None:
    with pytest.raises(SentinelValidationError) as error:
        SentinelReadClient(
            credential=FakeCredential(),
            transport=FakeTransport(),
            subscription_id="not-a-uuid",
            resource_group="synthetic-rg",
            workspace_name="synthetic-law",
        )
    assert str(error.value) == "Sentinel read failed: SUBSCRIPTION_ID_INVALID"


@pytest.mark.parametrize(
    ("keyword", "value", "reason"),
    [
        ("resource_group", "bad/group", "RESOURCE_GROUP_INVALID"),
        ("workspace_name", "bad_workspace", "WORKSPACE_NAME_INVALID"),
        ("base_endpoint", "http://management.example.invalid", "BASE_ENDPOINT_INVALID"),
        ("connect_timeout", float("inf"), "TIMEOUT_INVALID"),
        ("read_timeout", 0, "TIMEOUT_INVALID"),
    ],
)
def test_client_rejects_unsafe_configuration(keyword: str, value: object, reason: str) -> None:
    arguments = {
        "credential": FakeCredential(),
        "transport": FakeTransport(),
        "subscription_id": SUBSCRIPTION_ID,
        "resource_group": "synthetic-rg",
        "workspace_name": "synthetic-law",
        keyword: value,
    }
    with pytest.raises(SentinelValidationError) as error:
        SentinelReadClient(**arguments)
    assert error.value.reason_code == reason


@pytest.mark.parametrize(
    ("status", "exception_type", "transient"),
    [
        (401, SentinelAuthenticationError, False),
        (403, SentinelAuthorizationError, False),
        (404, SentinelNotFoundError, False),
        (408, SentinelTransientError, True),
        (429, SentinelTransientError, True),
        (500, SentinelTransientError, True),
        (503, SentinelTransientError, True),
    ],
)
def test_status_classification(status: int, exception_type: type[Exception], transient: bool) -> None:
    instance, transport, _ = client(response=json_response({"unsafe": "body"}, status))
    with pytest.raises(exception_type) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.transient is transient
    assert len(transport.calls) == 1


def test_redirect_is_rejected() -> None:
    instance, _, _ = client(response=json_response({}, 302))
    with pytest.raises(SentinelResponseError) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.reason_code == "REDIRECT_REJECTED"


def test_non_json_content_type_is_rejected() -> None:
    response = TransportResponse(200, {"Content-Type": "text/html"}, b"{}")
    instance, _, _ = client(response=response)
    with pytest.raises(SentinelResponseError) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.reason_code == "NON_JSON_RESPONSE"


def test_malformed_json_is_rejected() -> None:
    response = TransportResponse(200, {"Content-Type": "application/json"}, b"{")
    instance, _, _ = client(response=response)
    with pytest.raises(SentinelResponseError) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.reason_code == "MALFORMED_JSON"


@pytest.mark.parametrize("by_header", [True, False])
def test_oversized_response_is_rejected(by_header: bool) -> None:
    body = b'{"value":"0123456789"}'
    headers = {"Content-Type": "application/json"}
    if by_header:
        headers["Content-Length"] = "999"
        body = b"{}"
    response = TransportResponse(200, headers, body)
    instance, _, _ = client(response=response, max_response_bytes=10)
    with pytest.raises(SentinelResponseError) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.reason_code == "RESPONSE_TOO_LARGE"


def test_json_array_is_rejected() -> None:
    instance, _, _ = client(response=json_response([]))
    with pytest.raises(SentinelResponseError) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.reason_code == "JSON_OBJECT_REQUIRED"


def test_timeout_is_transient_and_not_retried() -> None:
    instance, transport, _ = client(transport_error=TimeoutError("unsafe URL"))
    with pytest.raises(SentinelTransientError) as error:
        instance.get_incident(INCIDENT_ID)
    assert error.value.transient is True
    assert len(transport.calls) == 1


def test_sanitized_errors_do_not_disclose_token_url_or_response_body() -> None:
    instance, _, _ = client(response=json_response({"secret": SECRET_TOKEN}, 403))
    with pytest.raises(SentinelAuthorizationError) as error:
        instance.get_incident(INCIDENT_ID)
    rendered = str(error.value)
    assert SECRET_TOKEN not in rendered
    assert "management.azure.com" not in rendered
    assert SUBSCRIPTION_ID not in rendered
    assert "secret" not in rendered


def test_token_acquisition_error_is_sanitized() -> None:
    credential = FakeCredential(RuntimeError(f"leaked {SECRET_TOKEN}"))
    instance, _, _ = client(credential=credential)
    with pytest.raises(SentinelAuthenticationError) as error:
        instance.get_incident(INCIDENT_ID)
    assert str(error.value) == "Sentinel read failed: TOKEN_ACQUISITION_FAILED"


def test_client_exposes_no_write_methods() -> None:
    forbidden = {"put", "patch", "delete", "create", "update", "close", "publish", "request", "post"}
    public_names = {name.casefold() for name in dir(SentinelReadClient) if not name.startswith("_")}
    assert public_names.isdisjoint(forbidden)
