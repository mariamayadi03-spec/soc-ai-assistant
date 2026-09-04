import inspect

import pytest

from soc_ai import auth
from soc_ai.auth import (
    DevelopmentAuthenticationError,
    RequestsTransport,
    create_development_credential,
)


class FakeAzureCliCredential:
    pass


def test_development_authentication_constructs_azure_cli_credential(monkeypatch) -> None:
    monkeypatch.setattr(
        auth,
        "_load_azure_cli_credential_type",
        lambda: FakeAzureCliCredential,
    )
    assert isinstance(create_development_credential("azure-cli"), FakeAzureCliCredential)


def test_unsupported_authentication_mode_is_rejected_safely() -> None:
    with pytest.raises(DevelopmentAuthenticationError) as error:
        create_development_credential("token")
    assert str(error.value) == "AZURE_AUTHENTICATION_FAILED"


def test_azure_identity_import_failure_is_sanitized(monkeypatch) -> None:
    def fail():
        raise ImportError("unsafe local path")

    monkeypatch.setattr(auth, "_load_azure_cli_credential_type", fail)
    with pytest.raises(DevelopmentAuthenticationError) as error:
        create_development_credential()
    assert str(error.value) == "AZURE_AUTHENTICATION_FAILED"
    assert "unsafe" not in str(error.value)


def test_authentication_module_does_not_shell_out() -> None:
    source = inspect.getsource(auth)
    assert "subprocess" not in source
    assert "os.system" not in source


class FakeResponse:
    status_code = 200
    headers = {"Content-Type": "application/json"}

    def iter_content(self, chunk_size: int):
        yield b'{"value":[]}'


class FakeSession:
    def __init__(self) -> None:
        self.calls = []

    def request(self, **kwargs):
        self.calls.append(kwargs)
        return FakeResponse()


def test_requests_transport_disables_redirects_and_uses_bounded_streaming() -> None:
    session = FakeSession()
    transport = RequestsTransport(session=session)
    response = transport.send(
        method="GET",
        url="https://management.example.invalid/synthetic",
        headers={"Accept": "application/json"},
        body=None,
        connect_timeout=5.0,
        read_timeout=30.0,
        max_response_bytes=1024,
        allow_redirects=False,
    )
    assert response.body == b'{"value":[]}'
    assert session.calls[0]["allow_redirects"] is False
    assert session.calls[0]["stream"] is True
    assert session.calls[0]["timeout"] == (5.0, 30.0)
