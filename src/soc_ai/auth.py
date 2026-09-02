"""Development-only Azure CLI authentication and bounded HTTP transport."""

from __future__ import annotations

from typing import Any

from .sentinel_types import TransportResponse


class DevelopmentAuthenticationError(RuntimeError):
    """A sanitized failure to construct development authentication."""


class DevelopmentTransportError(RuntimeError):
    """A sanitized failure to construct the development HTTP transport."""


def _load_azure_cli_credential_type() -> type[Any]:
    from azure.identity import AzureCliCredential

    return AzureCliCredential


def create_development_credential(auth_mode: str = "azure-cli") -> Any:
    """Create AzureCliCredential for the explicit development smoke command."""

    if auth_mode != "azure-cli":
        raise DevelopmentAuthenticationError("AZURE_AUTHENTICATION_FAILED")
    try:
        credential_type = _load_azure_cli_credential_type()
        return credential_type()
    except Exception:
        raise DevelopmentAuthenticationError(
            "AZURE_AUTHENTICATION_FAILED"
        ) from None


class RequestsTransport:
    """Small requests-based transport with bounded response collection."""

    def __init__(self, session: Any | None = None) -> None:
        try:
            if session is None:
                import requests

                session = requests.Session()
            self._session = session
        except Exception:
            raise DevelopmentTransportError("SENTINEL_RESPONSE_INVALID") from None

    def send(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        connect_timeout: float,
        read_timeout: float,
        max_response_bytes: int,
        allow_redirects: bool,
    ) -> TransportResponse:
        try:
            response = self._session.request(
                method=method,
                url=url,
                headers=headers,
                data=body,
                timeout=(connect_timeout, read_timeout),
                allow_redirects=allow_redirects,
                stream=True,
            )
            response_headers = dict(response.headers)
            declared_length = response_headers.get("Content-Length")
            if declared_length is not None and int(declared_length) > max_response_bytes:
                content = b""
            else:
                collected = bytearray()
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    collected.extend(chunk)
                    if len(collected) > max_response_bytes:
                        break
                content = bytes(collected)
            return TransportResponse(
                status_code=int(response.status_code),
                headers=response_headers,
                body=content,
            )
        except (TimeoutError, ConnectionError):
            raise
        except Exception as error:
            error_name = type(error).__name__.casefold()
            if "timeout" in error_name:
                raise TimeoutError from None
            if "connection" in error_name:
                raise ConnectionError from None
            raise DevelopmentTransportError("SENTINEL_RESPONSE_INVALID") from None


def create_development_transport() -> RequestsTransport:
    """Construct the development-only HTTP transport lazily."""

    return RequestsTransport()
