"""Strict, read-only Microsoft Sentinel REST client.

The client deliberately exposes only four incident retrieval operations. The
POST operations are Sentinel read endpoints; there is no generic request API
and no write operation.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlsplit
from uuid import UUID

from .sentinel_types import (
    ARM_TOKEN_SCOPE,
    HttpTransport,
    SentinelAuthenticationError,
    SentinelAuthorizationError,
    SentinelNotFoundError,
    SentinelReadError,
    SentinelResponseError,
    SentinelTransientError,
    SentinelValidationError,
    TokenCredentialLike,
    TransportResponse,
)


SENTINEL_API_VERSION = "2025-09-01"
DEFAULT_ARM_ENDPOINT = "https://management.azure.com"
DEFAULT_MAX_RESPONSE_BYTES = 2_000_000

_RESOURCE_GROUP_RE = re.compile(r"^[A-Za-z0-9._()\-]{1,90}$")
_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]$")


class SentinelReadClient:
    """Retrieve one incident and its related read-only collections."""

    def __init__(
        self,
        *,
        credential: TokenCredentialLike,
        transport: HttpTransport,
        subscription_id: UUID | str,
        resource_group: str,
        workspace_name: str,
        connect_timeout: float = 5.0,
        read_timeout: float = 30.0,
        base_endpoint: str = DEFAULT_ARM_ENDPOINT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._credential = credential
        self._transport = transport
        self._subscription_id = self._validate_uuid(
            subscription_id,
            "SUBSCRIPTION_ID_INVALID",
        )
        self._resource_group = self._validate_resource_group(resource_group)
        self._workspace_name = self._validate_workspace_name(workspace_name)
        self._connect_timeout = self._validate_timeout(connect_timeout)
        self._read_timeout = self._validate_timeout(read_timeout)
        self._base_endpoint = self._validate_endpoint(base_endpoint)
        if isinstance(max_response_bytes, bool) or not isinstance(
            max_response_bytes,
            int,
        ) or not 1 <= max_response_bytes <= 20_000_000:
            raise SentinelValidationError(
                "MAX_RESPONSE_SIZE_INVALID",
                transient=False,
            )
        self._max_response_bytes = max_response_bytes

    def get_incident(self, incident_resource_name: UUID | str) -> dict[str, Any]:
        return self._read_incident_endpoint("GET", incident_resource_name, "")

    def list_incident_alerts(
        self,
        incident_resource_name: UUID | str,
    ) -> dict[str, Any]:
        return self._read_incident_endpoint(
            "POST",
            incident_resource_name,
            "/alerts",
        )

    def list_incident_entities(
        self,
        incident_resource_name: UUID | str,
    ) -> dict[str, Any]:
        return self._read_incident_endpoint(
            "POST",
            incident_resource_name,
            "/entities",
        )

    def list_incident_comments(
        self,
        incident_resource_name: UUID | str,
    ) -> dict[str, Any]:
        return self._read_incident_endpoint(
            "GET",
            incident_resource_name,
            "/comments",
        )

    @staticmethod
    def _validate_uuid(value: UUID | str, reason_code: str) -> str:
        try:
            return str(UUID(str(value)))
        except (TypeError, ValueError, AttributeError) as error:
            raise SentinelValidationError(reason_code, transient=False) from None

    @staticmethod
    def _validate_resource_group(value: str) -> str:
        if (
            not isinstance(value, str)
            or not _RESOURCE_GROUP_RE.fullmatch(value)
            or value.endswith(".")
        ):
            raise SentinelValidationError(
                "RESOURCE_GROUP_INVALID",
                transient=False,
            )
        return value

    @staticmethod
    def _validate_workspace_name(value: str) -> str:
        if not isinstance(value, str) or not _WORKSPACE_RE.fullmatch(value):
            raise SentinelValidationError(
                "WORKSPACE_NAME_INVALID",
                transient=False,
            )
        return value

    @staticmethod
    def _validate_timeout(value: float) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
            or value > 300
        ):
            raise SentinelValidationError("TIMEOUT_INVALID", transient=False)
        return float(value)

    @staticmethod
    def _validate_endpoint(value: str) -> str:
        try:
            parsed = urlsplit(value)
        except (TypeError, ValueError) as error:
            raise SentinelValidationError(
                "BASE_ENDPOINT_INVALID",
                transient=False,
            ) from None
        if (
            parsed.scheme.casefold() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise SentinelValidationError(
                "BASE_ENDPOINT_INVALID",
                transient=False,
            )
        return value.rstrip("/")

    def _read_incident_endpoint(
        self,
        method: str,
        incident_resource_name: UUID | str,
        suffix: str,
    ) -> dict[str, Any]:
        return self._send_json(method, self._incident_endpoint_url(incident_resource_name, suffix))

    def _incident_endpoint_url(
        self, incident_resource_name: UUID | str, suffix: str
    ) -> str:
        incident_name = self._validate_uuid(
            incident_resource_name, "INCIDENT_RESOURCE_NAME_INVALID"
        )
        path = (
            f"/subscriptions/{quote(self._subscription_id, safe='')}"
            f"/resourceGroups/{quote(self._resource_group, safe='')}"
            "/providers/Microsoft.OperationalInsights"
            f"/workspaces/{quote(self._workspace_name, safe='')}"
            "/providers/Microsoft.SecurityInsights"
            f"/incidents/{quote(incident_name, safe='')}{suffix}"
            f"?api-version={SENTINEL_API_VERSION}"
        )
        return f"{self._base_endpoint}{path}"

    def _send_json(
        self, method: str, url: str, *, request_body: bytes | None = None
    ) -> dict[str, Any]:
        try:
            access_token = self._credential.get_token(ARM_TOKEN_SCOPE)
            token = access_token.token
            if not isinstance(token, str) or not token:
                raise ValueError
        except Exception as error:
            raise SentinelAuthenticationError(
                "TOKEN_ACQUISITION_FAILED",
                transient=False,
            ) from None

        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        }
        body = request_body
        if method == "POST" and body is None:
            headers["Content-Type"] = "application/json"
            body = b"{}"
        elif body is not None:
            headers["Content-Type"] = "application/json"

        try:
            response = self._transport.send(
                method=method,
                url=url,
                headers=headers,
                body=body,
                connect_timeout=self._connect_timeout,
                read_timeout=self._read_timeout,
                max_response_bytes=self._max_response_bytes,
                allow_redirects=False,
            )
        except (TimeoutError, ConnectionError) as error:
            raise SentinelTransientError(
                "TRANSPORT_TRANSIENT_FAILURE",
                transient=True,
            ) from None
        except SentinelReadError:
            raise
        except Exception as error:
            raise SentinelResponseError(
                "TRANSPORT_FAILURE",
                transient=False,
            ) from None

        return self._decode_response(response)

    def _decode_response(self, response: TransportResponse) -> dict[str, Any]:
        status = response.status_code
        if 300 <= status <= 399:
            raise SentinelResponseError(
                "REDIRECT_REJECTED",
                transient=False,
                status_code=status,
            )
        if status == 401:
            raise SentinelAuthenticationError(
                "AUTHENTICATION_FAILED",
                transient=False,
                status_code=status,
            )
        if status == 403:
            raise SentinelAuthorizationError(
                "AUTHORIZATION_FAILED",
                transient=False,
                status_code=status,
            )
        if status == 404:
            raise SentinelNotFoundError(
                "INCIDENT_NOT_FOUND",
                transient=False,
                status_code=status,
            )
        if status in {408, 429} or 500 <= status <= 599:
            raise SentinelTransientError(
                "AZURE_TRANSIENT_FAILURE",
                transient=True,
                status_code=status,
            )
        if not 200 <= status <= 299:
            raise SentinelResponseError(
                "AZURE_RESPONSE_REJECTED",
                transient=False,
                status_code=status,
            )

        headers: Mapping[str, str] = response.headers
        content_type = next(
            (
                value
                for key, value in headers.items()
                if key.casefold() == "content-type"
            ),
            "",
        )
        if content_type.split(";", 1)[0].strip().casefold() != "application/json":
            raise SentinelResponseError("NON_JSON_RESPONSE", transient=False)

        content_length = next(
            (
                value
                for key, value in headers.items()
                if key.casefold() == "content-length"
            ),
            None,
        )
        if content_length is not None:
            try:
                if int(content_length) > self._max_response_bytes:
                    raise SentinelResponseError(
                        "RESPONSE_TOO_LARGE",
                        transient=False,
                    )
            except ValueError as error:
                raise SentinelResponseError(
                    "CONTENT_LENGTH_INVALID",
                    transient=False,
                ) from None
        if len(response.body) > self._max_response_bytes:
            raise SentinelResponseError("RESPONSE_TOO_LARGE", transient=False)

        try:
            decoded = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise SentinelResponseError("MALFORMED_JSON", transient=False) from None
        if not isinstance(decoded, dict):
            raise SentinelResponseError("JSON_OBJECT_REQUIRED", transient=False)
        return decoded
