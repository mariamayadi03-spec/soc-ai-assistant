"""Narrow transport and result types for read-only Sentinel retrieval."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from .incident_models import RuntimeIncident
from .sanitizer import SanitizationResult


ARM_TOKEN_SCOPE = "https://management.azure.com/.default"


class AccessTokenLike(Protocol):
    token: str


class TokenCredentialLike(Protocol):
    def get_token(self, *scopes: str) -> AccessTokenLike: ...


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes


class HttpTransport(Protocol):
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
    ) -> TransportResponse: ...


class SentinelReadError(RuntimeError):
    """Sanitized failure from the narrow read client."""

    def __init__(
        self,
        reason_code: str,
        *,
        transient: bool,
        status_code: int | None = None,
    ) -> None:
        self.reason_code = reason_code
        self.transient = transient
        self.status_code = status_code
        super().__init__(f"Sentinel read failed: {reason_code}")


class SentinelValidationError(SentinelReadError):
    pass


class SentinelAuthenticationError(SentinelReadError):
    pass


class SentinelAuthorizationError(SentinelReadError):
    pass


class SentinelNotFoundError(SentinelReadError):
    pass


class SentinelTransientError(SentinelReadError):
    pass


class SentinelResponseError(SentinelReadError):
    pass


AuthorizationReason = Literal[
    "AUTHORIZED",
    "DISPATCH_INVALID",
    "INCIDENT_RESPONSE_MALFORMED",
    "INCIDENT_RESOURCE_NAME_MISMATCH",
    "INCIDENT_NUMBER_MISMATCH",
    "RELATED_ANALYTIC_RULE_IDS_MISSING",
    "RELATED_ANALYTIC_RULE_IDS_EMPTY",
    "RELATED_ANALYTIC_RULE_ID_INVALID",
    "APPROVED_RULE_NOT_PRESENT",
]


class AnalyticsRuleAuthorizationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    authorized: bool
    reason_code: AuthorizationReason
    matched_rule_name: str | None = Field(default=None, max_length=128)


class AdapterFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    field_path: str = Field(min_length=1, max_length=500)
    reason_code: Literal["INVALID_IP_ENTITY_EXCLUDED"]
    value_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class AuthorizedIncidentResult(BaseModel):
    """Separates authorization control data from model-visible incident data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authorization: AnalyticsRuleAuthorizationResult
    runtime_incident: RuntimeIncident | None = None
    sanitization_result: SanitizationResult | None = None
    adapter_findings: list[AdapterFinding] = Field(default_factory=list)
    comment_count: int = Field(default=0, ge=0)
