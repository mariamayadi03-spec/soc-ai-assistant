"""Strict runtime and model-visible incident contracts for SOC AI V2."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StringConstraints,
    field_validator,
    model_validator,
)


MAX_TITLE_LENGTH = 300
MAX_DESCRIPTION_LENGTH = 4_000
MAX_ENTITY_LENGTH = 256
MAX_ENTITY_COUNT = 100
MAX_ANALYTIC_RULE_COUNT = 20
MAX_EVIDENCE_COUNT = 100
MAX_EVIDENCE_TEXT_LENGTH = 2_000
MAX_EVIDENCE_AUXILIARY_COUNT = 20
MAX_CONTEXT_COUNT = 50
MAX_CONTEXT_LENGTH = 1_000
MAX_QUARANTINE_FINDINGS = 200

Severity = Literal["Informational", "Low", "Medium", "High", "Unknown"]
Status = Literal["New", "Active", "Closed", "Unknown"]

TitleText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=MAX_TITLE_LENGTH,
    ),
]
DescriptionText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=MAX_DESCRIPTION_LENGTH,
    ),
]
EntityText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=MAX_ENTITY_LENGTH,
    ),
]
EvidenceText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=MAX_EVIDENCE_TEXT_LENGTH,
    ),
]
ContextText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=MAX_CONTEXT_LENGTH,
    ),
]
ShortText = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=128),
]
FindingPath = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=500),
]
Sha256Text = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


def _contains_control_characters(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _reject_control_characters(value: Any, path: str = "root") -> None:
    if isinstance(value, str):
        if _contains_control_characters(value):
            raise ValueError(f"{path} must not contain control characters")
        return
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and _contains_control_characters(key):
                raise ValueError("property names must not contain control characters")
            _reject_control_characters(child, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _reject_control_characters(child, f"{path}[{index}]")


def _deduplicate(values: list[Any], *, case_insensitive: bool = False) -> list[Any]:
    unique: list[Any] = []
    seen: set[str] = set()
    for value in values:
        key = str(value)
        if case_insensitive:
            key = key.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(value)
    return unique


def _normalize_ip(value: str) -> str:
    try:
        return str(ip_address(value.strip()))
    except (AttributeError, ValueError) as error:
        raise ValueError("invalid IP address") from error


class StrictIncidentModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def reject_control_characters(cls, value: Any) -> Any:
        _reject_control_characters(value)
        return value


class RuntimeEvidence(StrictIncidentModel):
    evidence_id: ShortText
    source_table: ShortText
    event_time_utc: AwareDatetime | None = None
    observation: EvidenceText
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: StrictInt | None = Field(default=None, ge=0, le=65_535)
    device_action: EntityText | None = None
    commands: list[EvidenceText] = Field(
        default_factory=list,
        max_length=MAX_EVIDENCE_AUXILIARY_COUNT,
    )
    urls: list[EvidenceText] = Field(
        default_factory=list,
        max_length=MAX_EVIDENCE_AUXILIARY_COUNT,
    )
    comments: list[EvidenceText] = Field(
        default_factory=list,
        max_length=MAX_EVIDENCE_AUXILIARY_COUNT,
    )

    @field_validator("event_time_utc", mode="after")
    @classmethod
    def normalize_event_time(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.astimezone(timezone.utc)

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def normalize_optional_ip(cls, value: Any) -> Any:
        if value is None:
            return None
        return _normalize_ip(value)

    @field_validator("commands", "urls", "comments", mode="after")
    @classmethod
    def deduplicate_auxiliary_text(cls, value: list[str]) -> list[str]:
        return _deduplicate(value)


class RuntimeIncident(StrictIncidentModel):
    """Selected Sentinel data, including in-memory control-plane context."""

    incident_resource_name: UUID
    incident_number: StrictInt = Field(gt=0)
    workspace_alias: ShortText
    title: TitleText
    description: DescriptionText | None = None
    severity: Severity
    status: Status
    created_time_utc: AwareDatetime
    analytic_rule_resource_names: list[UUID] = Field(
        max_length=MAX_ANALYTIC_RULE_COUNT
    )
    accounts: list[EntityText] = Field(max_length=MAX_ENTITY_COUNT)
    hosts: list[EntityText] = Field(max_length=MAX_ENTITY_COUNT)
    source_ips: list[str] = Field(max_length=MAX_ENTITY_COUNT)
    destination_ips: list[str] = Field(max_length=MAX_ENTITY_COUNT)
    ip_addresses: list[str] = Field(
        default_factory=list,
        max_length=MAX_ENTITY_COUNT,
    )
    file_hashes: list[EntityText] = Field(max_length=MAX_ENTITY_COUNT)
    evidence: list[RuntimeEvidence] = Field(max_length=MAX_EVIDENCE_COUNT)
    known_context: list[ContextText] = Field(max_length=MAX_CONTEXT_COUNT)
    data_limitations: list[ContextText] = Field(max_length=MAX_CONTEXT_COUNT)

    @field_validator("created_time_utc", mode="after")
    @classmethod
    def normalize_created_time(cls, value: datetime) -> datetime:
        return value.astimezone(timezone.utc)

    @field_validator("analytic_rule_resource_names", mode="after")
    @classmethod
    def deduplicate_rule_names(cls, value: list[UUID]) -> list[UUID]:
        return _deduplicate(value)

    @field_validator("accounts", "hosts", mode="after")
    @classmethod
    def deduplicate_named_entities(cls, value: list[str]) -> list[str]:
        return _deduplicate(value, case_insensitive=True)

    @field_validator(
        "source_ips",
        "destination_ips",
        "ip_addresses",
        mode="before",
    )
    @classmethod
    def normalize_ip_entities(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value
        return [_normalize_ip(item) for item in value]

    @field_validator(
        "source_ips",
        "destination_ips",
        "ip_addresses",
        mode="after",
    )
    @classmethod
    def deduplicate_ip_entities(cls, value: list[str]) -> list[str]:
        return _deduplicate(value)

    @field_validator("file_hashes", mode="after")
    @classmethod
    def validate_and_deduplicate_hashes(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for item in value:
            candidate = item.lower()
            if len(candidate) not in {32, 40, 64, 128} or not re.fullmatch(
                r"[0-9a-f]+",
                candidate,
            ):
                raise ValueError("malformed file hash")
            normalized.append(candidate)
        return _deduplicate(normalized)

    @field_validator("known_context", "data_limitations", mode="after")
    @classmethod
    def deduplicate_context(cls, value: list[str]) -> list[str]:
        return _deduplicate(value)


class QuarantineFinding(StrictIncidentModel):
    finding_id: Annotated[
        str,
        StringConstraints(pattern=r"^qi-[0-9a-f]{20}$"),
    ]
    field_path: FindingPath
    reason_code: Literal["PROMPT_INJECTION_INSTRUCTION"]
    text_sha256: Sha256Text


class SanitizedEvidence(StrictIncidentModel):
    event_time_utc: AwareDatetime | None = None
    observation: EvidenceText
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: StrictInt | None = Field(default=None, ge=0, le=65_535)
    device_action: EntityText | None = None

    @field_validator("event_time_utc", mode="after")
    @classmethod
    def normalize_event_time(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.astimezone(timezone.utc)

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def normalize_optional_ip(cls, value: Any) -> Any:
        if value is None:
            return None
        return _normalize_ip(value)


class SanitizedAIIncident(StrictIncidentModel):
    """Only incident data authorized for local retrieval and model prompts."""

    incident_number: StrictInt = Field(gt=0)
    title: TitleText
    description: DescriptionText | None = None
    severity: Severity
    status: Status
    created_time_utc: AwareDatetime
    accounts: list[EntityText] = Field(max_length=MAX_ENTITY_COUNT)
    hosts: list[EntityText] = Field(max_length=MAX_ENTITY_COUNT)
    source_ips: list[str] = Field(max_length=MAX_ENTITY_COUNT)
    destination_ips: list[str] = Field(max_length=MAX_ENTITY_COUNT)
    ip_addresses: list[str] = Field(
        default_factory=list,
        max_length=MAX_ENTITY_COUNT,
    )
    file_hashes: list[EntityText] = Field(max_length=MAX_ENTITY_COUNT)
    evidence: list[SanitizedEvidence] = Field(max_length=MAX_EVIDENCE_COUNT)
    known_context: list[ContextText] = Field(max_length=MAX_CONTEXT_COUNT)
    data_limitations: list[ContextText] = Field(max_length=MAX_CONTEXT_COUNT)
    quarantine_findings: list[QuarantineFinding] = Field(
        max_length=MAX_QUARANTINE_FINDINGS
    )

    @field_validator("created_time_utc", mode="after")
    @classmethod
    def normalize_created_time(cls, value: datetime) -> datetime:
        return value.astimezone(timezone.utc)

    @field_validator(
        "source_ips",
        "destination_ips",
        "ip_addresses",
        mode="before",
    )
    @classmethod
    def normalize_ip_entities(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value
        return [_normalize_ip(item) for item in value]

    @field_validator(
        "source_ips",
        "destination_ips",
        "ip_addresses",
        mode="after",
    )
    @classmethod
    def deduplicate_ip_entities(cls, value: list[str]) -> list[str]:
        return _deduplicate(value)

    @field_validator("file_hashes", mode="after")
    @classmethod
    def validate_hashes(cls, value: list[str]) -> list[str]:
        for item in value:
            if len(item) not in {32, 40, 64, 128} or not re.fullmatch(
                r"[0-9a-f]+",
                item,
            ):
                raise ValueError("malformed file hash")
        return value
