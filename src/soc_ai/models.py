"""Strict data contracts for the automated SOC AI triage pipeline.

Dispatch messages contain routing and correlation information only. They are
never authoritative security evidence. A future worker must retrieve the
incident and related alerts directly from Sentinel before making a decision.

Timezone-aware non-UTC timestamps are accepted and normalized to UTC. Naive
timestamps are rejected.
"""

from __future__ import annotations

import hashlib
import unicodedata
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    field_validator,
    model_validator,
)


SCHEMA_VERSION = "2.0"
EVENT_TYPE = "sentinel.incident.created"
SOURCE_PLAYBOOK = "PB-03-Enrich-Threat-Intelligence"
IDEMPOTENCY_EFFECT = "advisory-v2"


def _contains_control_characters(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _validate_plain_string(value: str, field_name: str) -> str:
    if _contains_control_characters(value):
        raise ValueError(f"{field_name} must not contain control characters")
    return value


def calculate_idempotency_key(
    workspace_alias: str,
    incident_resource_name: UUID | str,
) -> str:
    """Return the stable advisory-v2 key for one workspace and incident.

    The preimage is deliberately limited to the normalized workspace alias,
    canonical incident UUID, and fixed effect name. It never includes an Azure
    subscription or tenant ID, credential, token, secret, or incident title.
    """

    if not isinstance(workspace_alias, str):
        raise TypeError("workspace_alias must be a string")

    normalized_alias = workspace_alias.strip().casefold()
    if not normalized_alias:
        raise ValueError("workspace_alias must not be empty")
    _validate_plain_string(normalized_alias, "workspace_alias")

    try:
        canonical_incident_name = str(UUID(str(incident_resource_name)))
    except (TypeError, ValueError, AttributeError) as error:
        raise ValueError("incident_resource_name must be a UUID") from error

    preimage = (
        f"{normalized_alias}\n"
        f"{canonical_incident_name}\n"
        f"{IDEMPOTENCY_EFFECT}"
    ).encode("utf-8")
    return hashlib.sha256(preimage).hexdigest()


class DispatchMessage(BaseModel):
    """Minimal, non-authoritative Service Bus dispatch notification."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["2.0"]
    event_type: Literal["sentinel.incident.created"]
    source_playbook: Literal["PB-03-Enrich-Threat-Intelligence"]
    incident_resource_name: UUID
    incident_number: StrictInt = Field(gt=0)
    enqueued_at_utc: AwareDatetime
    correlation_id: UUID
    idempotency_key: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="before")
    @classmethod
    def reject_control_characters(cls, value: Any) -> Any:
        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str):
                    _validate_plain_string(key, "property name")
                if isinstance(child, str):
                    _validate_plain_string(child, str(key))
        return value

    @field_validator("enqueued_at_utc", mode="after")
    @classmethod
    def normalize_timestamp_to_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("enqueued_at_utc must contain a timezone")
        return value.astimezone(timezone.utc)
