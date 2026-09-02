"""Environment-only configuration for automated SOC AI triage.

This module never reads or creates a ``.env`` file and never prints loaded
values. Error messages identify only the affected environment variable.
"""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


ENVIRONMENT_FIELDS = (
    ("subscription_id", "SOC_AI_SUBSCRIPTION_ID"),
    ("workspace_alias", "SOC_AI_WORKSPACE_ALIAS"),
    ("resource_group", "SOC_AI_RESOURCE_GROUP"),
    ("workspace_name", "SOC_AI_WORKSPACE_NAME"),
    ("service_bus_namespace", "SOC_AI_SERVICE_BUS_NAMESPACE"),
    ("queue_name", "SOC_AI_QUEUE_NAME"),
    ("approved_rule_id", "SOC_AI_APPROVED_RULE_ID"),
    ("chat_model", "SOC_AI_CHAT_MODEL"),
    ("embedding_model", "SOC_AI_EMBEDDING_MODEL"),
    ("output_directory", "SOC_AI_OUTPUT_DIRECTORY"),
)

SENTINEL_READ_ENVIRONMENT_FIELDS = (
    ("subscription_id", "SOC_AI_SUBSCRIPTION_ID"),
    ("resource_group", "SOC_AI_RESOURCE_GROUP"),
    ("workspace_name", "SOC_AI_WORKSPACE_NAME"),
    ("workspace_alias", "SOC_AI_WORKSPACE_ALIAS"),
    ("approved_rule_id", "SOC_AI_APPROVED_RULE_ID"),
)

_PLACEHOLDER_WORDS = {
    "CHANGE_ME",
    "CHANGEME",
    "REPLACE_ME",
    "REPLACEME",
    "TODO",
}
_ANGLE_PLACEHOLDER = re.compile(r"^<[^<>]+>$")


class ConfigurationError(RuntimeError):
    """Raised when required environment configuration is unsafe or absent."""


class AutomationConfig(BaseModel):
    """Validated automation settings with values excluded from representations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subscription_id: UUID = Field(repr=False)
    workspace_alias: str = Field(repr=False)
    resource_group: str = Field(repr=False)
    workspace_name: str = Field(repr=False)
    service_bus_namespace: str = Field(repr=False)
    queue_name: str = Field(repr=False)
    approved_rule_id: UUID = Field(repr=False)
    chat_model: str = Field(repr=False)
    embedding_model: str = Field(repr=False)
    output_directory: Path = Field(repr=False)


class SentinelReadConfig(BaseModel):
    """The minimal configuration needed for read-only Sentinel retrieval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subscription_id: UUID = Field(repr=False)
    resource_group: str = Field(repr=False)
    workspace_name: str = Field(repr=False)
    workspace_alias: str = Field(repr=False)
    approved_rule_id: UUID = Field(repr=False)


def _contains_control_characters(value: str) -> bool:
    return any(unicodedata.category(character) == "Cc" for character in value)


def _is_placeholder(value: str) -> bool:
    normalized = value.casefold().upper()
    return normalized in _PLACEHOLDER_WORDS or bool(_ANGLE_PLACEHOLDER.fullmatch(value))


def _read_required_value(source: Mapping[str, str], variable_name: str) -> str:
    raw_value = source.get(variable_name)
    if raw_value is None:
        raise ConfigurationError(f"Missing configuration variable: {variable_name}")

    value = raw_value.strip()
    if not value:
        raise ConfigurationError(f"Invalid configuration variable: {variable_name}")
    if _is_placeholder(value) or _contains_control_characters(value):
        raise ConfigurationError(f"Invalid configuration variable: {variable_name}")
    return value


def load_config(environ: Mapping[str, str] | None = None) -> AutomationConfig:
    """Load configuration exclusively from the supplied mapping or process env."""

    source = os.environ if environ is None else environ
    values = {
        field_name: _read_required_value(source, variable_name)
        for field_name, variable_name in ENVIRONMENT_FIELDS
    }
    for field_name, variable_name in (
        ("subscription_id", "SOC_AI_SUBSCRIPTION_ID"),
        ("approved_rule_id", "SOC_AI_APPROVED_RULE_ID"),
    ):
        try:
            values[field_name] = str(UUID(values[field_name]))
        except (TypeError, ValueError, AttributeError) as error:
            raise ConfigurationError(
                f"Invalid configuration variable: {variable_name}"
            ) from None

    return AutomationConfig.model_validate(values)


def load_sentinel_read_config(
    environ: Mapping[str, str] | None = None,
) -> SentinelReadConfig:
    """Load only the settings required by the development read smoke test."""

    source = os.environ if environ is None else environ
    values = {
        field_name: _read_required_value(source, variable_name)
        for field_name, variable_name in SENTINEL_READ_ENVIRONMENT_FIELDS
    }
    for field_name, variable_name in (
        ("subscription_id", "SOC_AI_SUBSCRIPTION_ID"),
        ("approved_rule_id", "SOC_AI_APPROVED_RULE_ID"),
    ):
        try:
            values[field_name] = str(UUID(values[field_name]))
        except (TypeError, ValueError, AttributeError):
            raise ConfigurationError(
                f"Invalid configuration variable: {variable_name}"
            ) from None
    return SentinelReadConfig.model_validate(values)
