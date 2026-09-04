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
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError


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
_OLLAMA_MODEL_NAME = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}(?::[A-Za-z0-9][A-Za-z0-9._-]{0,127})?$"
)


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


class LiveAIDryRunConfig(SentinelReadConfig):
    """Environment-backed settings for the explicit live AI dry run."""

    chat_model: str = Field(repr=False)
    embedding_model: str = Field(repr=False)
    ollama_endpoint: str = Field(repr=False)
    ollama_timeout_seconds: int = Field(ge=30, le=600)
    knowledge_base_directory: Path = Field(repr=False)
    runtime_directory: Path = Field(repr=False)


class OllamaConfig(BaseModel):
    """Local model settings that require no Azure configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chat_model: str = Field(repr=False)
    embedding_model: str = Field(repr=False)
    ollama_endpoint: str = Field(repr=False)
    ollama_timeout_seconds: int = Field(ge=30, le=600)


class WorkerConfig(BaseModel):
    """Local, non-secret settings for the transport-independent worker core."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    idempotency_db_path: Path = Field(repr=False)
    receipt_directory: Path = Field(repr=False)
    max_processing_attempts: int = Field(ge=1, le=10)


class WorkerOperationalConfig(BaseModel):
    """Bounded timing policy for the continuous worker loop."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    poll_seconds: int = Field(ge=1, le=300)
    empty_queue_delay_seconds: int = Field(ge=1, le=300)
    retry_initial_seconds: int = Field(ge=1, le=300)
    retry_max_seconds: int = Field(ge=1, le=600)


class ServiceBusConfig(BaseModel):
    """Non-secret Azure Service Bus receiver settings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    namespace: str = Field(repr=False)
    queue_name: str = Field(repr=False)
    auth_mode: Literal["azure-cli", "managed-identity"] = Field(repr=False)
    max_wait_seconds: int = Field(ge=1, le=300)
    max_delivery_attempts: int = Field(ge=1, le=10)
    lock_renewal_seconds: int = Field(ge=60, le=900)
    max_message_bytes: int = Field(ge=1024, le=262144)


class SentinelWritebackConfig(BaseModel):
    """Fail-closed advisory comment write-back policy."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool
    mode: Literal["disabled", "dry-run", "publish"]
    comment_marker: str = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[A-Z0-9][A-Z0-9-]{0,63}$",
        repr=False,
    )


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


def _read_optional_value(
    source: Mapping[str, str], variable_name: str, default: str
) -> str:
    if variable_name not in source:
        return default
    return _read_required_value(source, variable_name)


def _repository_path(
    root: Path,
    value: str,
    variable_name: str,
    *,
    require_ignored: bool = False,
) -> Path:
    try:
        repository = root.resolve(strict=True)
        candidate = Path(value)
        resolved = (candidate if candidate.is_absolute() else repository / candidate).resolve()
        relative = resolved.relative_to(repository)
    except (OSError, ValueError):
        raise ConfigurationError(
            f"Invalid configuration variable: {variable_name}"
        ) from None
    if not relative.parts or any(
        part.casefold() in {".git", ".venv"} for part in relative.parts
    ):
        raise ConfigurationError(
            f"Invalid configuration variable: {variable_name}"
        )
    if require_ignored:
        try:
            ignored_roots = {
                line.strip().rstrip("/")
                for line in (repository / ".gitignore").read_text(
                    encoding="utf-8"
                ).splitlines()
                if line.strip().endswith("/")
                and not line.lstrip().startswith(("#", "!"))
                and "*" not in line
            }
        except OSError:
            raise ConfigurationError(
                f"Invalid configuration variable: {variable_name}"
            ) from None
        if relative.parts[0] not in ignored_roots:
            raise ConfigurationError(
                f"Invalid configuration variable: {variable_name}"
            )
    return resolved


def load_ollama_config(
    environ: Mapping[str, str] | None = None,
) -> OllamaConfig:
    """Load only loopback Ollama settings, with secure local defaults."""

    source = os.environ if environ is None else environ
    chat_model = _read_optional_value(source, "SOC_AI_CHAT_MODEL", "phi4-mini")
    embedding_model = _read_optional_value(
        source, "SOC_AI_EMBEDDING_MODEL", "embeddinggemma"
    )
    for value, variable_name in (
        (chat_model, "SOC_AI_CHAT_MODEL"),
        (embedding_model, "SOC_AI_EMBEDDING_MODEL"),
    ):
        if not _OLLAMA_MODEL_NAME.fullmatch(value):
            raise ConfigurationError(
                f"Invalid configuration variable: {variable_name}"
            )
    endpoint = _read_optional_value(
        source, "SOC_AI_OLLAMA_ENDPOINT", "http://127.0.0.1:11434"
    )
    timeout_value = _read_optional_value(
        source, "SOC_AI_OLLAMA_TIMEOUT_SECONDS", "180"
    )
    if not re.fullmatch(r"[0-9]+", timeout_value):
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_OLLAMA_TIMEOUT_SECONDS"
        )
    timeout_seconds = int(timeout_value)
    if not 30 <= timeout_seconds <= 600:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_OLLAMA_TIMEOUT_SECONDS"
        )
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_OLLAMA_ENDPOINT"
        )
    return OllamaConfig(
        chat_model=chat_model,
        embedding_model=embedding_model,
        ollama_endpoint=endpoint.rstrip("/"),
        ollama_timeout_seconds=timeout_seconds,
    )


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


def load_live_ai_dry_run_config(
    environ: Mapping[str, str] | None = None,
    *,
    repository_root: Path | None = None,
) -> LiveAIDryRunConfig:
    """Load live dry-run settings without reading a dotenv file.

    Model, endpoint, knowledge-base, and runtime locations have secure local
    defaults. Both configured directories must resolve inside the repository.
    """

    source = os.environ if environ is None else environ
    read_config = load_sentinel_read_config(source)
    root = (
        Path(__file__).resolve().parents[2]
        if repository_root is None
        else repository_root
    )
    ollama = load_ollama_config(source)
    knowledge = _repository_path(
        root,
        _read_optional_value(
            source, "SOC_AI_KNOWLEDGE_BASE", "knowledge_base"
        ),
        "SOC_AI_KNOWLEDGE_BASE",
    )
    runtime = _repository_path(
        root,
        _read_optional_value(source, "SOC_AI_RUNTIME_DIRECTORY", ".runtime"),
        "SOC_AI_RUNTIME_DIRECTORY",
        require_ignored=True,
    )
    return LiveAIDryRunConfig(
        **read_config.model_dump(),
        chat_model=ollama.chat_model,
        embedding_model=ollama.embedding_model,
        ollama_endpoint=ollama.ollama_endpoint,
        ollama_timeout_seconds=ollama.ollama_timeout_seconds,
        knowledge_base_directory=knowledge,
        runtime_directory=runtime,
    )


def load_worker_config(
    environ: Mapping[str, str] | None = None,
    *,
    repository_root: Path | None = None,
) -> WorkerConfig:
    """Load local worker state settings without reading a dotenv file."""

    source = os.environ if environ is None else environ
    root = (
        Path(__file__).resolve().parents[2]
        if repository_root is None
        else repository_root
    )
    database_path = _repository_path(
        root,
        _read_optional_value(
            source,
            "SOC_AI_IDEMPOTENCY_DB_PATH",
            ".runtime/worker/idempotency.sqlite3",
        ),
        "SOC_AI_IDEMPOTENCY_DB_PATH",
        require_ignored=True,
    )
    if database_path.suffix.casefold() != ".sqlite3":
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_IDEMPOTENCY_DB_PATH"
        )

    receipt_directory = _repository_path(
        root,
        _read_optional_value(
            source,
            "SOC_AI_WORKER_RECEIPT_DIRECTORY",
            str(database_path.parent / "receipts"),
        ),
        "SOC_AI_WORKER_RECEIPT_DIRECTORY",
        require_ignored=True,
    )

    attempts_value = _read_optional_value(
        source, "SOC_AI_MAX_PROCESSING_ATTEMPTS", "3"
    )
    if not re.fullmatch(r"[0-9]+", attempts_value):
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_MAX_PROCESSING_ATTEMPTS"
        )
    attempts = int(attempts_value)
    if not 1 <= attempts <= 10:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_MAX_PROCESSING_ATTEMPTS"
        )
    return WorkerConfig(
        idempotency_db_path=database_path,
        receipt_directory=receipt_directory,
        max_processing_attempts=attempts,
    )


_SERVICE_BUS_NAMESPACE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"servicebus\.windows\.net$",
    re.IGNORECASE,
)
_SERVICE_BUS_QUEUE_NAME = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._/-]{0,258}[A-Za-z0-9])?$"
)


def _read_bounded_integer(
    source: Mapping[str, str],
    variable_name: str,
    default: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = _read_optional_value(source, variable_name, default)
    if not re.fullmatch(r"[0-9]+", value):
        raise ConfigurationError(f"Invalid configuration variable: {variable_name}")
    parsed = int(value)
    if not minimum <= parsed <= maximum:
        raise ConfigurationError(f"Invalid configuration variable: {variable_name}")
    return parsed


def load_service_bus_config(
    environ: Mapping[str, str] | None = None,
) -> ServiceBusConfig:
    """Load Service Bus routing and receiver policy without any credential."""

    source = os.environ if environ is None else environ
    namespace = _read_required_value(source, "SOC_AI_SERVICE_BUS_NAMESPACE")
    if "://" in namespace or not _SERVICE_BUS_NAMESPACE.fullmatch(namespace):
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_SERVICE_BUS_NAMESPACE"
        )
    queue_name = _read_optional_value(
        source, "SOC_AI_SERVICE_BUS_QUEUE", "soc-ai-triage"
    )
    if (
        not _SERVICE_BUS_QUEUE_NAME.fullmatch(queue_name)
        or "//" in queue_name
        or ".." in queue_name
    ):
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_SERVICE_BUS_QUEUE"
        )
    auth_mode = _read_optional_value(
        source, "SOC_AI_SERVICE_BUS_AUTH", "azure-cli"
    )
    if auth_mode not in {"azure-cli", "managed-identity"}:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_SERVICE_BUS_AUTH"
        )
    return ServiceBusConfig(
        namespace=namespace.casefold(),
        queue_name=queue_name,
        auth_mode=auth_mode,
        max_wait_seconds=_read_bounded_integer(
            source,
            "SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS",
            "20",
            minimum=1,
            maximum=300,
        ),
        max_delivery_attempts=_read_bounded_integer(
            source,
            "SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS",
            "3",
            minimum=1,
            maximum=10,
        ),
        lock_renewal_seconds=_read_bounded_integer(
            source,
            "SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS",
            "300",
            minimum=60,
            maximum=900,
        ),
        max_message_bytes=_read_bounded_integer(
            source,
            "SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES",
            "65536",
            minimum=1024,
            maximum=262144,
        ),
    )


def load_worker_operational_config(
    environ: Mapping[str, str] | None = None,
) -> WorkerOperationalConfig:
    """Load bounded continuous-loop settings without side effects."""

    source = os.environ if environ is None else environ
    retry_initial = _read_bounded_integer(
        source,
        "SOC_AI_WORKER_RETRY_INITIAL_SECONDS",
        "2",
        minimum=1,
        maximum=300,
    )
    retry_max = _read_bounded_integer(
        source,
        "SOC_AI_WORKER_RETRY_MAX_SECONDS",
        "30",
        minimum=1,
        maximum=600,
    )
    if retry_initial > retry_max:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_WORKER_RETRY_MAX_SECONDS"
        )
    return WorkerOperationalConfig(
        poll_seconds=_read_bounded_integer(
            source,
            "SOC_AI_WORKER_POLL_SECONDS",
            "20",
            minimum=1,
            maximum=300,
        ),
        empty_queue_delay_seconds=_read_bounded_integer(
            source,
            "SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS",
            "5",
            minimum=1,
            maximum=300,
        ),
        retry_initial_seconds=retry_initial,
        retry_max_seconds=retry_max,
    )


def load_sentinel_writeback_config(
    environ: Mapping[str, str] | None = None,
) -> SentinelWritebackConfig:
    """Load advisory write-back settings without reading a dotenv file."""

    source = os.environ if environ is None else environ
    enabled_text = _read_optional_value(
        source, "SOC_AI_ENABLE_SENTINEL_WRITEBACK", "false"
    ).casefold()
    if enabled_text not in {"true", "false"}:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_ENABLE_SENTINEL_WRITEBACK"
        )
    enabled = enabled_text == "true"
    mode = _read_optional_value(
        source, "SOC_AI_SENTINEL_WRITEBACK_MODE", "disabled"
    ).casefold()
    if mode not in {"disabled", "dry-run", "publish"}:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_SENTINEL_WRITEBACK_MODE"
        )
    if enabled != (mode != "disabled"):
        raise ConfigurationError("Contradictory Sentinel write-back configuration")
    marker = _read_optional_value(
        source, "SOC_AI_SENTINEL_COMMENT_MARKER", "SOC-AI-TRIAGE-V2"
    )
    try:
        return SentinelWritebackConfig(
            enabled=enabled,
            mode=mode,
            comment_marker=marker,
        )
    except ValidationError:
        raise ConfigurationError(
            "Invalid configuration variable: SOC_AI_SENTINEL_COMMENT_MARKER"
        ) from None
