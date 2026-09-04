from pathlib import Path

import pytest

from soc_ai.config import (
    ConfigurationError,
    load_config,
    load_ollama_config,
    load_sentinel_writeback_config,
    load_worker_config,
    load_worker_operational_config,
)


def test_sentinel_writeback_defaults_disabled() -> None:
    config = load_sentinel_writeback_config({})
    assert config.enabled is False
    assert config.mode == "disabled"
    assert config.comment_marker == "SOC-AI-TRIAGE-V2"


@pytest.mark.parametrize("mode", ["dry-run", "publish"])
def test_enabled_sentinel_writeback_modes_are_explicit(mode) -> None:
    config = load_sentinel_writeback_config(
        {
            "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
            "SOC_AI_SENTINEL_WRITEBACK_MODE": mode,
        }
    )
    assert config.enabled is True
    assert config.mode == mode


@pytest.mark.parametrize(
    "values",
    [
        {"SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true"},
        {"SOC_AI_SENTINEL_WRITEBACK_MODE": "publish"},
        {
            "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "false",
            "SOC_AI_SENTINEL_WRITEBACK_MODE": "dry-run",
        },
        {"SOC_AI_ENABLE_SENTINEL_WRITEBACK": "sometimes"},
        {"SOC_AI_SENTINEL_WRITEBACK_MODE": "automatic"},
    ],
)
def test_contradictory_or_invalid_writeback_configuration_fails_closed(values) -> None:
    with pytest.raises(ConfigurationError):
        load_sentinel_writeback_config(values)


def synthetic_environment() -> dict[str, str]:
    return {
        "SOC_AI_SUBSCRIPTION_ID": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "SOC_AI_WORKSPACE_ALIAS": "synthetic-workspace",
        "SOC_AI_RESOURCE_GROUP": "synthetic-resource-group",
        "SOC_AI_WORKSPACE_NAME": "synthetic-sentinel-workspace",
        "SOC_AI_SERVICE_BUS_NAMESPACE": "synthetic-service-bus",
        "SOC_AI_QUEUE_NAME": "synthetic-ai-triage",
        "SOC_AI_APPROVED_RULE_ID": "11111111-2222-4333-8444-555555555555",
        "SOC_AI_CHAT_MODEL": "synthetic-chat-model",
        "SOC_AI_EMBEDDING_MODEL": "synthetic-embedding-model",
        "SOC_AI_OUTPUT_DIRECTORY": "runtime-test-output",
    }


def test_missing_configuration_variable_names_only_variable() -> None:
    environment = synthetic_environment()
    environment.pop("SOC_AI_QUEUE_NAME")

    with pytest.raises(ConfigurationError) as error:
        load_config(environment)

    assert str(error.value) == "Missing configuration variable: SOC_AI_QUEUE_NAME"


def test_empty_configuration_value_is_rejected_safely() -> None:
    environment = synthetic_environment()
    environment["SOC_AI_QUEUE_NAME"] = "   "

    with pytest.raises(ConfigurationError) as error:
        load_config(environment)

    assert str(error.value) == "Invalid configuration variable: SOC_AI_QUEUE_NAME"


@pytest.mark.parametrize("placeholder", ["CHANGE_ME", "<VALUE>"])
def test_placeholder_configuration_value_is_rejected(placeholder: str) -> None:
    environment = synthetic_environment()
    environment["SOC_AI_QUEUE_NAME"] = placeholder

    with pytest.raises(ConfigurationError) as error:
        load_config(environment)

    assert str(error.value) == "Invalid configuration variable: SOC_AI_QUEUE_NAME"


def test_successful_configuration_loading_uses_synthetic_values() -> None:
    config = load_config(synthetic_environment())

    assert str(config.subscription_id) == "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    assert config.workspace_alias == "synthetic-workspace"
    assert config.resource_group == "synthetic-resource-group"
    assert config.workspace_name == "synthetic-sentinel-workspace"
    assert config.service_bus_namespace == "synthetic-service-bus"
    assert config.queue_name == "synthetic-ai-triage"
    assert str(config.approved_rule_id) == "11111111-2222-4333-8444-555555555555"
    assert config.chat_model == "synthetic-chat-model"
    assert config.embedding_model == "synthetic-embedding-model"
    assert config.output_directory == Path("runtime-test-output")


def test_configuration_representation_does_not_disclose_values() -> None:
    config = load_config(synthetic_environment())

    representation = repr(config)
    assert representation == "AutomationConfig()"
    assert "synthetic" not in representation


@pytest.mark.parametrize(
    "variable_name",
    ["SOC_AI_SUBSCRIPTION_ID", "SOC_AI_APPROVED_RULE_ID"],
)
def test_uuid_configuration_is_validated_safely(variable_name: str) -> None:
    environment = synthetic_environment()
    environment[variable_name] = "/subscriptions/not-allowed"

    with pytest.raises(ConfigurationError) as error:
        load_config(environment)

    assert str(error.value) == f"Invalid configuration variable: {variable_name}"
    assert "/subscriptions/" not in str(error.value)


def test_ollama_timeout_defaults_to_180_seconds() -> None:
    assert load_ollama_config({}).ollama_timeout_seconds == 180


def test_configured_ollama_timeout_is_accepted() -> None:
    assert load_ollama_config(
        {"SOC_AI_OLLAMA_TIMEOUT_SECONDS": "240"}
    ).ollama_timeout_seconds == 240


@pytest.mark.parametrize("value", ["29", "601", "180.0", "abc", "", "   ", "-30"])
def test_invalid_ollama_timeout_is_rejected_safely(value: str) -> None:
    with pytest.raises(ConfigurationError) as captured:
        load_ollama_config({"SOC_AI_OLLAMA_TIMEOUT_SECONDS": value})
    assert str(captured.value) == (
        "Invalid configuration variable: SOC_AI_OLLAMA_TIMEOUT_SECONDS"
    )
    if value.strip():
        assert value.strip() not in str(captured.value)


def test_worker_configuration_uses_safe_defaults(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    config = load_worker_config({}, repository_root=tmp_path)
    assert config.idempotency_db_path == (
        tmp_path / ".runtime" / "worker" / "idempotency.sqlite3"
    ).resolve()
    assert config.receipt_directory == (
        tmp_path / ".runtime" / "worker" / "receipts"
    ).resolve()
    assert config.max_processing_attempts == 3
    assert repr(config) == "WorkerConfig(max_processing_attempts=3)"


@pytest.mark.parametrize("value", ["0", "11", "1.5", "bad", "", "   ", "-1"])
def test_invalid_worker_attempt_limit_is_rejected_safely(
    value: str, tmp_path: Path
) -> None:
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    with pytest.raises(ConfigurationError) as captured:
        load_worker_config(
            {"SOC_AI_MAX_PROCESSING_ATTEMPTS": value}, repository_root=tmp_path
        )
    assert str(captured.value) == (
        "Invalid configuration variable: SOC_AI_MAX_PROCESSING_ATTEMPTS"
    )


def test_worker_configuration_accepts_local_database_and_attempt_limit(
    tmp_path: Path,
) -> None:
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    config = load_worker_config(
        {
            "SOC_AI_IDEMPOTENCY_DB_PATH": ".runtime/test/worker.sqlite3",
            "SOC_AI_WORKER_RECEIPT_DIRECTORY": ".runtime/test/receipts",
            "SOC_AI_MAX_PROCESSING_ATTEMPTS": "7",
        },
        repository_root=tmp_path,
    )
    assert config.max_processing_attempts == 7
    assert config.idempotency_db_path == (
        tmp_path / ".runtime" / "test" / "worker.sqlite3"
    ).resolve()
    assert config.receipt_directory == (
        tmp_path / ".runtime" / "test" / "receipts"
    ).resolve()


def test_worker_database_must_be_in_ignored_repository_storage(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    with pytest.raises(ConfigurationError) as captured:
        load_worker_config(
            {"SOC_AI_IDEMPOTENCY_DB_PATH": "tracked/worker.sqlite3"},
            repository_root=tmp_path,
        )
    assert str(captured.value) == (
        "Invalid configuration variable: SOC_AI_IDEMPOTENCY_DB_PATH"
    )


def test_continuous_worker_configuration_uses_bounded_defaults() -> None:
    config = load_worker_operational_config({})
    assert config.poll_seconds == 20
    assert config.empty_queue_delay_seconds == 5
    assert config.retry_initial_seconds == 2
    assert config.retry_max_seconds == 30


def test_continuous_worker_configuration_accepts_explicit_values() -> None:
    config = load_worker_operational_config(
        {
            "SOC_AI_WORKER_POLL_SECONDS": "45",
            "SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS": "8",
            "SOC_AI_WORKER_RETRY_INITIAL_SECONDS": "3",
            "SOC_AI_WORKER_RETRY_MAX_SECONDS": "24",
        }
    )
    assert config.model_dump() == {
        "poll_seconds": 45,
        "empty_queue_delay_seconds": 8,
        "retry_initial_seconds": 3,
        "retry_max_seconds": 24,
    }


@pytest.mark.parametrize(
    ("variable_name", "value"),
    [
        ("SOC_AI_WORKER_POLL_SECONDS", "0"),
        ("SOC_AI_WORKER_POLL_SECONDS", "301"),
        ("SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS", "0"),
        ("SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS", "301"),
        ("SOC_AI_WORKER_RETRY_INITIAL_SECONDS", "0"),
        ("SOC_AI_WORKER_RETRY_INITIAL_SECONDS", "301"),
        ("SOC_AI_WORKER_RETRY_MAX_SECONDS", "0"),
        ("SOC_AI_WORKER_RETRY_MAX_SECONDS", "601"),
        ("SOC_AI_WORKER_POLL_SECONDS", "1.5"),
        ("SOC_AI_WORKER_RETRY_MAX_SECONDS", "bad"),
    ],
)
def test_invalid_continuous_worker_configuration_fails_closed(
    variable_name: str, value: str
) -> None:
    with pytest.raises(ConfigurationError) as captured:
        load_worker_operational_config({variable_name: value})
    assert str(captured.value) == f"Invalid configuration variable: {variable_name}"


def test_retry_initial_cannot_exceed_retry_maximum() -> None:
    with pytest.raises(ConfigurationError) as captured:
        load_worker_operational_config(
            {
                "SOC_AI_WORKER_RETRY_INITIAL_SECONDS": "31",
                "SOC_AI_WORKER_RETRY_MAX_SECONDS": "30",
            }
        )
    assert str(captured.value) == (
        "Invalid configuration variable: SOC_AI_WORKER_RETRY_MAX_SECONDS"
    )
