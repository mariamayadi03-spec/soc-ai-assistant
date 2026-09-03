import re
from pathlib import Path
from types import SimpleNamespace

import pytest

import run_service_bus_worker
from soc_ai.config import WorkerOperationalConfig
from soc_ai.message_processor import (
    IdempotencyStore,
    ProcessingState,
    ProcessorDependencies,
    TriageExecutionResult,
    WorkerReceiptWriter,
    process_dispatch_message,
)
from soc_ai.service_bus_adapter import ServiceBusAdapterError


FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"


def operational(**updates) -> WorkerOperationalConfig:
    values = {
        "poll_seconds": 20,
        "empty_queue_delay_seconds": 5,
        "retry_initial_seconds": 2,
        "retry_max_seconds": 30,
    }
    values.update(updates)
    return WorkerOperationalConfig(**values)


def successful_receipt(reason="PASSED"):
    return SimpleNamespace(
        processor_state=ProcessingState.SUCCEEDED,
        processor_reason_code=reason,
        settlement_succeeded=True,
    )


def test_once_and_continuous_are_mutually_exclusive(capsys) -> None:
    result = run_service_bus_worker.main(
        ["--once", "--continuous", "--dry-run", "--live-service-bus"],
        environ={},
    )
    assert result == 2
    assert capsys.readouterr().out.strip() == "[FAIL] INCOMPATIBLE_EXECUTION_MODES"


def test_continuous_mode_cannot_use_offline_test_mode(capsys) -> None:
    result = run_service_bus_worker.main(
        ["--continuous", "--dry-run", "--test-mode"], environ={}
    )
    assert result == 2
    assert capsys.readouterr().out.strip() == "[FAIL] INCOMPATIBLE_EXECUTION_MODES"


def test_empty_queue_then_message_continues_without_real_waiting() -> None:
    outcomes = iter([None, successful_receipt()])
    delays = []
    output = []

    result = run_service_bus_worker.run_continuous_worker(
        lambda: next(outcomes),
        operational_config=operational(),
        sleep=delays.append,
        output=output.append,
        max_cycles=2,
    )

    assert result == 0
    assert delays == [5]
    assert "[READY] NO_MESSAGE_AVAILABLE" in output
    assert "[INFO] POLLING_CYCLE=2" in output


def test_multiple_messages_are_processed_sequentially() -> None:
    calls = []

    def receive():
        calls.append(len(calls) + 1)
        return successful_receipt()

    assert run_service_bus_worker.run_continuous_worker(
        receive,
        operational_config=operational(),
        sleep=lambda seconds: (_ for _ in ()).throw(AssertionError(seconds)),
        output=lambda line: None,
        max_cycles=3,
    ) == 0
    assert calls == [1, 2, 3]


def test_retryable_transport_failure_uses_bounded_backoff() -> None:
    attempts = 0
    delays = []

    def receive():
        nonlocal attempts
        attempts += 1
        if attempts < 5:
            raise ServiceBusAdapterError("SERVICE_BUS_CONNECTION_FAILED")
        return successful_receipt()

    assert run_service_bus_worker.run_continuous_worker(
        receive,
        operational_config=operational(retry_max_seconds=5),
        sleep=delays.append,
        output=lambda line: None,
        max_cycles=5,
    ) == 0
    assert delays == [2, 4, 5, 5]


def test_terminal_authentication_failure_stops_worker() -> None:
    delays = []

    def receive():
        raise ServiceBusAdapterError("SERVICE_BUS_AUTHORIZATION_FAILED")

    assert run_service_bus_worker.run_continuous_worker(
        receive,
        operational_config=operational(),
        sleep=delays.append,
        output=lambda line: None,
        max_cycles=3,
    ) == 1
    assert delays == []


def test_azure_preflight_checks_each_audience_with_one_scope_and_closes() -> None:
    calls = []
    output = []

    class Credential:
        closed = False

        def get_token(self, *scopes):
            calls.append(scopes)
            return SimpleNamespace(token="synthetic-token-must-not-be-printed")

        def close(self):
            self.closed = True

    credential = Credential()
    run_service_bus_worker._preflight_azure_authentication(
        "azure-cli",
        credential_factory=lambda mode: credential,
        output=output.append,
    )

    assert calls == [
        ("https://management.azure.com/.default",),
        ("https://servicebus.azure.net/.default",),
    ]
    assert output == [
        "[PASS] SENTINEL_AUTHENTICATION_VALID",
        "[PASS] SERVICE_BUS_AUTHENTICATION_VALID",
    ]
    assert "synthetic-token" not in "\n".join(output)
    assert credential.closed is True


def test_azure_preflight_classifies_sentinel_failure_safely() -> None:
    calls = []
    output = []

    class Credential:
        closed = False

        def get_token(self, *scopes):
            calls.append(scopes)
            raise RuntimeError("synthetic-sensitive-sentinel-error")

        def close(self):
            self.closed = True

    credential = Credential()
    with pytest.raises(run_service_bus_worker.WorkerCommandError) as captured:
        run_service_bus_worker._preflight_azure_authentication(
            "azure-cli",
            credential_factory=lambda mode: credential,
            output=output.append,
        )

    assert captured.value.reason_code == "SENTINEL_AUTHENTICATION_FAILED"
    assert calls == [("https://management.azure.com/.default",)]
    assert output == []
    assert "synthetic-sensitive" not in str(captured.value)
    assert credential.closed is True


def test_azure_preflight_classifies_service_bus_failure_safely() -> None:
    calls = []
    output = []

    class Credential:
        closed = False

        def get_token(self, *scopes):
            calls.append(scopes)
            if scopes == (run_service_bus_worker.SERVICE_BUS_TOKEN_SCOPE,):
                raise RuntimeError("synthetic-sensitive-service-bus-error")
            return SimpleNamespace(token="synthetic-token-must-not-be-printed")

        def close(self):
            self.closed = True

    credential = Credential()
    with pytest.raises(run_service_bus_worker.WorkerCommandError) as captured:
        run_service_bus_worker._preflight_azure_authentication(
            "azure-cli",
            credential_factory=lambda mode: credential,
            output=output.append,
        )

    assert captured.value.reason_code == "SERVICE_BUS_AUTHENTICATION_FAILED"
    assert calls == [
        ("https://management.azure.com/.default",),
        ("https://servicebus.azure.net/.default",),
    ]
    assert output == ["[PASS] SENTINEL_AUTHENTICATION_VALID"]
    assert "synthetic-sensitive" not in str(captured.value)
    assert "synthetic-token" not in "\n".join(output)
    assert credential.closed is True


def test_terminal_settlement_authorization_failure_stops_worker() -> None:
    receipt = SimpleNamespace(
        processor_state=ProcessingState.SUCCEEDED,
        processor_reason_code="PASSED",
        settlement_succeeded=False,
        settlement_failure_reason_code="SERVICE_BUS_AUTHORIZATION_FAILED",
    )
    delays = []
    output = []

    assert run_service_bus_worker.run_continuous_worker(
        lambda: receipt,
        operational_config=operational(),
        sleep=delays.append,
        output=output.append,
        max_cycles=3,
    ) == 1
    assert delays == []
    assert output[-1] == "[FAIL] SERVICE_BUS_AUTHORIZATION_FAILED"


def test_terminal_configuration_failure_occurs_before_receive(monkeypatch, capsys) -> None:
    calls = []
    monkeypatch.setattr(
        run_service_bus_worker,
        "receive_and_process_once",
        lambda **kwargs: calls.append(kwargs),
    )
    result = run_service_bus_worker.main(
        ["--continuous", "--dry-run", "--live-service-bus"],
        environ={"SOC_AI_SERVICE_BUS_NAMESPACE": "not a namespace"},
    )
    assert result == 2
    assert calls == []
    assert capsys.readouterr().out.rstrip().endswith(
        "[FAIL] SERVICE_BUS_CONFIGURATION_INVALID"
    )


def test_continuous_worker_handles_ctrl_c_gracefully() -> None:
    output = []

    def receive():
        raise KeyboardInterrupt

    assert run_service_bus_worker.run_continuous_worker(
        receive,
        operational_config=operational(),
        sleep=lambda seconds: None,
        output=output.append,
    ) == 0
    assert output[-1] == "[PASS] SERVICE_BUS_WORKER_STOPPED"


def test_one_ledger_is_reused_across_cycles_and_restart(tmp_path: Path) -> None:
    raw = FIXTURE.read_bytes()
    database = tmp_path / "stable" / "idempotency.sqlite3"
    runner_calls = []

    def runner(message):
        runner_calls.append(message.incident_number)
        return TriageExecutionResult(
            ready=True,
            all_security_gates_passed=True,
            reason_code="PASSED",
            analysis_hash="b" * 64,
            comment_hash="c" * 64,
        )

    def processor_for(receipt_directory: Path):
        dependencies = ProcessorDependencies(
            idempotency_store=IdempotencyStore(database),
            triage_runner=runner,
            receipt_writer=WorkerReceiptWriter(receipt_directory),
        )
        return lambda: process_dispatch_message(raw, dependencies)

    results = []
    first_process = processor_for(tmp_path / "receipts-one")

    def receive_first_run():
        result = first_process()
        results.append(result)
        return successful_receipt(result.reason_code)

    assert run_service_bus_worker.run_continuous_worker(
        receive_first_run,
        operational_config=operational(),
        sleep=lambda seconds: None,
        output=lambda line: None,
        max_cycles=2,
    ) == 0
    second_process = processor_for(tmp_path / "receipts-two")
    restarted = second_process()

    assert [result.reason_code for result in results] == [
        "PASSED",
        "ALREADY_PROCESSED",
    ]
    assert restarted.reason_code == "ALREADY_PROCESSED"
    assert len(runner_calls) == 1
    assert database.exists()


def test_continuous_logs_exclude_sensitive_exception_and_payload_text() -> None:
    forbidden = "synthetic-secret-message-body"
    output = []

    def receive():
        error = ServiceBusAdapterError("SERVICE_BUS_RECEIVE_FAILED")
        error.__cause__ = RuntimeError(forbidden)
        raise error

    assert run_service_bus_worker.run_continuous_worker(
        receive,
        operational_config=operational(),
        sleep=lambda seconds: None,
        output=output.append,
        max_cycles=1,
    ) == 0
    assert forbidden not in "\n".join(output)


def test_launcher_is_secret_free_and_uses_stable_automation_paths() -> None:
    launcher = (
        Path(__file__).parents[1] / "scripts" / "start_soc_ai_worker.ps1"
    ).read_text(encoding="utf-8")
    lowered = launcher.casefold()
    for forbidden in ("client_secret", "connection_string", "sharedaccesskey"):
        assert forbidden not in lowered
    assert "az account show --query id -o tsv" in lowered
    assert '$env:soc_ai_subscription_id = $activesubscriptionid' in lowered
    assert not re.search(
        r"\$env:soc_ai_subscription_id\s*=\s*['\"]\s*[0-9a-f-]+",
        lowered,
    )
    assert (
        '$env:soc_ai_idempotency_db_path = join-path $projectroot '
        '".runtime\\worker\\automation\\idempotency.sqlite3"'
    ) in lowered
    assert (
        '$env:soc_ai_worker_receipt_directory = join-path $projectroot '
        '".runtime\\worker\\automation\\receipts"'
    ) in lowered
    assert '@("--continuous", "--live-service-bus", "--publish-comment")' in launcher
    assert '@("--continuous", "--dry-run", "--live-service-bus")' in launcher


def test_launcher_initializes_known_configuration_before_validation() -> None:
    launcher = (
        Path(__file__).parents[1] / "scripts" / "start_soc_ai_worker.ps1"
    ).read_text(encoding="utf-8")
    assignments = {
        "SOC_AI_RESOURCE_GROUP": "MariamAyadi",
        "SOC_AI_WORKSPACE_NAME": "mariam-law2",
        "SOC_AI_WORKSPACE_ALIAS": "mariam-law2-lab",
        "SOC_AI_APPROVED_RULE_ID": "1ab9614d-7643-4618-85a6-28570bbc7081",
        "SOC_AI_CHAT_MODEL": "phi4-mini",
        "SOC_AI_EMBEDDING_MODEL": "embeddinggemma",
        "SOC_AI_OLLAMA_ENDPOINT": "http://127.0.0.1:11434",
        "SOC_AI_OLLAMA_TIMEOUT_SECONDS": "180",
        "SOC_AI_SERVICE_BUS_NAMESPACE": (
            "sb-soc-ai-mariam-20260903200212.servicebus.windows.net"
        ),
        "SOC_AI_SERVICE_BUS_QUEUE": "soc-ai-triage",
        "SOC_AI_SERVICE_BUS_AUTH": "azure-cli",
        "SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS": "20",
        "SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS": "3",
        "SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS": "300",
        "SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES": "65536",
        "SOC_AI_ENABLE_LIVE_SERVICE_BUS": "true",
        "SOC_AI_SENTINEL_COMMENT_MARKER": "SOC-AI-TRIAGE-V2",
    }
    validation_position = launcher.index("$requiredWorkerVariables = @(")
    for name, value in assignments.items():
        assignment = f'$env:{name} = "{value}"'
        assert assignment in launcher
        assert launcher.index(assignment) < validation_position
    assert '$env:SOC_AI_KNOWLEDGE_BASE = Join-Path $projectRoot "knowledge_base"' in launcher
    assert '$env:SOC_AI_RUNTIME_DIRECTORY = Join-Path $projectRoot ".runtime"' in launcher
    assert launcher.index("if ($DryRun)") < validation_position


def test_launcher_missing_configuration_diagnostic_contains_names_only() -> None:
    launcher = (
        Path(__file__).parents[1] / "scripts" / "start_soc_ai_worker.ps1"
    ).read_text(encoding="utf-8")
    assert '[FAIL] REQUIRED_WORKER_CONFIGURATION_MISSING' in launcher
    assert '[INFO] MISSING_VARIABLE_NAMES=$($missingVariableNames -join \',\')' in launcher
    missing_block = launcher[
        launcher.index("if ($missingVariableNames.Count -gt 0)") :
        launcher.index("try {\n    Invoke-RestMethod")
    ]
    assert "$value" not in missing_block


def test_launcher_check_only_validates_without_starting_worker() -> None:
    launcher = (
        Path(__file__).parents[1] / "scripts" / "start_soc_ai_worker.ps1"
    ).read_text(encoding="utf-8")
    assert "[switch]$CheckOnly" in launcher
    check_start = launcher.index("if ($CheckOnly)")
    check_end = launcher.index("    & $pythonPath $workerPath @workerArguments")
    check_block = launcher[check_start:check_end]
    assert "& $pythonPath $workerPath --check-config" in check_block
    assert "[PASS] LAUNCHER_CONFIGURATION_VALID" in check_block
    assert "[PASS] AZURE_CLI_AUTHENTICATION_VALID" in check_block
    assert "[PASS] OLLAMA_LOOPBACK_AVAILABLE" in check_block
    assert "[READY] WORKER_CHECK_ONLY_COMPLETE" in check_block
    assert "exit 0" in check_block
    assert "--continuous" not in check_block
    assert "--publish-comment" not in check_block


def test_launcher_dry_run_never_includes_publish_comment() -> None:
    launcher = (
        Path(__file__).parents[1] / "scripts" / "start_soc_ai_worker.ps1"
    ).read_text(encoding="utf-8")
    dry_start = launcher.index("if ($DryRun)")
    publish_start = launcher.index("else {", dry_start)
    dry_block = launcher[dry_start:publish_start]
    assert '$env:SOC_AI_SENTINEL_WRITEBACK_MODE = "dry-run"' in dry_block
    assert '@("--continuous", "--dry-run", "--live-service-bus")' in dry_block
    assert "--publish-comment" not in dry_block
