"""CLI for validated Sentinel AI triage over Azure Service Bus."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from soc_ai.config import (
    ConfigurationError,
    SentinelWritebackConfig,
    ServiceBusConfig,
    WorkerConfig,
    WorkerOperationalConfig,
    load_live_ai_dry_run_config,
    load_sentinel_writeback_config,
    load_service_bus_config,
    load_worker_config,
    load_worker_operational_config,
)
from soc_ai.message_processor import (
    IdempotencyStore,
    ProcessingState,
    ProcessorDependencies,
    TriageExecutionResult,
    WorkerReceiptWriter,
    process_dispatch_message,
)
from soc_ai.live_triage_runner import LiveTriageRunner
from soc_ai.ollama_adapter import OllamaAdapterError, check_ollama_models
from soc_ai.service_bus_adapter import (
    ServiceBusAdapterError,
    ServiceBusSDK,
    TransportReceiptWriter,
    create_service_bus_credential,
    receive_and_process_once,
)


ROOT_DIR = Path(__file__).resolve().parents[1]
SENTINEL_TOKEN_SCOPE = "https://management.azure.com/.default"
SERVICE_BUS_TOKEN_SCOPE = "https://servicebus.azure.net/.default"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Process Sentinel AI triage messages from Azure Service Bus."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Process and validate without publishing a Sentinel comment.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Receive at most one Service Bus message, then exit.",
    )
    parser.add_argument(
        "--continuous",
        action="store_true",
        help="Continuously poll and process one Service Bus message at a time.",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate configuration without receiving a message.",
    )
    parser.add_argument(
        "--live-service-bus",
        action="store_true",
        help="Authorize connection to the configured live Service Bus queue.",
    )
    parser.add_argument(
        "--publish-comment",
        action="store_true",
        help=(
            "Authorize validated Sentinel advisory write-back. The corresponding "
            "environment controls are still required."
        ),
    )
    parser.add_argument("--test-mode", action="store_true", help=argparse.SUPPRESS)
    return parser


class _FakeCredential:
    def close(self) -> None:
        return None


class _FakeMessage:
    delivery_count = 1

    def __init__(self) -> None:
        fixture = ROOT_DIR / "tests" / "fixtures" / "synthetic_dispatch_message.json"
        self.body = (fixture.read_bytes(),)


class _FakeReceiver:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self._messages = [_FakeMessage()]

    def __enter__(self):
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def receive_messages(self, **kwargs: Any):
        del kwargs
        messages, self._messages = self._messages, []
        return messages

    def complete_message(self, message: Any) -> None:
        del message

    def abandon_message(self, message: Any) -> None:
        del message

    def dead_letter_message(self, message: Any, **kwargs: Any) -> None:
        del message, kwargs


class _FakeClient:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def get_queue_receiver(self, **kwargs: Any) -> _FakeReceiver:
        return _FakeReceiver(**kwargs)


class _FakeAutoLockRenewer:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    def register(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs

    def close(self) -> None:
        return None


def _test_triage_runner(message) -> TriageExecutionResult:
    del message
    return TriageExecutionResult(
        ready=True,
        all_security_gates_passed=True,
        reason_code="PASSED",
        analysis_hash="b" * 64,
        comment_hash="c" * 64,
    )


def _offline_sdk() -> ServiceBusSDK:
    return ServiceBusSDK(_FakeClient, _FakeAutoLockRenewer, "PEEK_LOCK")


def run_worker_loop(operation, *, once: bool, output=print) -> int:
    """Run one/future-continuous receive loop with graceful Ctrl+C handling."""

    try:
        while True:
            operation()
            if once:
                return 0
    except KeyboardInterrupt:
        output("[PASS] SERVICE_BUS_WORKER_STOPPED")
        return 0


def _worker_environment(
    environ: Mapping[str, str], *, live_service_bus: bool
) -> dict[str, str]:
    values = dict(environ)
    if live_service_bus:
        if "SOC_AI_IDEMPOTENCY_DB_PATH" not in values:
            values["SOC_AI_IDEMPOTENCY_DB_PATH"] = values.get(
                "SOC_AI_LIVE_DRYRUN_IDEMPOTENCY_DB_PATH",
                ".runtime/worker/live-dryrun/idempotency.sqlite3",
            )
        if "SOC_AI_WORKER_RECEIPT_DIRECTORY" not in values:
            values["SOC_AI_WORKER_RECEIPT_DIRECTORY"] = (
                ".runtime/worker/live-dryrun/receipts"
            )
    return values


def _path_fingerprint(path: Path) -> str:
    normalized = path.resolve().as_posix().casefold().encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()[:12]


def _worker_configuration_sources(
    environ: Mapping[str, str], *, live_service_bus: bool
) -> tuple[str, str]:
    idempotency_is_environment = "SOC_AI_IDEMPOTENCY_DB_PATH" in environ or (
        live_service_bus and "SOC_AI_LIVE_DRYRUN_IDEMPOTENCY_DB_PATH" in environ
    )
    receipt_is_environment = "SOC_AI_WORKER_RECEIPT_DIRECTORY" in environ
    return (
        "environment" if idempotency_is_environment else "default",
        "environment" if receipt_is_environment else "default",
    )


def _build_message_processor(
    *,
    arguments: argparse.Namespace,
    source: Mapping[str, str],
    worker_config: WorkerConfig,
    writeback_config: SentinelWritebackConfig,
    live_config=None,
):
    """Construct processor dependencies; exceptions remain visible to unit tests."""

    store = IdempotencyStore(
        worker_config.idempotency_db_path,
        max_attempts=worker_config.max_processing_attempts,
    )
    selected_live_config = (
        load_live_ai_dry_run_config(source, repository_root=ROOT_DIR)
        if live_config is None
        else live_config
    )
    triage_runner = LiveTriageRunner(
        config=selected_live_config,
        system_prompt_path=ROOT_DIR / "prompts" / "soc_system_prompt.txt",
        writeback_config=writeback_config,
    )
    dependencies = ProcessorDependencies(
        idempotency_store=store,
        triage_runner=triage_runner,
        receipt_writer=WorkerReceiptWriter(worker_config.receipt_directory),
    )
    return lambda raw: process_dispatch_message(raw, dependencies)


class WorkerCommandError(RuntimeError):
    """Expected command refusal carrying only a stable diagnostic code."""

    def __init__(self, reason_code: str, *, exit_code: int = 2) -> None:
        self.reason_code = reason_code
        self.exit_code = exit_code
        super().__init__(reason_code)


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    return _parser().parse_args(argv)


def validate_common_arguments(arguments: argparse.Namespace) -> None:
    if arguments.once and arguments.continuous:
        raise WorkerCommandError("INCOMPATIBLE_EXECUTION_MODES")
    if arguments.check_config:
        if (
            arguments.test_mode
            or arguments.continuous
            or arguments.live_service_bus
            or arguments.publish_comment
        ):
            raise WorkerCommandError("INCOMPATIBLE_EXECUTION_MODES")
        return
    if arguments.test_mode:
        if (
            arguments.continuous
            or arguments.live_service_bus
            or arguments.publish_comment
        ):
            raise WorkerCommandError("INCOMPATIBLE_EXECUTION_MODES")
        if not arguments.dry_run:
            raise WorkerCommandError("DRY_RUN_REQUIRED")
        if not arguments.once:
            raise WorkerCommandError("TEST_MODE_REQUIRES_ONCE")
        return
    if not arguments.dry_run and not arguments.publish_comment:
        raise WorkerCommandError("DRY_RUN_REQUIRED")
    if arguments.dry_run and arguments.publish_comment:
        raise WorkerCommandError("INCOMPATIBLE_WRITEBACK_MODE")
    if arguments.publish_comment and not arguments.live_service_bus:
        raise WorkerCommandError("LIVE_SERVICE_BUS_REQUIRED")


def _print_store_diagnostics(
    database_path: Path,
    *,
    database_source: str,
    receipt_source: str,
) -> None:
    print(f"[INFO] IDEMPOTENCY_STORE_SOURCE={database_source}")
    print(
        "[INFO] IDEMPOTENCY_DATABASE_EXISTS_AT_START="
        f"{str(database_path.exists()).lower()}"
    )
    print(f"[INFO] IDEMPOTENCY_DATABASE_FINGERPRINT={_path_fingerprint(database_path)}")
    print(f"[INFO] WORKER_RECEIPT_DIRECTORY_SOURCE={receipt_source}")


def _retry_delay_bucket(seconds: int) -> str:
    if seconds <= 2:
        return "1-2-seconds"
    if seconds <= 5:
        return "3-5-seconds"
    if seconds <= 15:
        return "6-15-seconds"
    if seconds <= 30:
        return "16-30-seconds"
    if seconds <= 60:
        return "31-60-seconds"
    return "over-60-seconds"


_TERMINAL_TRANSPORT_FAILURES = frozenset(
    {
        "SERVICE_BUS_AUTHENTICATION_FAILED",
        "SERVICE_BUS_AUTHORIZATION_FAILED",
        "SERVICE_BUS_SDK_UNAVAILABLE",
    }
)


def run_continuous_worker(
    receive_cycle: Callable[[], Any],
    *,
    operational_config: WorkerOperationalConfig,
    sleep: Callable[[float], None] = time.sleep,
    output: Callable[[str], None] = print,
    max_cycles: int | None = None,
) -> int:
    """Run bounded-at-test-time polling while retaining one processor and ledger."""

    cycle = 0
    retry_delay = operational_config.retry_initial_seconds
    try:
        while max_cycles is None or cycle < max_cycles:
            cycle += 1
            output(f"[INFO] POLLING_CYCLE={cycle}")
            try:
                receipt = receive_cycle()
            except ServiceBusAdapterError as error:
                output(f"[FAIL] {error.reason_code}")
                if error.reason_code in _TERMINAL_TRANSPORT_FAILURES:
                    return 1
                output(f"[INFO] RETRY_DELAY_BUCKET={_retry_delay_bucket(retry_delay)}")
                sleep(retry_delay)
                retry_delay = min(
                    retry_delay * 2,
                    operational_config.retry_max_seconds,
                )
                continue

            if receipt is None:
                output("[READY] NO_MESSAGE_AVAILABLE")
                retry_delay = operational_config.retry_initial_seconds
                sleep(operational_config.empty_queue_delay_seconds)
                continue

            output(f"[INFO] PROCESSING_REASON_CODE={receipt.processor_reason_code}")
            output(
                "[INFO] SETTLEMENT_SUCCEEDED="
                f"{str(receipt.settlement_succeeded).lower()}"
            )
            settlement_failure = getattr(
                receipt, "settlement_failure_reason_code", None
            )
            if settlement_failure in _TERMINAL_TRANSPORT_FAILURES:
                output(f"[FAIL] {settlement_failure}")
                return 1
            retryable_result = (
                receipt.processor_state is ProcessingState.FAILED_RETRYABLE
                or not receipt.settlement_succeeded
            )
            if retryable_result:
                output(f"[INFO] RETRY_DELAY_BUCKET={_retry_delay_bucket(retry_delay)}")
                sleep(retry_delay)
                retry_delay = min(
                    retry_delay * 2,
                    operational_config.retry_max_seconds,
                )
            else:
                retry_delay = operational_config.retry_initial_seconds
        return 0
    except KeyboardInterrupt:
        output("[PASS] SERVICE_BUS_WORKER_STOPPED")
        return 0


def _preflight_azure_authentication(
    auth_mode: str,
    *,
    credential_factory: Callable[[str], Any] = create_service_bus_credential,
    output: Callable[[str], None] = print,
) -> None:
    credential = None
    try:
        try:
            credential = credential_factory(auth_mode)
            credential.get_token(SENTINEL_TOKEN_SCOPE)
        except Exception:
            raise WorkerCommandError(
                "SENTINEL_AUTHENTICATION_FAILED", exit_code=1
            ) from None
        output("[PASS] SENTINEL_AUTHENTICATION_VALID")

        try:
            credential.get_token(SERVICE_BUS_TOKEN_SCOPE)
        except Exception:
            raise WorkerCommandError(
                "SERVICE_BUS_AUTHENTICATION_FAILED", exit_code=1
            ) from None
        output("[PASS] SERVICE_BUS_AUTHENTICATION_VALID")
    finally:
        if credential is not None and hasattr(credential, "close"):
            try:
                credential.close()
            except Exception:
                pass


def _preflight_ollama(live_config, *, check_factory=check_ollama_models) -> None:
    try:
        check_factory(
            endpoint=live_config.ollama_endpoint,
            chat_model=live_config.chat_model,
            embedding_model=live_config.embedding_model,
            timeout_seconds=live_config.ollama_timeout_seconds,
            minimal_embedding=True,
        )
    except OllamaAdapterError as error:
        raise WorkerCommandError(error.reason_code, exit_code=1) from None
    except Exception:
        raise WorkerCommandError("OLLAMA_UNAVAILABLE", exit_code=1) from None


def run_offline_test_mode(arguments: argparse.Namespace) -> int:
    """Run one deterministic delivery without loading any production dependency."""

    database_path = ROOT_DIR / ".runtime" / "worker" / "test-mode" / "idempotency.sqlite3"
    receipt_directory = ROOT_DIR / ".runtime" / "worker" / "test-mode" / "receipts"
    _print_store_diagnostics(
        database_path, database_source="default", receipt_source="default"
    )
    dependencies = ProcessorDependencies(
        idempotency_store=IdempotencyStore(database_path, max_attempts=3),
        triage_runner=_test_triage_runner,
        receipt_writer=WorkerReceiptWriter(receipt_directory),
    )
    processor = lambda raw: process_dispatch_message(raw, dependencies)
    receipt = receive_and_process_once(
        config=ServiceBusConfig(
            namespace="offline-test.servicebus.windows.net",
            queue_name="soc-ai-triage",
            auth_mode="azure-cli",
            max_wait_seconds=1,
            max_delivery_attempts=3,
            lock_renewal_seconds=300,
            max_message_bytes=65536,
        ),
        processor=processor,
        receipt_writer=TransportReceiptWriter(
            ROOT_DIR / ".runtime" / "service-bus-worker" / "receipts"
        ),
        sdk=_offline_sdk(),
        credential_factory=lambda mode: _FakeCredential(),
    )
    if receipt is None:
        print("[READY] NO_MESSAGE_AVAILABLE")
    return 0


def run_production_mode(
    arguments: argparse.Namespace,
    source: Mapping[str, str],
    *,
    receive_cycle_factory: Callable[..., Any] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    max_cycles: int | None = None,
    credential_factory: Callable[[str], Any] | None = None,
    ollama_check_factory: Callable[..., Any] | None = None,
) -> int:
    if arguments.continuous:
        print("[INFO] SERVICE_BUS_WORKER_STARTUP")
    try:
        service_bus_config = load_service_bus_config(source)
    except ConfigurationError:
        raise WorkerCommandError("SERVICE_BUS_CONFIGURATION_INVALID") from None
    try:
        writeback_config = load_sentinel_writeback_config(source)
    except ConfigurationError:
        raise WorkerCommandError("SENTINEL_WRITEBACK_CONFIGURATION_INVALID") from None
    try:
        operational_config = load_worker_operational_config(source)
    except ConfigurationError:
        raise WorkerCommandError("WORKER_OPERATIONAL_CONFIGURATION_INVALID") from None
    if arguments.check_config:
        print(f"[INFO] SENTINEL_WRITEBACK_MODE={writeback_config.mode}")
        print(
            "[INFO] SENTINEL_WRITEBACK_ENABLED="
            f"{str(writeback_config.enabled).lower()}"
        )
        print(f"[INFO] SERVICE_BUS_AUTH_MODE={service_bus_config.auth_mode}")
        print(f"[INFO] SERVICE_BUS_QUEUE={service_bus_config.queue_name}")
        print("[PASS] SERVICE_BUS_CONFIGURATION_VALID")
        return 0
    if not arguments.live_service_bus:
        raise WorkerCommandError("LIVE_SERVICE_BUS_DISABLED")
    if not arguments.once and not arguments.continuous:
        raise WorkerCommandError("ONCE_REQUIRED")
    if source.get("SOC_AI_ENABLE_LIVE_SERVICE_BUS", "").strip().casefold() != "true":
        raise WorkerCommandError("LIVE_SERVICE_BUS_NOT_AUTHORIZED")
    if service_bus_config.auth_mode != "azure-cli":
        raise WorkerCommandError("LIVE_SERVICE_BUS_AUTH_INVALID")
    if arguments.publish_comment:
        if not writeback_config.enabled or writeback_config.mode != "publish":
            raise WorkerCommandError("SENTINEL_WRITEBACK_NOT_AUTHORIZED")
    elif writeback_config.mode == "publish":
        raise WorkerCommandError("SENTINEL_WRITEBACK_NOT_AUTHORIZED")

    worker_environment = _worker_environment(source, live_service_bus=True)
    worker_config = load_worker_config(worker_environment, repository_root=ROOT_DIR)
    idempotency_source, receipt_source = _worker_configuration_sources(
        source, live_service_bus=True
    )
    _print_store_diagnostics(
        worker_config.idempotency_db_path,
        database_source=idempotency_source,
        receipt_source=receipt_source,
    )
    live_config = None
    if arguments.continuous:
        try:
            live_config = load_live_ai_dry_run_config(
                source, repository_root=ROOT_DIR
            )
        except ConfigurationError:
            raise WorkerCommandError("LIVE_TRIAGE_CONFIGURATION_INVALID") from None
        print("[PASS] WORKER_CONFIGURATION_VALID")
        selected_credential_factory = (
            create_service_bus_credential
            if credential_factory is None
            else credential_factory
        )
        _preflight_azure_authentication(
            service_bus_config.auth_mode,
            credential_factory=selected_credential_factory,
        )
        _preflight_ollama(
            live_config,
            check_factory=(
                check_ollama_models
                if ollama_check_factory is None
                else ollama_check_factory
            ),
        )
        print("[PASS] OLLAMA_DEPENDENCY_PREFLIGHT")

    processor = _build_message_processor(
        arguments=arguments,
        source=source,
        worker_config=worker_config,
        writeback_config=writeback_config,
        live_config=live_config,
    )
    transport_writer = TransportReceiptWriter(
        ROOT_DIR / ".runtime" / "service-bus-worker" / "receipts"
    )
    selected_receive = (
        receive_and_process_once
        if receive_cycle_factory is None
        else receive_cycle_factory
    )
    selected_credential_factory = (
        create_service_bus_credential
        if credential_factory is None
        else credential_factory
    )
    cycle_config = (
        service_bus_config.model_copy(
            update={"max_wait_seconds": operational_config.poll_seconds}
        )
        if arguments.continuous
        else service_bus_config
    )

    def receive_cycle():
        return selected_receive(
            config=cycle_config,
            processor=processor,
            receipt_writer=transport_writer,
            credential_factory=selected_credential_factory,
        )

    if arguments.continuous:
        return run_continuous_worker(
            receive_cycle,
            operational_config=operational_config,
            sleep=sleep,
            max_cycles=max_cycles,
        )

    received = receive_cycle()
    if received is None:
        print("[READY] NO_MESSAGE_AVAILABLE")
    return 0


def _execute(
    arguments: argparse.Namespace, *, environ: Mapping[str, str] | None = None
) -> int:
    validate_common_arguments(arguments)
    if arguments.test_mode:
        return run_offline_test_mode(arguments)
    source = os.environ if environ is None else environ
    return run_production_mode(arguments, source)


def _safe_exception_type(error: Exception) -> str:
    name = type(error).__name__
    if (
        name.isascii()
        and 1 <= len(name) <= 80
        and name[0].isalpha()
        and all(character.isalnum() or character == "_" for character in name)
    ):
        return name
    return "Exception"


def main(
    argv: list[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> int:
    try:
        return _execute(parse_arguments(argv), environ=environ)
    except WorkerCommandError as error:
        print(f"[FAIL] {error.reason_code}")
        return error.exit_code
    except (ConfigurationError, ServiceBusAdapterError):
        print("[FAIL] SERVICE_BUS_WORKER_FAILED")
        return 1
    except Exception as error:
        print("[FAIL] SERVICE_BUS_WORKER_FAILED")
        print(f"[INFO] EXCEPTION_TYPE={_safe_exception_type(error)}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
