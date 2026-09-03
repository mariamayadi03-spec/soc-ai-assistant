"""CLI for validated Sentinel AI triage over Azure Service Bus."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from soc_ai.config import (
    ConfigurationError,
    SentinelWritebackConfig,
    ServiceBusConfig,
    WorkerConfig,
    load_live_ai_dry_run_config,
    load_sentinel_writeback_config,
    load_service_bus_config,
    load_worker_config,
)
from soc_ai.message_processor import (
    IdempotencyStore,
    ProcessorDependencies,
    TriageExecutionResult,
    WorkerReceiptWriter,
    process_dispatch_message,
)
from soc_ai.live_triage_runner import LiveTriageRunner
from soc_ai.service_bus_adapter import (
    ServiceBusAdapterError,
    ServiceBusSDK,
    TransportReceiptWriter,
    create_service_bus_credential,
    receive_and_process_once,
)


ROOT_DIR = Path(__file__).resolve().parents[1]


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
):
    """Construct processor dependencies; exceptions remain visible to unit tests."""

    store = IdempotencyStore(
        worker_config.idempotency_db_path,
        max_attempts=worker_config.max_processing_attempts,
    )
    live_config = load_live_ai_dry_run_config(source, repository_root=ROOT_DIR)
    triage_runner = LiveTriageRunner(
        config=live_config,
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
    if arguments.check_config:
        if arguments.test_mode or arguments.live_service_bus or arguments.publish_comment:
            raise WorkerCommandError("INCOMPATIBLE_EXECUTION_MODES")
        return
    if arguments.test_mode:
        if arguments.live_service_bus or arguments.publish_comment:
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
    arguments: argparse.Namespace, source: Mapping[str, str]
) -> int:
    try:
        service_bus_config = load_service_bus_config(source)
    except ConfigurationError:
        raise WorkerCommandError("SERVICE_BUS_CONFIGURATION_INVALID") from None
    try:
        writeback_config = load_sentinel_writeback_config(source)
    except ConfigurationError:
        raise WorkerCommandError("SENTINEL_WRITEBACK_CONFIGURATION_INVALID") from None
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
    if not arguments.once:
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
    processor = _build_message_processor(
        arguments=arguments,
        source=source,
        worker_config=worker_config,
        writeback_config=writeback_config,
    )
    received = receive_and_process_once(
        config=service_bus_config,
        processor=processor,
        receipt_writer=TransportReceiptWriter(
            ROOT_DIR / ".runtime" / "service-bus-worker" / "receipts"
        ),
        credential_factory=create_service_bus_credential,
    )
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
