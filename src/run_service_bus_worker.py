"""Phase 2B dry-run CLI for the Azure Service Bus transport adapter."""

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
    load_live_ai_dry_run_config,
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
    parser = argparse.ArgumentParser(description="Dry-run Service Bus worker adapter.")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--live-service-bus", action="store_true")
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


def main(
    argv: list[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> int:
    arguments = _parser().parse_args(argv)
    source = os.environ if environ is None else environ
    if not arguments.dry_run:
        print("[FAIL] DRY_RUN_REQUIRED")
        return 2
    if arguments.test_mode and arguments.live_service_bus:
        print("[FAIL] INCOMPATIBLE_EXECUTION_MODES")
        return 2
    try:
        service_bus_config = load_service_bus_config(source)
    except ConfigurationError:
        print("[FAIL] SERVICE_BUS_CONFIGURATION_INVALID")
        return 2
    if arguments.check_config:
        print("[PASS] SERVICE_BUS_CONFIGURATION_VALID")
        return 0
    if arguments.live_service_bus:
        if not arguments.once:
            print("[FAIL] ONCE_REQUIRED")
            return 2
        if source.get("SOC_AI_ENABLE_LIVE_SERVICE_BUS", "").strip().casefold() != "true":
            print("[FAIL] LIVE_SERVICE_BUS_NOT_AUTHORIZED")
            return 2
        if service_bus_config.auth_mode != "azure-cli":
            print("[FAIL] LIVE_SERVICE_BUS_AUTH_INVALID")
            return 2
    elif not arguments.test_mode:
        print("[FAIL] LIVE_SERVICE_BUS_DISABLED")
        return 2
    if not arguments.once:
        print("[FAIL] TEST_MODE_REQUIRES_ONCE")
        return 2

    try:
        worker_environment = _worker_environment(
            source, live_service_bus=arguments.live_service_bus
        )
        worker_config = load_worker_config(
            worker_environment,
            repository_root=ROOT_DIR,
        )
        idempotency_source, receipt_source = _worker_configuration_sources(
            source, live_service_bus=arguments.live_service_bus
        )
        database_existed_at_start = worker_config.idempotency_db_path.exists()
        print(f"[INFO] IDEMPOTENCY_STORE_SOURCE={idempotency_source}")
        print(
            "[INFO] IDEMPOTENCY_DATABASE_EXISTS_AT_START="
            f"{str(database_existed_at_start).lower()}"
        )
        print(
            "[INFO] IDEMPOTENCY_DATABASE_FINGERPRINT="
            f"{_path_fingerprint(worker_config.idempotency_db_path)}"
        )
        print(f"[INFO] WORKER_RECEIPT_DIRECTORY_SOURCE={receipt_source}")
        store = IdempotencyStore(
            worker_config.idempotency_db_path,
            max_attempts=worker_config.max_processing_attempts,
        )
        triage_runner = _test_triage_runner
        if arguments.live_service_bus:
            live_config = load_live_ai_dry_run_config(
                source, repository_root=ROOT_DIR
            )
            triage_runner = LiveTriageRunner(
                config=live_config,
                system_prompt_path=ROOT_DIR / "prompts" / "soc_system_prompt.txt",
            )
        dependencies = ProcessorDependencies(
            idempotency_store=store,
            triage_runner=triage_runner,
            receipt_writer=WorkerReceiptWriter(worker_config.receipt_directory),
        )
        processor = lambda raw: process_dispatch_message(raw, dependencies)
        transport_writer = TransportReceiptWriter(
            ROOT_DIR / ".runtime" / "service-bus-worker" / "receipts"
        )
        received = None

        def receive_one():
            nonlocal received
            received = receive_and_process_once(
                config=service_bus_config,
                processor=processor,
                receipt_writer=transport_writer,
                sdk=(_offline_sdk() if arguments.test_mode else None),
                credential_factory=(
                    (lambda mode: _FakeCredential())
                    if arguments.test_mode
                    else create_service_bus_credential
                ),
            )

        code = run_worker_loop(
            receive_one,
            once=True,
        )
        if received is None:
            print("[READY] NO_MESSAGE_AVAILABLE")
        return code
    except (ConfigurationError, ServiceBusAdapterError):
        print("[FAIL] SERVICE_BUS_WORKER_FAILED")
        return 1
    except Exception:
        print("[FAIL] SERVICE_BUS_WORKER_FAILED")
        return 1


if __name__ == "__main__":
    sys.exit(main())
