"""Phase 2B dry-run CLI for the Azure Service Bus transport adapter."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from soc_ai.config import (
    ConfigurationError,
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
from soc_ai.service_bus_adapter import (
    ServiceBusAdapterError,
    ServiceBusSDK,
    TransportReceiptWriter,
    receive_and_process_once,
)


ROOT_DIR = Path(__file__).resolve().parents[1]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Dry-run Service Bus worker adapter.")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--check-config", action="store_true")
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


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    if not arguments.dry_run:
        print("[FAIL] DRY_RUN_REQUIRED")
        return 2
    try:
        service_bus_config = load_service_bus_config()
    except ConfigurationError:
        print("[FAIL] SERVICE_BUS_CONFIGURATION_INVALID")
        return 2
    if arguments.check_config:
        print("[PASS] SERVICE_BUS_CONFIGURATION_VALID")
        return 0
    if not arguments.test_mode:
        print("[FAIL] LIVE_SERVICE_BUS_DISABLED")
        return 2
    if not arguments.once:
        print("[FAIL] TEST_MODE_REQUIRES_ONCE")
        return 2

    try:
        worker_config = load_worker_config(repository_root=ROOT_DIR)
        store = IdempotencyStore(
            worker_config.idempotency_db_path,
            max_attempts=worker_config.max_processing_attempts,
        )
        dependencies = ProcessorDependencies(
            idempotency_store=store,
            triage_runner=_test_triage_runner,
            receipt_writer=WorkerReceiptWriter(
                worker_config.idempotency_db_path.parent / "receipts"
            ),
        )
        processor = lambda raw: process_dispatch_message(raw, dependencies)
        transport_writer = TransportReceiptWriter(
            ROOT_DIR / ".runtime" / "service-bus-worker" / "receipts"
        )
        return run_worker_loop(
            lambda: receive_and_process_once(
                config=service_bus_config,
                processor=processor,
                receipt_writer=transport_writer,
                sdk=_offline_sdk(),
                credential_factory=lambda mode: _FakeCredential(),
            ),
            once=True,
        )
    except (ConfigurationError, ServiceBusAdapterError):
        print("[FAIL] SERVICE_BUS_WORKER_FAILED")
        return 1
    except Exception:
        print("[FAIL] SERVICE_BUS_WORKER_FAILED")
        return 1


if __name__ == "__main__":
    sys.exit(main())
