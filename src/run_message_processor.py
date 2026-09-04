"""Local Phase 2A entry point for the transport-independent processor."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from soc_ai.config import ConfigurationError, load_worker_config
from soc_ai.message_processor import (
    IdempotencyStore,
    ProcessorDependencies,
    TriageExecutionResult,
    WorkerReceiptWriter,
    process_dispatch_message,
)
from soc_ai.models import DispatchMessage


MAX_MESSAGE_BYTES = 65_536


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Process one local dispatch message.")
    parser.add_argument("--message-file", required=True, type=Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--test-mode", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--reset-test-state", action="store_true")
    return parser


def _test_runner(message: DispatchMessage) -> TriageExecutionResult:
    """Deterministic test-only dependency; it performs no external operation."""

    seed = f"test-only:{message.idempotency_key}".encode("ascii")
    return TriageExecutionResult(
        ready=True,
        all_security_gates_passed=True,
        reason_code="PASSED",
        analysis_hash=hashlib.sha256(seed + b":analysis").hexdigest(),
        comment_hash=hashlib.sha256(seed + b":comment").hexdigest(),
    )


def main(
    argv: list[str] | None = None,
    *,
    triage_runner=None,
) -> int:
    args = _parser().parse_args(argv)
    if not args.dry_run:
        print("[FAIL] DRY_RUN_REQUIRED")
        return 2
    if args.reset_test_state and not args.test_mode:
        print("[FAIL] RESET_REQUIRES_TEST_MODE")
        return 2
    if triage_runner is None and not args.test_mode:
        print("[FAIL] LIVE_TRIAGE_DEPENDENCY_NOT_CONFIGURED")
        return 2

    try:
        config = load_worker_config()
        store = IdempotencyStore(
            config.idempotency_db_path,
            max_attempts=config.max_processing_attempts,
        )
        if args.reset_test_state:
            store.reset_test_state()
        raw = args.message_file.read_bytes()
        if len(raw) > MAX_MESSAGE_BYTES:
            print("[FAIL] DISPATCH_CONTRACT_INVALID")
            return 1
        dependencies = ProcessorDependencies(
            idempotency_store=store,
            triage_runner=_test_runner if args.test_mode else triage_runner,
            receipt_writer=WorkerReceiptWriter(
                config.idempotency_db_path.parent / "receipts"
            ),
        )
        result = process_dispatch_message(raw, dependencies)
    except (ConfigurationError, OSError):
        print("[FAIL] LOCAL_PROCESSOR_CONFIGURATION_INVALID")
        return 2
    except Exception:
        print("[FAIL] LOCAL_PROCESSOR_FAILED")
        return 1

    label = "PASS" if result.processing_state.value == "SUCCEEDED" else "FAIL"
    print(f"[{label}] {result.processing_state.value} - {result.reason_code}")
    return 0 if label == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
