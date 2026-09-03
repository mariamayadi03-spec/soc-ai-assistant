import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from soc_ai.message_processor import (
    ClaimDecision,
    IdempotencyStore,
    ProcessingState,
    ProcessorDependencies,
    TriageDependencyError,
    TriageExecutionResult,
    WorkerReceiptWriter,
    classify_processing_exception,
    execution_from_triage_result,
    process_dispatch_message,
)
from soc_ai.models import DispatchMessage
from soc_ai.runtime_artifacts import ArtifactSecurityError
from soc_ai.analysis_validator import rejected_validation
from soc_ai.triage_orchestrator import TriageResult


NOW = datetime(2026, 9, 3, 10, 0, tzinfo=timezone.utc)
FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"


def raw_message(**updates: object) -> str:
    value = json.loads(FIXTURE.read_text(encoding="utf-8"))
    value.update(updates)
    return json.dumps(value)


def message(**updates: object) -> DispatchMessage:
    return DispatchMessage.model_validate_json(raw_message(**updates))


def success() -> TriageExecutionResult:
    return TriageExecutionResult(
        ready=True,
        all_security_gates_passed=True,
        reason_code="PASSED",
        analysis_hash="b" * 64,
        comment_hash="c" * 64,
    )


def publication_success() -> TriageExecutionResult:
    return TriageExecutionResult(
        ready=True,
        all_security_gates_passed=True,
        reason_code="COMMENT_PUBLISHED",
        analysis_hash="b" * 64,
        comment_hash="c" * 64,
        writeback_mode="publish",
        writeback_attempted=True,
        sentinel_comment_published=True,
        comment_verification_passed=True,
        publication_reason_code="COMMENT_PUBLISHED",
    )


class Runner:
    def __init__(self, outcomes=None) -> None:
        self.calls = 0
        self.outcomes = list(outcomes or [success()])

    def __call__(self, dispatch: DispatchMessage) -> TriageExecutionResult:
        self.calls += 1
        outcome = self.outcomes[min(self.calls - 1, len(self.outcomes) - 1)]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def dependencies(tmp_path: Path, runner=None, *, max_attempts: int = 3):
    store = IdempotencyStore(tmp_path / "idempotency.sqlite3", max_attempts=max_attempts)
    selected = runner or Runner()
    writer = WorkerReceiptWriter(tmp_path / "receipts")
    return ProcessorDependencies(store, selected, writer, lambda: NOW), selected


def test_valid_message_processing_saves_sanitized_receipt(tmp_path: Path) -> None:
    deps, runner = dependencies(tmp_path)
    result = process_dispatch_message(raw_message(), deps)

    assert result.processing_state is ProcessingState.SUCCEEDED
    assert result.reason_code == "PASSED"
    assert result.sentinel_comment_published is False
    assert result.actions_executed_by_ai == "none"
    assert runner.calls == 1
    receipt = tmp_path / "receipts" / str(result.correlation_id) / "worker_receipt.json"
    assert json.loads(receipt.read_text(encoding="utf-8"))["processing_state"] == "SUCCEEDED"


@pytest.mark.parametrize("raw", ["{", b"not-json"])
def test_invalid_json_fails_before_triage(raw: bytes | str, tmp_path: Path) -> None:
    deps, runner = dependencies(tmp_path)
    result = process_dispatch_message(raw, deps)
    assert result.processing_state is ProcessingState.FAILED_TERMINAL
    assert result.reason_code == "DISPATCH_CONTRACT_INVALID"
    assert result.incident_number == 0
    assert runner.calls == 0


def test_invalid_dispatch_contract_fails_before_triage(tmp_path: Path) -> None:
    deps, runner = dependencies(tmp_path)
    result = process_dispatch_message(raw_message(untrusted_evidence="do not retain"), deps)
    assert result.reason_code == "DISPATCH_CONTRACT_INVALID"
    assert runner.calls == 0
    assert deps.idempotency_store.get("a" * 64) is None


def test_first_atomic_claim_owns_message(tmp_path: Path) -> None:
    store = IdempotencyStore(tmp_path / "ledger.sqlite3")
    claim = store.claim(message(), now=NOW)
    assert claim.decision is ClaimDecision.CLAIMED
    assert claim.attempt_number == 1


def test_duplicate_succeeded_message_is_skipped_permanently(tmp_path: Path) -> None:
    deps, runner = dependencies(tmp_path)
    assert process_dispatch_message(raw_message(), deps).processing_state is ProcessingState.SUCCEEDED
    duplicate = process_dispatch_message(raw_message(), deps)
    assert duplicate.processing_state is ProcessingState.SUCCEEDED
    assert duplicate.reason_code == "ALREADY_PROCESSED"
    assert runner.calls == 1


def test_verified_publication_is_receipted_before_idempotency_success(tmp_path) -> None:
    deps, runner = dependencies(tmp_path, Runner([publication_success()]))
    first = process_dispatch_message(raw_message(), deps)
    assert first.processing_state is ProcessingState.SUCCEEDED
    assert first.reason_code == "COMMENT_PUBLISHED"
    assert first.writeback_mode == "publish"
    assert first.writeback_attempted is True
    assert first.sentinel_comment_published is True
    assert first.comment_verification_passed is True
    assert first.actions_executed_by_ai == "none"
    receipt = (
        tmp_path / "receipts" / str(first.correlation_id) / "worker_receipt.json"
    )
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert payload["publication_reason_code"] == "COMMENT_PUBLISHED"
    duplicate = process_dispatch_message(raw_message(), deps)
    assert duplicate.reason_code == "ALREADY_PROCESSED"
    assert runner.calls == 1


def test_comment_already_exists_is_successful_without_claiming_new_publication(
    tmp_path,
) -> None:
    execution = publication_success().model_copy(
        update={
            "reason_code": "COMMENT_ALREADY_EXISTS",
            "writeback_attempted": False,
            "sentinel_comment_published": False,
            "comment_duplicate_detected": True,
            "publication_reason_code": "COMMENT_ALREADY_EXISTS",
        }
    )
    deps, _ = dependencies(tmp_path, Runner([execution]))
    result = process_dispatch_message(raw_message(), deps)
    assert result.processing_state is ProcessingState.SUCCEEDED
    assert result.reason_code == "COMMENT_ALREADY_EXISTS"
    assert result.comment_duplicate_detected is True
    assert result.sentinel_comment_published is False


def test_duplicate_in_progress_message_is_not_executed(tmp_path: Path) -> None:
    deps, runner = dependencies(tmp_path)
    deps.idempotency_store.claim(message(), now=NOW)
    result = process_dispatch_message(raw_message(), deps)
    assert result.reason_code == "ALREADY_IN_PROGRESS"
    assert result.processing_state is ProcessingState.PROCESSING
    assert runner.calls == 0


def test_retryable_failure_can_be_reclaimed(tmp_path: Path) -> None:
    runner = Runner([TriageDependencyError("OLLAMA_UNAVAILABLE", retryable=True), success()])
    deps, _ = dependencies(tmp_path, runner)
    first = process_dispatch_message(raw_message(), deps)
    second = process_dispatch_message(raw_message(), deps)
    assert first.processing_state is ProcessingState.FAILED_RETRYABLE
    assert second.processing_state is ProcessingState.SUCCEEDED
    assert second.attempt_number == 2


def test_maximum_attempts_becomes_terminal(tmp_path: Path) -> None:
    runner = Runner([TriageDependencyError("MODEL_INVOCATION_TIMEOUT", retryable=True)])
    deps, _ = dependencies(tmp_path, runner, max_attempts=2)
    process_dispatch_message(raw_message(), deps)
    process_dispatch_message(raw_message(), deps)
    final = process_dispatch_message(raw_message(), deps)
    assert final.processing_state is ProcessingState.FAILED_TERMINAL
    assert final.reason_code == "MAX_PROCESSING_ATTEMPTS_EXCEEDED"
    assert runner.calls == 2


def test_terminal_failure_is_not_retried(tmp_path: Path) -> None:
    runner = Runner([TriageDependencyError("ENTITY_GROUNDING_FAILED", retryable=False)])
    deps, _ = dependencies(tmp_path, runner)
    first = process_dispatch_message(raw_message(), deps)
    second = process_dispatch_message(raw_message(), deps)
    assert first.processing_state is ProcessingState.FAILED_TERMINAL
    assert second.reason_code == "ALREADY_FAILED_TERMINAL"
    assert runner.calls == 1


def test_two_concurrent_claims_have_one_owner(tmp_path: Path) -> None:
    database = tmp_path / "concurrent.sqlite3"
    stores = [IdempotencyStore(database), IdempotencyStore(database)]
    barrier = threading.Barrier(2)
    decisions = []

    def claim(store: IdempotencyStore) -> None:
        barrier.wait()
        decisions.append(store.claim(message(), now=NOW).decision)

    threads = [threading.Thread(target=claim, args=(store,)) for store in stores]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert decisions.count(ClaimDecision.CLAIMED) == 1
    assert decisions.count(ClaimDecision.ALREADY_IN_PROGRESS) == 1


def test_receipt_is_saved_before_succeeded_state(tmp_path: Path) -> None:
    events: list[str] = []

    class OrderedStore(IdempotencyStore):
        def finish(self, result):
            events.append(f"finish:{result.processing_state.value}")
            super().finish(result)

    class OrderedWriter(WorkerReceiptWriter):
        def write(self, result):
            events.append("receipt")
            return super().write(result)

    store = OrderedStore(tmp_path / "ledger.sqlite3")
    deps = ProcessorDependencies(store, Runner(), OrderedWriter(tmp_path / "receipts"), lambda: NOW)
    assert process_dispatch_message(raw_message(), deps).processing_state is ProcessingState.SUCCEEDED
    assert events == ["receipt", "finish:SUCCEEDED"]


def test_receipt_failure_never_produces_succeeded(tmp_path: Path) -> None:
    class FailingWriter:
        def write(self, result):
            raise ArtifactSecurityError("WORKER_RECEIPT_WRITE_FAILED")

    store = IdempotencyStore(tmp_path / "ledger.sqlite3")
    deps = ProcessorDependencies(store, Runner(), FailingWriter(), lambda: NOW)
    result = process_dispatch_message(raw_message(), deps)
    assert result.processing_state is ProcessingState.FAILED_RETRYABLE
    assert result.reason_code == "WORKER_RECEIPT_WRITE_FAILED"
    assert store.get(result.idempotency_key)["processing_state"] == "FAILED_RETRYABLE"


def test_terminal_ledger_write_failure_corrects_success_receipt(tmp_path: Path) -> None:
    class FailFirstFinishStore(IdempotencyStore):
        finish_calls = 0

        def finish(self, result):
            self.finish_calls += 1
            if self.finish_calls == 1:
                from soc_ai.message_processor import IdempotencyStoreError

                raise IdempotencyStoreError()
            super().finish(result)

    store = FailFirstFinishStore(tmp_path / "ledger.sqlite3")
    writer = WorkerReceiptWriter(tmp_path / "receipts")
    deps = ProcessorDependencies(store, Runner(), writer, lambda: NOW)
    result = process_dispatch_message(raw_message(), deps)
    assert result.processing_state is ProcessingState.FAILED_RETRYABLE
    receipt = tmp_path / "receipts" / str(result.correlation_id) / "worker_receipt.json"
    assert json.loads(receipt.read_text(encoding="utf-8"))["processing_state"] == "FAILED_RETRYABLE"
    assert store.get(result.idempotency_key)["processing_state"] == "FAILED_RETRYABLE"


def test_failed_security_gates_produce_no_publication(tmp_path: Path) -> None:
    rejected = TriageExecutionResult(
        ready=False,
        all_security_gates_passed=False,
        reason_code="CITATION_GROUNDING_FAILED",
    )
    deps, _ = dependencies(tmp_path, Runner([rejected]))
    result = process_dispatch_message(raw_message(), deps)
    assert result.processing_state is ProcessingState.FAILED_TERMINAL
    assert result.sentinel_comment_published is False
    assert result.actions_executed_by_ai == "none"


def test_publication_or_autonomous_action_claim_is_terminal(tmp_path: Path) -> None:
    for attribute, value, reason in (
        ("sentinel_comment_published", True, "PUBLICATION_NOT_ALLOWED"),
        ("actions_executed_by_ai", "block_ip", "AUTONOMOUS_ACTION_CLAIMED"),
    ):
        fake = SimpleNamespace(**success().model_dump())
        setattr(fake, attribute, value)
        deps, _ = dependencies(tmp_path / attribute, Runner([fake]))
        result = process_dispatch_message(raw_message(), deps)
        assert result.processing_state is ProcessingState.FAILED_TERMINAL
        assert result.reason_code == reason


def test_database_and_receipt_do_not_retain_invalid_sensitive_payload(tmp_path: Path) -> None:
    sensitive = "synthetic-secret-never-store"
    deps, runner = dependencies(tmp_path)
    result = process_dispatch_message(raw_message(evidence=sensitive), deps)
    assert result.reason_code == "DISPATCH_CONTRACT_INVALID"
    contents = []
    for path in tmp_path.rglob("*"):
        if path.is_file():
            contents.append(path.read_bytes())
    assert all(sensitive.encode() not in content for content in contents)
    assert runner.calls == 0


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (TriageDependencyError("SENTINEL_TEMPORARY_FAILURE", retryable=True), ("SENTINEL_TEMPORARY_FAILURE", True)),
        (TriageDependencyError("SANITIZATION_REJECTED", retryable=False), ("SANITIZATION_REJECTED", False)),
        (TimeoutError("sensitive raw message"), ("MODEL_INVOCATION_TIMEOUT", True)),
        (RuntimeError("sensitive raw message"), ("TRIAGE_DEPENDENCY_FAILED", False)),
    ],
)
def test_dependency_failure_classification_uses_no_raw_message(
    error: Exception, expected: tuple[str, bool]
) -> None:
    assert classify_processing_exception(error) == expected
    assert "sensitive" not in repr(classify_processing_exception(error))


def test_existing_triage_result_is_adapted_without_generated_content() -> None:
    triage = TriageResult(
        outcome="rejected",
        validation_result=rejected_validation("ENTITY_GROUNDING_FAILED"),
        citation_allowlist=[],
        finding_codes=[],
    )
    result = execution_from_triage_result(triage)
    assert result.ready is False
    assert result.all_security_gates_passed is False
    assert result.reason_code == "ENTITY_GROUNDING_FAILED"
    assert set(result.model_dump()) == {
        "ready",
        "all_security_gates_passed",
        "reason_code",
        "analysis_hash",
        "comment_hash",
        "writeback_mode",
        "writeback_attempted",
        "sentinel_comment_published",
        "comment_duplicate_detected",
        "comment_verification_passed",
        "publication_reason_code",
        "actions_executed_by_ai",
    }
