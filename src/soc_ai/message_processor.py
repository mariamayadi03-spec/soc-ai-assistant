"""Transport-independent, fail-closed dispatch processing and idempotency."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Literal, Protocol
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .models import DispatchMessage
from .runtime_artifacts import ArtifactSecurityError, ensure_safe_artifact_content
from .triage_orchestrator import TriageResult


class ProcessingState(str, Enum):
    RECEIVED = "RECEIVED"
    CLAIMED = "CLAIMED"
    PROCESSING = "PROCESSING"
    SUCCEEDED = "SUCCEEDED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"
    FAILED_TERMINAL = "FAILED_TERMINAL"


class ProcessingResult(BaseModel):
    """Sanitized worker result; it intentionally contains no evidence text."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["2.0"] = "2.0"
    correlation_id: UUID
    idempotency_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    incident_number: int = Field(ge=0)
    processing_state: ProcessingState
    reason_code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,79}$")
    attempt_number: int = Field(ge=0, le=10)
    started_at_utc: AwareDatetime
    ended_at_utc: AwareDatetime
    analysis_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    comment_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    writeback_mode: Literal["disabled", "dry-run", "publish"] = "disabled"
    writeback_attempted: bool = False
    sentinel_comment_published: bool = False
    comment_duplicate_detected: bool = False
    comment_verification_passed: bool = False
    publication_reason_code: str = Field(
        default="WRITEBACK_DISABLED", pattern=r"^[A-Z][A-Z0-9_]{1,79}$"
    )
    actions_executed_by_ai: Literal["none"] = "none"


class TriageExecutionResult(BaseModel):
    """Minimal outcome returned by an injected live-triage dependency."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ready: bool
    all_security_gates_passed: bool
    reason_code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,79}$")
    analysis_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    comment_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    writeback_mode: Literal["disabled", "dry-run", "publish"] = "disabled"
    writeback_attempted: bool = False
    sentinel_comment_published: bool = False
    comment_duplicate_detected: bool = False
    comment_verification_passed: bool = False
    publication_reason_code: str = Field(
        default="WRITEBACK_DISABLED", pattern=r"^[A-Z][A-Z0-9_]{1,79}$"
    )
    actions_executed_by_ai: Literal["none"] = "none"


def execution_from_triage_result(result: TriageResult) -> TriageExecutionResult:
    """Convert the existing orchestrator result without retaining generated text."""

    passed = bool(
        result.outcome == "ready" and result.validation_result.valid_for_advisory
    )
    reason_code = (
        "PASSED"
        if passed
        else (
            result.validation_result.reason_codes[0]
            if result.validation_result.reason_codes
            else "ANALYSIS_REJECTED"
        )
    )
    return TriageExecutionResult(
        ready=result.outcome == "ready",
        all_security_gates_passed=passed,
        reason_code=reason_code,
        analysis_hash=result.validation_result.analysis_hash,
        comment_hash=result.comment_hash,
    )


class TriageRunner(Protocol):
    def __call__(self, message: DispatchMessage) -> TriageExecutionResult: ...


class ReceiptWriter(Protocol):
    def write(self, result: ProcessingResult) -> Path: ...


class ClaimDecision(str, Enum):
    CLAIMED = "CLAIMED"
    ALREADY_PROCESSED = "ALREADY_PROCESSED"
    ALREADY_IN_PROGRESS = "ALREADY_IN_PROGRESS"
    FAILED_TERMINAL = "FAILED_TERMINAL"
    ATTEMPTS_EXHAUSTED = "ATTEMPTS_EXHAUSTED"


@dataclass(frozen=True)
class ClaimResult:
    decision: ClaimDecision
    attempt_number: int


class IdempotencyStoreError(RuntimeError):
    def __init__(self, reason_code: str = "IDEMPOTENCY_STORE_TEMPORARY_FAILURE") -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class IdempotencyStore:
    """SQLite operational ledger with one atomic owner per idempotency key."""

    def __init__(self, database_path: Path, *, max_attempts: int = 3) -> None:
        if not 1 <= max_attempts <= 10:
            raise ValueError("max_attempts must be between 1 and 10")
        self.database_path = Path(database_path)
        self.max_attempts = max_attempts
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database_path, timeout=5.0, isolation_level=None
        )
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        try:
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as connection:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS processing_ledger (
                        idempotency_key TEXT PRIMARY KEY,
                        correlation_id TEXT NOT NULL,
                        incident_number INTEGER NOT NULL,
                        processing_state TEXT NOT NULL,
                        attempt_count INTEGER NOT NULL,
                        started_at_utc TEXT NOT NULL,
                        updated_at_utc TEXT NOT NULL,
                        ended_at_utc TEXT,
                        analysis_hash TEXT,
                        comment_hash TEXT,
                        reason_code TEXT NOT NULL
                    )
                    """
                )
        except (OSError, sqlite3.Error):
            raise IdempotencyStoreError() from None

    def claim(self, message: DispatchMessage, *, now: datetime) -> ClaimResult:
        timestamp = _utc_text(now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT processing_state, attempt_count FROM processing_ledger "
                    "WHERE idempotency_key = ?",
                    (message.idempotency_key,),
                ).fetchone()
                if row is None:
                    connection.execute(
                        """
                        INSERT INTO processing_ledger (
                            idempotency_key, correlation_id, incident_number,
                            processing_state, attempt_count, started_at_utc,
                            updated_at_utc, reason_code
                        ) VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                        """,
                        (
                            message.idempotency_key,
                            str(message.correlation_id),
                            message.incident_number,
                            ProcessingState.CLAIMED.value,
                            timestamp,
                            timestamp,
                            "CLAIMED",
                        ),
                    )
                    connection.commit()
                    return ClaimResult(ClaimDecision.CLAIMED, 1)

                state = ProcessingState(row["processing_state"])
                attempts = int(row["attempt_count"])
                if state is ProcessingState.SUCCEEDED:
                    decision = ClaimDecision.ALREADY_PROCESSED
                elif state in {ProcessingState.CLAIMED, ProcessingState.PROCESSING}:
                    decision = ClaimDecision.ALREADY_IN_PROGRESS
                elif state is ProcessingState.FAILED_TERMINAL:
                    decision = ClaimDecision.FAILED_TERMINAL
                elif attempts >= self.max_attempts:
                    connection.execute(
                        "UPDATE processing_ledger SET processing_state = ?, "
                        "reason_code = ?, updated_at_utc = ?, ended_at_utc = ? "
                        "WHERE idempotency_key = ?",
                        (
                            ProcessingState.FAILED_TERMINAL.value,
                            "MAX_PROCESSING_ATTEMPTS_EXCEEDED",
                            timestamp,
                            timestamp,
                            message.idempotency_key,
                        ),
                    )
                    connection.commit()
                    return ClaimResult(ClaimDecision.ATTEMPTS_EXHAUSTED, attempts)
                else:
                    next_attempt = attempts + 1
                    connection.execute(
                        """
                        UPDATE processing_ledger SET correlation_id = ?,
                            incident_number = ?, processing_state = ?,
                            attempt_count = ?, started_at_utc = ?, updated_at_utc = ?,
                            ended_at_utc = NULL, analysis_hash = NULL,
                            comment_hash = NULL, reason_code = ?
                        WHERE idempotency_key = ?
                        """,
                        (
                            str(message.correlation_id),
                            message.incident_number,
                            ProcessingState.CLAIMED.value,
                            next_attempt,
                            timestamp,
                            timestamp,
                            "CLAIMED",
                            message.idempotency_key,
                        ),
                    )
                    connection.commit()
                    return ClaimResult(ClaimDecision.CLAIMED, next_attempt)
                connection.commit()
                return ClaimResult(decision, attempts)
        except (OSError, sqlite3.Error, ValueError):
            raise IdempotencyStoreError() from None

    def mark_processing(self, key: str, *, attempt_number: int, now: datetime) -> None:
        self._transition(
            key,
            attempt_number=attempt_number,
            state=ProcessingState.PROCESSING,
            reason_code="PROCESSING",
            now=now,
        )

    def finish(self, result: ProcessingResult) -> None:
        self._transition(
            result.idempotency_key,
            attempt_number=result.attempt_number,
            state=result.processing_state,
            reason_code=result.reason_code,
            now=result.ended_at_utc,
            analysis_hash=result.analysis_hash,
            comment_hash=result.comment_hash,
            ended=True,
        )

    def _transition(
        self,
        key: str,
        *,
        attempt_number: int,
        state: ProcessingState,
        reason_code: str,
        now: datetime,
        analysis_hash: str | None = None,
        comment_hash: str | None = None,
        ended: bool = False,
    ) -> None:
        timestamp = _utc_text(now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                cursor = connection.execute(
                    """
                    UPDATE processing_ledger SET processing_state = ?,
                        updated_at_utc = ?, ended_at_utc = ?, analysis_hash = ?,
                        comment_hash = ?, reason_code = ?
                    WHERE idempotency_key = ? AND attempt_count = ?
                    """,
                    (
                        state.value,
                        timestamp,
                        timestamp if ended else None,
                        analysis_hash,
                        comment_hash,
                        reason_code,
                        key,
                        attempt_number,
                    ),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    raise IdempotencyStoreError()
                connection.commit()
        except IdempotencyStoreError:
            raise
        except (OSError, sqlite3.Error):
            raise IdempotencyStoreError() from None

    def get(self, key: str) -> Mapping[str, Any] | None:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM processing_ledger WHERE idempotency_key = ?",
                    (key,),
                ).fetchone()
                return dict(row) if row is not None else None
        except (OSError, sqlite3.Error):
            raise IdempotencyStoreError() from None

    def reset_test_state(self) -> None:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM processing_ledger")
                connection.commit()
        except (OSError, sqlite3.Error):
            raise IdempotencyStoreError() from None


class WorkerReceiptWriter:
    """Atomically persist the sanitized processing result only."""

    def __init__(self, receipts_directory: Path) -> None:
        self.receipts_directory = Path(receipts_directory)

    def write(self, result: ProcessingResult) -> Path:
        payload = result.model_dump(mode="json", exclude_none=True)
        ensure_safe_artifact_content(payload)
        directory = self.receipts_directory / str(result.correlation_id)
        target = directory / "worker_receipt.json"
        temporary_name: str | None = None
        try:
            directory.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=directory,
                prefix=".worker_receipt.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                temporary_name = handle.name
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, target)
            return target
        except (OSError, TypeError, ValueError, ArtifactSecurityError):
            if temporary_name:
                try:
                    Path(temporary_name).unlink(missing_ok=True)
                except OSError:
                    pass
            raise ArtifactSecurityError("WORKER_RECEIPT_WRITE_FAILED") from None


@dataclass(frozen=True)
class ProcessorDependencies:
    idempotency_store: IdempotencyStore
    triage_runner: TriageRunner
    receipt_writer: ReceiptWriter
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


class TriageDependencyError(RuntimeError):
    """A sanitized dependency failure with an explicit retry policy."""

    def __init__(
        self,
        reason_code: str,
        *,
        retryable: bool,
        writeback_mode: Literal["disabled", "dry-run", "publish"] = "disabled",
        writeback_attempted: bool = False,
        comment_duplicate_detected: bool = False,
        comment_verification_passed: bool = False,
        publication_reason_code: str = "WRITEBACK_DISABLED",
        analysis_hash: str | None = None,
        comment_hash: str | None = None,
    ) -> None:
        self.reason_code = reason_code
        self.retryable = retryable
        self.writeback_mode = writeback_mode
        self.writeback_attempted = writeback_attempted
        self.comment_duplicate_detected = comment_duplicate_detected
        self.comment_verification_passed = comment_verification_passed
        self.publication_reason_code = publication_reason_code
        self.analysis_hash = analysis_hash
        self.comment_hash = comment_hash
        super().__init__(reason_code)


_RETRYABLE_REASON_CODES = frozenset(
    {
        "SENTINEL_TEMPORARY_FAILURE",
        "OLLAMA_UNAVAILABLE",
        "MODEL_INVOCATION_TIMEOUT",
        "FILESYSTEM_TEMPORARY_FAILURE",
        "IDEMPOTENCY_STORE_TEMPORARY_FAILURE",
        "WORKER_RECEIPT_WRITE_FAILED",
    }
)


def process_dispatch_message(
    raw_message: bytes | str,
    dependencies: ProcessorDependencies,
) -> ProcessingResult:
    """Validate, claim, execute, receipt, then finalize one dispatch message."""

    received_at = _safe_now(dependencies.clock)
    try:
        parsed = json.loads(raw_message)
        message = DispatchMessage.model_validate(parsed)
    except Exception:
        result = _invalid_dispatch_result(received_at, dependencies.clock)
        try:
            dependencies.receipt_writer.write(result)
        except Exception:
            pass
        return result

    try:
        claim = dependencies.idempotency_store.claim(message, now=received_at)
    except IdempotencyStoreError as error:
        return _result(
            message,
            state=ProcessingState.FAILED_RETRYABLE,
            reason_code=error.reason_code,
            attempt=0,
            started=received_at,
            ended=_safe_now(dependencies.clock),
        )

    if claim.decision is not ClaimDecision.CLAIMED:
        state, reason = {
            ClaimDecision.ALREADY_PROCESSED: (
                ProcessingState.SUCCEEDED,
                "ALREADY_PROCESSED",
            ),
            ClaimDecision.ALREADY_IN_PROGRESS: (
                ProcessingState.PROCESSING,
                "ALREADY_IN_PROGRESS",
            ),
            ClaimDecision.FAILED_TERMINAL: (
                ProcessingState.FAILED_TERMINAL,
                "ALREADY_FAILED_TERMINAL",
            ),
            ClaimDecision.ATTEMPTS_EXHAUSTED: (
                ProcessingState.FAILED_TERMINAL,
                "MAX_PROCESSING_ATTEMPTS_EXCEEDED",
            ),
        }[claim.decision]
        return _result(
            message,
            state=state,
            reason_code=reason,
            attempt=claim.attempt_number,
            started=received_at,
            ended=_safe_now(dependencies.clock),
        )

    attempt = claim.attempt_number
    try:
        dependencies.idempotency_store.mark_processing(
            message.idempotency_key,
            attempt_number=attempt,
            now=_safe_now(dependencies.clock),
        )
        execution = dependencies.triage_runner(message)
        if execution.sentinel_comment_published and not (
            execution.writeback_mode == "publish"
            and execution.writeback_attempted
            and execution.comment_verification_passed
            and execution.publication_reason_code == "COMMENT_PUBLISHED"
        ):
            raise TriageDependencyError(
                "PUBLICATION_NOT_ALLOWED", retryable=False
            )
        if execution.actions_executed_by_ai != "none":
            raise TriageDependencyError(
                "AUTONOMOUS_ACTION_CLAIMED", retryable=False
            )
        if not execution.ready or not execution.all_security_gates_passed:
            raise TriageDependencyError(
                execution.reason_code,
                retryable=execution.reason_code in _RETRYABLE_REASON_CODES,
            )
        result = _result(
            message,
            state=ProcessingState.SUCCEEDED,
            reason_code=(
                execution.publication_reason_code
                if execution.publication_reason_code
                in {"COMMENT_PUBLISHED", "COMMENT_ALREADY_EXISTS"}
                else "PASSED"
            ),
            attempt=attempt,
            started=received_at,
            ended=_safe_now(dependencies.clock),
            analysis_hash=execution.analysis_hash,
            comment_hash=execution.comment_hash,
            writeback_mode=execution.writeback_mode,
            writeback_attempted=execution.writeback_attempted,
            sentinel_comment_published=execution.sentinel_comment_published,
            comment_duplicate_detected=execution.comment_duplicate_detected,
            comment_verification_passed=execution.comment_verification_passed,
            publication_reason_code=execution.publication_reason_code,
        )
    except TriageDependencyError as error:
        result = _result(
            message,
            state=(
                ProcessingState.FAILED_RETRYABLE
                if error.retryable
                else ProcessingState.FAILED_TERMINAL
            ),
            reason_code=error.reason_code,
            attempt=attempt,
            started=received_at,
            ended=_safe_now(dependencies.clock),
            writeback_mode=error.writeback_mode,
            writeback_attempted=error.writeback_attempted,
            comment_duplicate_detected=error.comment_duplicate_detected,
            comment_verification_passed=error.comment_verification_passed,
            publication_reason_code=error.publication_reason_code,
            analysis_hash=error.analysis_hash,
            comment_hash=error.comment_hash,
        )
    except IdempotencyStoreError as error:
        result = _result(
            message,
            state=ProcessingState.FAILED_RETRYABLE,
            reason_code=error.reason_code,
            attempt=attempt,
            started=received_at,
            ended=_safe_now(dependencies.clock),
        )
    except Exception as error:
        reason_code, retryable = classify_processing_exception(error)
        result = _result(
            message,
            state=(
                ProcessingState.FAILED_RETRYABLE
                if retryable
                else ProcessingState.FAILED_TERMINAL
            ),
            reason_code=reason_code,
            attempt=attempt,
            started=received_at,
            ended=_safe_now(dependencies.clock),
        )

    try:
        dependencies.receipt_writer.write(result)
    except Exception:
        result = _result(
            message,
            state=ProcessingState.FAILED_RETRYABLE,
            reason_code="WORKER_RECEIPT_WRITE_FAILED",
            attempt=attempt,
            started=received_at,
            ended=_safe_now(dependencies.clock),
        )

    try:
        dependencies.idempotency_store.finish(result)
    except IdempotencyStoreError:
        result = _result(
            message,
            state=ProcessingState.FAILED_RETRYABLE,
            reason_code="IDEMPOTENCY_STORE_TEMPORARY_FAILURE",
            attempt=attempt,
            started=received_at,
            ended=_safe_now(dependencies.clock),
        )
        # Correct a receipt that may already describe success. Both follow-up
        # operations are best-effort because the ledger failure itself is the
        # retryable outcome; neither exception may disclose raw local details.
        try:
            dependencies.receipt_writer.write(result)
        except Exception:
            pass
        try:
            dependencies.idempotency_store.finish(result)
        except IdempotencyStoreError:
            pass
    return result


def classify_processing_exception(error: Exception) -> tuple[str, bool]:
    """Return a stable classification without inspecting exception messages."""

    reason = getattr(error, "reason_code", None)
    safe_reason = (
        reason
        if isinstance(reason, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{1,79}", reason)
        else "TRIAGE_DEPENDENCY_FAILED"
    )
    transient = getattr(error, "transient", None)
    if isinstance(transient, bool):
        return safe_reason, transient
    retryable = getattr(error, "retryable", None)
    if isinstance(retryable, bool):
        return safe_reason, retryable
    if isinstance(error, TimeoutError):
        return "MODEL_INVOCATION_TIMEOUT", True
    return safe_reason, safe_reason in _RETRYABLE_REASON_CODES


def _result(
    message: DispatchMessage,
    *,
    state: ProcessingState,
    reason_code: str,
    attempt: int,
    started: datetime,
    ended: datetime,
    analysis_hash: str | None = None,
    comment_hash: str | None = None,
    writeback_mode: Literal["disabled", "dry-run", "publish"] = "disabled",
    writeback_attempted: bool = False,
    sentinel_comment_published: bool = False,
    comment_duplicate_detected: bool = False,
    comment_verification_passed: bool = False,
    publication_reason_code: str = "WRITEBACK_DISABLED",
) -> ProcessingResult:
    return ProcessingResult(
        correlation_id=message.correlation_id,
        idempotency_key=message.idempotency_key,
        incident_number=message.incident_number,
        processing_state=state,
        reason_code=reason_code,
        attempt_number=attempt,
        started_at_utc=started,
        ended_at_utc=ended,
        analysis_hash=analysis_hash,
        comment_hash=comment_hash,
        writeback_mode=writeback_mode,
        writeback_attempted=writeback_attempted,
        sentinel_comment_published=sentinel_comment_published,
        comment_duplicate_detected=comment_duplicate_detected,
        comment_verification_passed=comment_verification_passed,
        publication_reason_code=publication_reason_code,
    )


def _invalid_dispatch_result(
    started: datetime, clock: Callable[[], datetime]
) -> ProcessingResult:
    return ProcessingResult(
        correlation_id=uuid4(),
        idempotency_key="0" * 64,
        incident_number=0,
        processing_state=ProcessingState.FAILED_TERMINAL,
        reason_code="DISPATCH_CONTRACT_INVALID",
        attempt_number=0,
        started_at_utc=started,
        ended_at_utc=_safe_now(clock),
    )


def _safe_now(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _utc_text(value: datetime) -> str:
    return _safe_now(lambda: value).isoformat().replace("+00:00", "Z")
