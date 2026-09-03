"""Azure Service Bus Peek-Lock transport for the queue-independent processor."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from time import monotonic
from typing import Any, Literal, Protocol
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .config import ServiceBusConfig
from .message_processor import ProcessingResult, ProcessingState
from .runtime_artifacts import ArtifactSecurityError, ensure_safe_artifact_content


class ServiceBusAdapterError(RuntimeError):
    """Safe transport error containing a stable code only."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class SettlementAction(str, Enum):
    COMPLETE = "COMPLETE"
    ABANDON = "ABANDON"
    DEAD_LETTER = "DEAD_LETTER"


class TransportReceipt(BaseModel):
    """Sanitized record of one delivery and its attempted settlement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    correlation_id: UUID | None = None
    incident_number: int | None = Field(default=None, gt=0)
    delivery_count: int = Field(ge=0)
    processor_state: ProcessingState
    processor_reason_code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,79}$")
    settlement_action: SettlementAction
    settlement_succeeded: bool
    started_at_utc: AwareDatetime
    ended_at_utc: AwareDatetime
    actions_executed_by_ai: Literal["none"] = "none"
    sentinel_comment_published: Literal[False] = False


class TransportReceiptWriter:
    def __init__(self, receipts_directory: Path) -> None:
        self.receipts_directory = Path(receipts_directory)

    def write(self, receipt: TransportReceipt) -> Path:
        payload = receipt.model_dump(mode="json", exclude_none=True)
        ensure_safe_artifact_content(payload)
        target_directory = self.receipts_directory
        target = target_directory / f"transport_receipt_{uuid4()}.json"
        temporary_name: str | None = None
        try:
            target_directory.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=target_directory,
                prefix=".transport_receipt.",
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
            raise ServiceBusAdapterError("TRANSPORT_RECEIPT_WRITE_FAILED") from None


class MessageProcessor(Protocol):
    def __call__(self, raw_message: bytes | str) -> ProcessingResult: ...


@dataclass(frozen=True)
class ServiceBusSDK:
    client_type: type[Any]
    auto_lock_renewer_type: type[Any]
    peek_lock_mode: Any


def load_service_bus_sdk() -> ServiceBusSDK:
    try:
        from azure.servicebus import ServiceBusClient, ServiceBusReceiveMode
        from azure.servicebus import AutoLockRenewer

        return ServiceBusSDK(
            client_type=ServiceBusClient,
            auto_lock_renewer_type=AutoLockRenewer,
            peek_lock_mode=ServiceBusReceiveMode.PEEK_LOCK,
        )
    except Exception:
        raise ServiceBusAdapterError("SERVICE_BUS_SDK_UNAVAILABLE") from None


def _load_credential_types() -> tuple[type[Any], type[Any]]:
    try:
        from azure.identity import AzureCliCredential, ManagedIdentityCredential

        return AzureCliCredential, ManagedIdentityCredential
    except Exception:
        raise ServiceBusAdapterError("SERVICE_BUS_AUTHENTICATION_FAILED") from None


def create_service_bus_credential(
    auth_mode: str,
    *,
    credential_types: tuple[type[Any], type[Any]] | None = None,
) -> Any:
    """Construct a token credential only; connection strings and SAS are absent."""

    try:
        azure_cli_type, managed_identity_type = (
            _load_credential_types() if credential_types is None else credential_types
        )
        if auth_mode == "azure-cli":
            return azure_cli_type()
        if auth_mode == "managed-identity":
            return managed_identity_type()
    except ServiceBusAdapterError:
        raise
    except Exception:
        raise ServiceBusAdapterError("SERVICE_BUS_AUTHENTICATION_FAILED") from None
    raise ServiceBusAdapterError("SERVICE_BUS_AUTHENTICATION_FAILED")


def read_bounded_utf8_body(message: Any, *, max_message_bytes: int) -> bytes:
    """Collect an SDK body with a hard byte bound, then require strict UTF-8."""

    body = getattr(message, "body", None)
    if isinstance(body, (bytes, bytearray, memoryview)):
        chunks: Iterable[Any] = (body,)
    elif body is not None and not isinstance(body, str):
        try:
            chunks = iter(body)
        except TypeError:
            raise ServiceBusAdapterError("MESSAGE_BODY_INVALID") from None
    else:
        raise ServiceBusAdapterError("MESSAGE_BODY_INVALID")

    collected = bytearray()
    try:
        for chunk in chunks:
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise ServiceBusAdapterError("MESSAGE_BODY_INVALID")
            collected.extend(bytes(chunk))
            if len(collected) > max_message_bytes:
                raise ServiceBusAdapterError("MESSAGE_SIZE_EXCEEDED")
        bytes(collected).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ServiceBusAdapterError("MESSAGE_UTF8_INVALID") from None
    return bytes(collected)


def process_received_message(
    *,
    message: Any,
    receiver: Any,
    config: ServiceBusConfig,
    processor: MessageProcessor,
    auto_lock_renewer_type: type[Any],
    receipt_writer: TransportReceiptWriter,
    output: Callable[[str], None] = print,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> TransportReceipt:
    """Process and settle one locked message without exposing its body."""

    started_at = _safe_now(clock)
    started_clock = monotonic()
    delivery_count = _delivery_count(message)
    renewer = None
    result: ProcessingResult | None = None
    try:
        renewer = auto_lock_renewer_type(
            max_lock_renewal_duration=config.lock_renewal_seconds
        )
        renewer.register(
            receiver,
            message,
            max_lock_renewal_duration=config.lock_renewal_seconds,
        )
        body = read_bounded_utf8_body(
            message, max_message_bytes=config.max_message_bytes
        )
        result = processor(body)
        state = result.processing_state
        reason_code = result.reason_code
    except ServiceBusAdapterError as error:
        state = ProcessingState.FAILED_TERMINAL
        reason_code = error.reason_code
    except Exception:
        state = ProcessingState.FAILED_RETRYABLE
        reason_code = "PROCESSOR_INTERNAL_FAILURE"
    finally:
        if renewer is not None:
            try:
                renewer.close()
            except Exception:
                pass

    action = _select_settlement(state, reason_code, delivery_count, config)
    settlement_succeeded = _settle(
        receiver=receiver,
        message=message,
        action=action,
        reason_code=reason_code,
    )
    correlation_id = None
    incident_number = None
    if result is not None and result.reason_code != "DISPATCH_CONTRACT_INVALID":
        correlation_id = result.correlation_id
        incident_number = result.incident_number or None
    receipt = TransportReceipt(
        correlation_id=correlation_id,
        incident_number=incident_number,
        delivery_count=delivery_count,
        processor_state=state,
        processor_reason_code=reason_code,
        settlement_action=action,
        settlement_succeeded=settlement_succeeded,
        started_at_utc=started_at,
        ended_at_utc=_safe_now(clock),
    )
    receipt_writer.write(receipt)
    duration = _duration_bucket(monotonic() - started_clock)
    status = "PASS" if settlement_succeeded else "FAIL"
    output(
        f"[{status}] SERVICE_BUS_DELIVERY - {state.value} - {reason_code} - "
        f"{action.value} - duration={duration}"
    )
    if not settlement_succeeded:
        output("[FAIL] SERVICE_BUS_SETTLEMENT_FAILED")
    return receipt


def receive_and_process_once(
    *,
    config: ServiceBusConfig,
    processor: MessageProcessor,
    receipt_writer: TransportReceiptWriter,
    sdk: ServiceBusSDK | None = None,
    credential_factory: Callable[[str], Any] = create_service_bus_credential,
    output: Callable[[str], None] = print,
) -> TransportReceipt | None:
    """Open bounded resources, receive at most one Peek-Lock message, and close."""

    selected_sdk = load_service_bus_sdk() if sdk is None else sdk
    credential = None
    try:
        credential = credential_factory(config.auth_mode)
        with selected_sdk.client_type(
            fully_qualified_namespace=config.namespace,
            credential=credential,
            logging_enable=False,
        ) as client:
            with client.get_queue_receiver(
                queue_name=config.queue_name,
                receive_mode=selected_sdk.peek_lock_mode,
                prefetch_count=0,
            ) as receiver:
                messages = receiver.receive_messages(
                    max_message_count=1,
                    max_wait_time=config.max_wait_seconds,
                )
                if not messages:
                    output("[PASS] SERVICE_BUS_NO_MESSAGE")
                    return None
                return process_received_message(
                    message=messages[0],
                    receiver=receiver,
                    config=config,
                    processor=processor,
                    auto_lock_renewer_type=selected_sdk.auto_lock_renewer_type,
                    receipt_writer=receipt_writer,
                    output=output,
                )
    except ServiceBusAdapterError:
        raise
    except Exception:
        raise ServiceBusAdapterError("SERVICE_BUS_RECEIVE_FAILED") from None
    finally:
        if credential is not None and hasattr(credential, "close"):
            try:
                credential.close()
            except Exception:
                pass


def _select_settlement(
    state: ProcessingState,
    reason_code: str,
    delivery_count: int,
    config: ServiceBusConfig,
) -> SettlementAction:
    if state is ProcessingState.SUCCEEDED and reason_code in {
        "PASSED",
        "ALREADY_PROCESSED",
    }:
        return SettlementAction.COMPLETE
    if state is ProcessingState.FAILED_TERMINAL:
        return SettlementAction.DEAD_LETTER
    if state is ProcessingState.FAILED_RETRYABLE:
        return (
            SettlementAction.DEAD_LETTER
            if delivery_count >= config.max_delivery_attempts
            else SettlementAction.ABANDON
        )
    if state is ProcessingState.PROCESSING and reason_code == "ALREADY_IN_PROGRESS":
        return SettlementAction.ABANDON
    return SettlementAction.ABANDON


def _settle(
    *, receiver: Any, message: Any, action: SettlementAction, reason_code: str
) -> bool:
    try:
        if action is SettlementAction.COMPLETE:
            receiver.complete_message(message)
        elif action is SettlementAction.ABANDON:
            receiver.abandon_message(message)
        else:
            receiver.dead_letter_message(
                message,
                reason=reason_code,
                error_description="Message rejected by automated advisory triage policy.",
            )
        return True
    except Exception:
        return False


def _delivery_count(message: Any) -> int:
    value = getattr(message, "delivery_count", 0)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _safe_now(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _duration_bucket(elapsed: float) -> str:
    if elapsed < 1:
        return "under-1-second"
    if elapsed < 10:
        return "1-10-seconds"
    if elapsed < 60:
        return "10-60-seconds"
    return "over-60-seconds"
