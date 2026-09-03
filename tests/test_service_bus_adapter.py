import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest

from soc_ai.config import ConfigurationError, ServiceBusConfig, load_service_bus_config
from soc_ai.message_processor import ProcessingResult, ProcessingState
from soc_ai.service_bus_adapter import (
    ServiceBusAdapterError,
    ServiceBusSDK,
    SettlementAction,
    TransportReceiptWriter,
    create_service_bus_credential,
    process_received_message,
    read_bounded_utf8_body,
    receive_and_process_once,
)


NOW = datetime(2026, 9, 3, 12, 0, tzinfo=timezone.utc)
CORRELATION = UUID("99999999-8888-4777-8666-555555555555")


def config(**updates) -> ServiceBusConfig:
    values = {
        "namespace": "synthetic.servicebus.windows.net",
        "queue_name": "soc-ai-triage",
        "auth_mode": "azure-cli",
        "max_wait_seconds": 20,
        "max_delivery_attempts": 3,
        "lock_renewal_seconds": 300,
        "max_message_bytes": 65536,
    }
    values.update(updates)
    return ServiceBusConfig.model_validate(values)


def result(state=ProcessingState.SUCCEEDED, reason="PASSED") -> ProcessingResult:
    return ProcessingResult(
        correlation_id=CORRELATION,
        idempotency_key="a" * 64,
        incident_number=42,
        processing_state=state,
        reason_code=reason,
        attempt_number=1,
        started_at_utc=NOW,
        ended_at_utc=NOW,
    )


class Message:
    def __init__(self, body=b"{}", delivery_count=1) -> None:
        self.body = (body,)
        self.delivery_count = delivery_count


class Receiver:
    def __init__(self, *, fail_action=None) -> None:
        self.actions = []
        self.fail_action = fail_action

    def _action(self, name, message, kwargs=None):
        del message
        self.actions.append((name, kwargs or {}))
        if self.fail_action == name:
            raise RuntimeError("raw-sensitive-settlement-error")

    def complete_message(self, message):
        self._action("complete", message)

    def abandon_message(self, message):
        self._action("abandon", message)

    def dead_letter_message(self, message, **kwargs):
        self._action("dead_letter", message, kwargs)


class Renewer:
    instances = []

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.registered = []
        self.closed = False
        self.__class__.instances.append(self)

    def register(self, receiver, message, **kwargs):
        self.registered.append((receiver, message, kwargs))

    def close(self):
        self.closed = True


def process(
    tmp_path: Path,
    processor,
    *,
    message=None,
    receiver=None,
    selected_config=None,
    output=None,
):
    Renewer.instances.clear()
    return process_received_message(
        message=message or Message(),
        receiver=receiver or Receiver(),
        config=selected_config or config(),
        processor=processor,
        auto_lock_renewer_type=Renewer,
        receipt_writer=TransportReceiptWriter(tmp_path / "receipts"),
        output=(output if output is not None else lambda text: None),
        clock=lambda: NOW,
    )


@pytest.mark.parametrize(
    "namespace",
    [
        "https://synthetic.servicebus.windows.net",
        "synthetic.example.invalid",
        "synthetic.servicebus.windows.net/path",
        "synthetic.servicebus.windows.net:443",
    ],
)
def test_invalid_namespace_is_rejected_without_value_disclosure(namespace) -> None:
    with pytest.raises(ConfigurationError) as captured:
        load_service_bus_config({"SOC_AI_SERVICE_BUS_NAMESPACE": namespace})
    assert str(captured.value) == (
        "Invalid configuration variable: SOC_AI_SERVICE_BUS_NAMESPACE"
    )
    assert namespace not in str(captured.value)


@pytest.mark.parametrize("queue", ["bad queue", "/leading", "trailing/", "bad?name", "a//b"])
def test_invalid_queue_name_is_rejected(queue) -> None:
    with pytest.raises(ConfigurationError) as captured:
        load_service_bus_config(
            {
                "SOC_AI_SERVICE_BUS_NAMESPACE": "synthetic.servicebus.windows.net",
                "SOC_AI_SERVICE_BUS_QUEUE": queue,
            }
        )
    assert str(captured.value) == (
        "Invalid configuration variable: SOC_AI_SERVICE_BUS_QUEUE"
    )


def test_service_bus_configuration_defaults_and_repr_are_safe() -> None:
    loaded = load_service_bus_config(
        {"SOC_AI_SERVICE_BUS_NAMESPACE": "Synthetic.ServiceBus.Windows.Net"}
    )
    assert loaded.namespace == "synthetic.servicebus.windows.net"
    assert loaded.queue_name == "soc-ai-triage"
    assert loaded.max_wait_seconds == 20
    assert loaded.max_delivery_attempts == 3
    assert loaded.lock_renewal_seconds == 300
    assert loaded.max_message_bytes == 65536
    assert "synthetic" not in repr(loaded)


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS", "0"),
        ("SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS", "301"),
        ("SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS", "11"),
        ("SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS", "59"),
        ("SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS", "901"),
        ("SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES", "1023"),
        ("SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES", "262145"),
        ("SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES", "1.5"),
    ],
)
def test_bounded_service_bus_configuration(variable, value) -> None:
    with pytest.raises(ConfigurationError) as captured:
        load_service_bus_config(
            {
                "SOC_AI_SERVICE_BUS_NAMESPACE": "synthetic.servicebus.windows.net",
                variable: value,
            }
        )
    assert str(captured.value) == f"Invalid configuration variable: {variable}"


def test_credential_mode_selects_azure_cli_or_managed_identity() -> None:
    events = []

    class Cli:
        def __init__(self):
            events.append("cli")

    class Managed:
        def __init__(self):
            events.append("managed")

    assert isinstance(create_service_bus_credential("azure-cli", credential_types=(Cli, Managed)), Cli)
    assert isinstance(create_service_bus_credential("managed-identity", credential_types=(Cli, Managed)), Managed)
    assert events == ["cli", "managed"]


def test_body_size_is_checked_before_processing() -> None:
    with pytest.raises(ServiceBusAdapterError) as captured:
        read_bounded_utf8_body(Message(b"x" * 11), max_message_bytes=10)
    assert captured.value.reason_code == "MESSAGE_SIZE_EXCEEDED"


def test_invalid_utf8_is_rejected() -> None:
    with pytest.raises(ServiceBusAdapterError) as captured:
        read_bounded_utf8_body(Message(b"\xff"), max_message_bytes=1024)
    assert captured.value.reason_code == "MESSAGE_UTF8_INVALID"


@pytest.mark.parametrize(
    ("body", "reason"),
    [(b"x" * 1025, "MESSAGE_SIZE_EXCEEDED"), (b"\xff", "MESSAGE_UTF8_INVALID")],
    ids=("oversize", "invalid-utf8"),
)
def test_invalid_body_is_dead_lettered_before_processor(tmp_path, body, reason) -> None:
    calls = []
    receiver = Receiver()
    receipt = process(
        tmp_path,
        lambda raw: calls.append(raw),
        message=Message(body),
        receiver=receiver,
        selected_config=config(max_message_bytes=1024),
    )
    assert calls == []
    assert receipt.processor_reason_code == reason
    assert receiver.actions[0][0] == "dead_letter"


@pytest.mark.parametrize(
    ("state", "reason", "delivery", "action"),
    [
        (ProcessingState.SUCCEEDED, "PASSED", 1, "complete"),
        (ProcessingState.SUCCEEDED, "ALREADY_PROCESSED", 1, "complete"),
        (ProcessingState.FAILED_RETRYABLE, "OLLAMA_UNAVAILABLE", 2, "abandon"),
        (ProcessingState.FAILED_RETRYABLE, "OLLAMA_UNAVAILABLE", 3, "dead_letter"),
        (ProcessingState.FAILED_TERMINAL, "DISPATCH_CONTRACT_INVALID", 1, "dead_letter"),
        (ProcessingState.PROCESSING, "ALREADY_IN_PROGRESS", 1, "abandon"),
    ],
)
def test_settlement_matrix(tmp_path, state, reason, delivery, action) -> None:
    receiver = Receiver()
    receipt = process(
        tmp_path,
        lambda raw: result(state, reason),
        message=Message(delivery_count=delivery),
        receiver=receiver,
    )
    assert receiver.actions[0][0] == action
    assert receipt.settlement_succeeded is True
    if action == "dead_letter":
        assert receiver.actions[0][1] == {
            "reason": reason,
            "error_description": "Message rejected by automated advisory triage policy.",
        }


def test_invalid_json_is_passed_to_existing_processor_and_dead_lettered(tmp_path) -> None:
    called = []

    def processor(raw):
        called.append(raw)
        return result(ProcessingState.FAILED_TERMINAL, "DISPATCH_CONTRACT_INVALID")

    receiver = Receiver()
    receipt = process(tmp_path, processor, message=Message(b"{"), receiver=receiver)
    assert called == [b"{"]
    assert receipt.correlation_id is None
    assert receiver.actions[0][0] == "dead_letter"


def test_unexpected_processor_exception_is_abandoned_safely(tmp_path) -> None:
    receiver = Receiver()
    output = []

    def processor(raw):
        del raw
        raise RuntimeError("raw-message-and-secret")

    receipt = process(tmp_path, processor, receiver=receiver, output=output.append)
    assert receipt.processor_reason_code == "PROCESSOR_INTERNAL_FAILURE"
    assert receipt.settlement_action is SettlementAction.ABANDON
    assert all("raw-message-and-secret" not in line for line in output)


def test_lock_renewal_is_registered_and_closed(tmp_path) -> None:
    process(tmp_path, lambda raw: result())
    renewer = Renewer.instances[0]
    assert renewer.kwargs == {"max_lock_renewal_duration": 300}
    assert renewer.registered[0][2] == {"max_lock_renewal_duration": 300}
    assert renewer.closed is True


def test_settlement_failure_is_recorded_without_false_completion(tmp_path) -> None:
    receiver = Receiver(fail_action="complete")
    output = []
    receipt = process(tmp_path, lambda raw: result(), receiver=receiver, output=output.append)
    assert receipt.processor_state is ProcessingState.SUCCEEDED
    assert receipt.settlement_action is SettlementAction.COMPLETE
    assert receipt.settlement_succeeded is False
    assert output[-1] == "[FAIL] SERVICE_BUS_SETTLEMENT_FAILED"
    assert all("raw-sensitive-settlement-error" not in line for line in output)


def test_transport_receipt_contains_only_allowlisted_metadata(tmp_path) -> None:
    secret = "secret-message-body-never-store"
    output = []
    receipt = process(
        tmp_path,
        lambda raw: result(),
        message=Message(secret.encode()),
        output=output.append,
    )
    path = next((tmp_path / "receipts").glob("transport_receipt_*.json"))
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(payload) == set(receipt.model_dump(mode="json", exclude_none=True))
    assert secret not in path.read_text(encoding="utf-8")
    assert all(secret not in line for line in output)
    assert payload["sentinel_comment_published"] is False
    assert payload["actions_executed_by_ai"] == "none"


def test_peek_lock_single_receive_and_all_resources_close(tmp_path) -> None:
    events = {}

    class Credential:
        closed = False

        def close(self):
            self.closed = True

    credential = Credential()

    class ContextReceiver(Receiver):
        def __init__(self, **kwargs):
            super().__init__()
            events["receiver_kwargs"] = kwargs
            self.closed = False

        def __enter__(self):
            events["receiver"] = self
            return self

        def __exit__(self, *args):
            self.closed = True

        def receive_messages(self, **kwargs):
            events["receive_kwargs"] = kwargs
            return [Message()]

    class Client:
        def __init__(self, **kwargs):
            events["client_kwargs"] = kwargs
            self.closed = False

        def __enter__(self):
            events["client"] = self
            return self

        def __exit__(self, *args):
            self.closed = True

        def get_queue_receiver(self, **kwargs):
            return ContextReceiver(**kwargs)

    sdk = ServiceBusSDK(Client, Renewer, "SYNTHETIC_PEEK_LOCK")
    receipt = receive_and_process_once(
        config=config(),
        processor=lambda raw: result(),
        receipt_writer=TransportReceiptWriter(tmp_path / "receipts"),
        sdk=sdk,
        credential_factory=lambda mode: credential,
        output=lambda line: None,
    )
    assert receipt is not None
    assert events["receiver_kwargs"] == {
        "queue_name": "soc-ai-triage",
        "receive_mode": "SYNTHETIC_PEEK_LOCK",
        "prefetch_count": 0,
    }
    assert events["receive_kwargs"] == {"max_message_count": 1, "max_wait_time": 20}
    assert events["receiver"].closed is True
    assert events["client"].closed is True
    assert credential.closed is True
