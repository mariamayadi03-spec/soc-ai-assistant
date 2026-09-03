import copy
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest

from soc_ai.analysis_models import AIAnalysis
from soc_ai.config import LiveAIDryRunConfig, SentinelWritebackConfig, ServiceBusConfig
from soc_ai.live_triage_runner import LiveTriageRunner
from soc_ai.message_processor import (
    IdempotencyStore,
    ProcessorDependencies,
    TriageDependencyError,
    WorkerReceiptWriter,
    process_dispatch_message,
)
from soc_ai.models import DispatchMessage
from soc_ai.rag_service import RAGResult, RetrievedChunk
from soc_ai.sentinel_types import SentinelTransientError
from soc_ai.sentinel_comment_publisher import PublicationResult
from soc_ai.service_bus_adapter import TransportReceiptWriter, process_received_message


FIXTURES = Path(__file__).parent / "fixtures"
INCIDENT_ID = "11111111-2222-4333-8444-555555555555"
RULE_ID = "99999999-8888-4777-8666-555555555555"


def fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def config(tmp_path: Path) -> LiveAIDryRunConfig:
    return LiveAIDryRunConfig(
        subscription_id=UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
        resource_group="synthetic-rg",
        workspace_name="synthetic-workspace",
        workspace_alias="synthetic-alias",
        approved_rule_id=UUID(RULE_ID),
        chat_model="synthetic-chat",
        embedding_model="synthetic-embedding",
        ollama_endpoint="http://127.0.0.1:11434",
        ollama_timeout_seconds=180,
        knowledge_base_directory=tmp_path / "knowledge_base",
        runtime_directory=tmp_path / ".runtime",
    )


def dispatch() -> DispatchMessage:
    value = fixture("synthetic_dispatch_message.json")
    value["incident_number"] = 168
    return DispatchMessage.model_validate(value)


class Client:
    def get_incident(self, name):
        return copy.deepcopy(fixture("sentinel_incident_response.json"))

    def list_incident_alerts(self, name):
        return copy.deepcopy(fixture("sentinel_alerts_response.json"))

    def list_incident_entities(self, name):
        return copy.deepcopy(fixture("sentinel_entities_response.json"))

    def list_incident_comments(self, name):
        return copy.deepcopy(fixture("sentinel_comments_response.json"))


class RAG:
    def retrieve(self, incident):
        return RAGResult(
            chunks=[
                RetrievedChunk(
                    chunk_id="chunk-" + "a" * 20,
                    document_id="doc-" + "b" * 20,
                    source="knowledge_base/runbooks/synthetic.md",
                    heading="Investigation",
                    content="Approved TA0011 Command and Control guidance.",
                    score=1.0,
                )
            ],
            citation_allowlist=[
                ("knowledge_base/runbooks/synthetic.md", "Investigation")
            ],
            quarantine_findings=[],
        )


class Chat:
    def __init__(self, *, unknown_entity=False) -> None:
        self.unknown_entity = unknown_entity

    def generate_analysis(self, **kwargs):
        value = fixture("valid_ai_analysis.json")
        value["key_entities"][0] = {
            "entity_type": "ip",
            "value": "192.0.2.250" if self.unknown_entity else "203.0.113.10",
            "role": "source",
        }
        return AIAnalysis.model_validate(value)


def runner(tmp_path: Path, *, client=None, chat=None, **runner_options) -> LiveTriageRunner:
    prompt = tmp_path / "system.txt"
    prompt.write_text("Return grounded advisory JSON only.", encoding="utf-8")
    return LiveTriageRunner(
        config=config(tmp_path),
        system_prompt_path=prompt,
        credential_factory=lambda mode: object(),
        transport_factory=lambda: object(),
        client_factory=lambda **kwargs: client or Client(),
        embedding_factory=lambda **kwargs: object(),
        rag_factory=lambda **kwargs: RAG(),
        chat_factory=lambda **kwargs: chat or Chat(),
        ollama_check_factory=lambda **kwargs: SimpleNamespace(
            backend=object(),
            chat_model=kwargs["chat_model"],
            embedding_model=kwargs["embedding_model"],
        ),
        **runner_options,
    )


def test_real_triage_runner_composes_validated_live_pipeline_with_mocks(tmp_path) -> None:
    result = runner(tmp_path)(dispatch())
    assert result.ready is True
    assert result.all_security_gates_passed is True
    assert result.reason_code == "PASSED"
    assert result.analysis_hash is not None
    assert result.comment_hash is not None
    assert result.sentinel_comment_published is False
    assert result.actions_executed_by_ai == "none"


def test_existing_sentinel_comment_does_not_short_circuit_message_idempotency(
    tmp_path,
) -> None:
    result = runner(tmp_path)(dispatch())
    assert result.reason_code == "PASSED"
    assert result.ready is True
    assert result.sentinel_comment_published is False


def test_live_transient_sentinel_failure_is_retryable(tmp_path) -> None:
    class TemporaryClient(Client):
        def get_incident(self, name):
            raise SentinelTransientError("SENTINEL_HTTP_503", transient=True)

    with pytest.raises(TriageDependencyError) as captured:
        runner(tmp_path, client=TemporaryClient())(dispatch())
    assert captured.value.reason_code == "SENTINEL_TEMPORARY_FAILURE"
    assert captured.value.retryable is True


def test_live_terminal_grounding_failure_is_not_retried_or_published(tmp_path) -> None:
    with pytest.raises(TriageDependencyError) as captured:
        runner(tmp_path, chat=Chat(unknown_entity=True))(dispatch())
    assert captured.value.reason_code == "ANALYSIS_VALIDATION_FAILED"
    assert captured.value.retryable is False
    assert "192.0.2.250" not in str(captured.value)


def test_live_runner_exposes_no_publication_method() -> None:
    public = {name for name in dir(LiveTriageRunner) if not name.startswith("_")}
    assert "publish" not in public
    assert "create_comment" not in public


def test_live_runner_returns_verified_publication_metadata(tmp_path) -> None:
    class Publisher:
        def publish(self, **kwargs):
            return PublicationResult(
                reason_code="COMMENT_PUBLISHED",
                writeback_mode="publish",
                writeback_attempted=True,
                sentinel_comment_published=True,
                comment_verification_passed=True,
            )

    result = runner(
        tmp_path,
        writeback_config=SentinelWritebackConfig(
            enabled=True, mode="publish", comment_marker="SOC-AI-TRIAGE-V2"
        ),
        publisher_factory=lambda **kwargs: Publisher(),
    )(dispatch())
    assert result.reason_code == "COMMENT_PUBLISHED"
    assert result.sentinel_comment_published is True
    assert result.actions_executed_by_ai == "none"


def test_live_runner_propagates_sanitized_retryable_publication_failure(
    tmp_path,
) -> None:
    class Publisher:
        def publish(self, **kwargs):
            return PublicationResult(
                reason_code="COMMENT_PUBLICATION_RETRYABLE_FAILURE",
                writeback_mode="publish",
                writeback_attempted=True,
                retryable=True,
            )

    with pytest.raises(TriageDependencyError) as captured:
        runner(
            tmp_path,
            writeback_config=SentinelWritebackConfig(
                enabled=True, mode="publish", comment_marker="SOC-AI-TRIAGE-V2"
            ),
            publisher_factory=lambda **kwargs: Publisher(),
        )(dispatch())
    assert captured.value.reason_code == "COMMENT_PUBLICATION_RETRYABLE_FAILURE"
    assert captured.value.retryable is True
    assert captured.value.writeback_attempted is True


@pytest.mark.parametrize(
    ("triage_dependency", "expected_action"),
    [
        ("ready", "complete"),
        (TriageDependencyError("SENTINEL_TEMPORARY_FAILURE", retryable=True), "abandon"),
        (TriageDependencyError("ANALYSIS_VALIDATION_FAILED", retryable=False), "dead_letter"),
    ],
)
def test_live_outcome_drives_transport_settlement(
    tmp_path: Path, triage_dependency, expected_action: str
) -> None:
    selected_runner = runner(tmp_path) if triage_dependency == "ready" else None

    def triage(message):
        if selected_runner is not None:
            return selected_runner(message)
        raise triage_dependency

    processor_dependencies = ProcessorDependencies(
        IdempotencyStore(tmp_path / "worker" / "idempotency.sqlite3"),
        triage,
        WorkerReceiptWriter(tmp_path / "worker" / "receipts"),
    )

    class Message:
        body = (json.dumps(dispatch().model_dump(mode="json")).encode("utf-8"),)
        delivery_count = 1

    class Receiver:
        actions = []

        def complete_message(self, message):
            self.actions.append("complete")

        def abandon_message(self, message):
            self.actions.append("abandon")

        def dead_letter_message(self, message, **kwargs):
            self.actions.append("dead_letter")

    class Renewer:
        def __init__(self, **kwargs):
            pass

        def register(self, *args, **kwargs):
            pass

        def close(self):
            pass

    receiver = Receiver()
    receipt = process_received_message(
        message=Message(),
        receiver=receiver,
        config=ServiceBusConfig(
            namespace="synthetic.servicebus.windows.net",
            queue_name="soc-ai-triage",
            auth_mode="azure-cli",
            max_wait_seconds=20,
            max_delivery_attempts=3,
            lock_renewal_seconds=300,
            max_message_bytes=65536,
        ),
        processor=lambda raw: process_dispatch_message(raw, processor_dependencies),
        auto_lock_renewer_type=Renewer,
        receipt_writer=TransportReceiptWriter(tmp_path / "transport"),
        output=lambda line: None,
    )
    assert receiver.actions == [expected_action]
    assert receipt.sentinel_comment_published is False
    assert receipt.actions_executed_by_ai == "none"
