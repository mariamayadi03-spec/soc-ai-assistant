import copy
import json
from pathlib import Path
from uuid import UUID

import pytest

from soc_ai.analysis_models import AIAnalysis
from soc_ai.config import SentinelWritebackConfig
from soc_ai.models import DispatchMessage
from soc_ai.rag_service import RAGResult, RetrievedChunk
from soc_ai.sentinel_adapter import retrieve_authorized_runtime_incident
from soc_ai.sentinel_comment_publisher import SentinelCommentPublisher
from soc_ai.sentinel_types import (
    AnalyticsRuleAuthorizationResult,
    SentinelAuthorizationError,
    SentinelTransientError,
)
from soc_ai.triage_orchestrator import TriageOrchestrator


FIXTURES = Path(__file__).parent / "fixtures"
RULE_ID = "99999999-8888-4777-8666-555555555555"


def fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class IncidentClient:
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
    def generate_analysis(self, **kwargs):
        value = fixture("valid_ai_analysis.json")
        value["key_entities"][0] = {
            "entity_type": "ip",
            "value": "203.0.113.10",
            "role": "source",
        }
        return AIAnalysis.model_validate(value)


def valid_context():
    dispatch_value = fixture("synthetic_dispatch_message.json")
    dispatch_value["incident_number"] = 168
    dispatch = DispatchMessage.model_validate(dispatch_value)
    authorized = retrieve_authorized_runtime_incident(
        dispatch,
        IncidentClient(),
        UUID(RULE_ID),
        workspace_alias="synthetic-alias",
    )
    triage = TriageOrchestrator(
        rag_service=RAG(), chat_model=Chat(), system_prompt="Synthetic safe prompt"
    ).analyze(authorized.sanitization_result.sanitized_incident)
    assert triage.outcome == "ready"
    return dispatch, authorized, triage


def writeback_config(mode: str) -> SentinelWritebackConfig:
    return SentinelWritebackConfig(
        enabled=mode != "disabled",
        mode=mode,
        comment_marker="SOC-AI-TRIAGE-V2",
    )


class CommentAPI:
    def __init__(self):
        self.comments = []
        self.by_id = {}
        self.put_calls = 0
        self.list_error = None
        self.put_error = None
        self.get_error = None
        self.verification_mismatch = False

    def list_incident_comments(self, incident_resource_name):
        if self.list_error:
            raise self.list_error
        return {"value": copy.deepcopy(self.comments)}

    def put_incident_comment(self, incident_resource_name, comment_id, message):
        self.put_calls += 1
        stored = {"name": str(comment_id), "properties": {"message": message}}
        self.comments.append(stored)
        self.by_id[str(comment_id)] = stored
        if self.put_error:
            raise self.put_error
        return copy.deepcopy(stored)

    def get_incident_comment(self, incident_resource_name, comment_id):
        if self.get_error:
            raise self.get_error
        if self.verification_mismatch:
            return {"properties": {"message": "different safe content"}}
        return copy.deepcopy(self.by_id[str(comment_id)])


def publish(mode="publish", api=None, context=None):
    dispatch, authorized, triage = context or valid_context()
    return SentinelCommentPublisher(
        config=writeback_config(mode), client=api
    ).publish(dispatch=dispatch, authorized=authorized, triage=triage)


def test_disabled_mode_never_calls_api() -> None:
    result = publish("disabled", api=None)
    assert result.reason_code == "WRITEBACK_DISABLED"
    assert result.writeback_attempted is False
    assert result.sentinel_comment_published is False


def test_dry_run_validates_but_never_publishes() -> None:
    api = CommentAPI()
    result = publish("dry-run", api=api)
    assert result.reason_code == "WRITEBACK_DRY_RUN"
    assert result.comment_verification_passed is True
    assert api.put_calls == 0


def test_successful_publication_has_trace_and_verifies() -> None:
    api = CommentAPI()
    dispatch, authorized, triage = valid_context()
    result = publish(api=api, context=(dispatch, authorized, triage))
    assert result.reason_code == "COMMENT_PUBLISHED"
    assert result.writeback_attempted is True
    assert result.sentinel_comment_published is True
    assert result.comment_verification_passed is True
    assert api.put_calls == 1
    message = api.comments[0]["properties"]["message"]
    assert "SOC-AI-TRIAGE-V2" in message
    assert f"Correlation ID: {dispatch.correlation_id}" in message
    assert f"Analysis SHA-256: {triage.validation_result.analysis_hash}" in message
    assert f"Comment SHA-256: {triage.comment_hash}" in message
    assert "/subscriptions/" not in message


def test_existing_equivalent_comment_is_successful_duplicate() -> None:
    api = CommentAPI()
    assert publish(api=api).reason_code == "COMMENT_PUBLISHED"
    duplicate = publish(api=api)
    assert duplicate.reason_code == "COMMENT_ALREADY_EXISTS"
    assert duplicate.comment_duplicate_detected is True
    assert duplicate.comment_verification_passed is True
    assert api.put_calls == 1


@pytest.mark.parametrize("failure", ["target", "rule", "security"])
def test_invalid_target_rule_or_security_gate_never_publishes(failure) -> None:
    dispatch, authorized, triage = valid_context()
    if failure == "target":
        authorized = authorized.model_copy(
            update={
                "runtime_incident": authorized.runtime_incident.model_copy(
                    update={"incident_number": dispatch.incident_number + 1}
                )
            }
        )
    elif failure == "rule":
        authorized = authorized.model_copy(
            update={
                "authorization": AnalyticsRuleAuthorizationResult(
                    authorized=False,
                    reason_code="APPROVED_RULE_NOT_PRESENT",
                )
            }
        )
    else:
        triage = triage.model_copy(update={"outcome": "rejected"})
    api = CommentAPI()
    result = publish(api=api, context=(dispatch, authorized, triage))
    assert result.reason_code == "COMMENT_PUBLICATION_TERMINAL_FAILURE"
    assert result.sentinel_comment_published is False
    assert api.put_calls == 0


def test_authorization_failure_is_terminal() -> None:
    api = CommentAPI()
    api.list_error = SentinelAuthorizationError(
        "AUTHORIZATION_FAILED", transient=False, status_code=403
    )
    result = publish(api=api)
    assert result.reason_code == "COMMENT_PUBLICATION_TERMINAL_FAILURE"
    assert result.retryable is False


@pytest.mark.parametrize("status", [429, 503])
def test_throttling_and_server_failures_are_retryable(status) -> None:
    api = CommentAPI()
    api.list_error = SentinelTransientError(
        "AZURE_TRANSIENT_FAILURE", transient=True, status_code=status
    )
    result = publish(api=api)
    assert result.reason_code == "COMMENT_PUBLICATION_RETRYABLE_FAILURE"
    assert result.retryable is True
    assert result.sentinel_comment_published is False


def test_verification_failure_is_retryable_without_claiming_publication() -> None:
    api = CommentAPI()
    api.verification_mismatch = True
    result = publish(api=api)
    assert result.reason_code == "COMMENT_VERIFICATION_FAILED"
    assert result.retryable is True
    assert result.writeback_attempted is True
    assert result.sentinel_comment_published is False


def test_redelivery_after_uncertain_publication_detects_existing_comment() -> None:
    api = CommentAPI()
    api.get_error = SentinelTransientError(
        "AZURE_TRANSIENT_FAILURE", transient=True, status_code=503
    )
    first = publish(api=api)
    assert first.reason_code == "COMMENT_VERIFICATION_FAILED"
    api.get_error = None
    second = publish(api=api)
    assert second.reason_code == "COMMENT_ALREADY_EXISTS"
    assert api.put_calls == 1


def test_publication_result_contains_no_comment_or_autonomous_action() -> None:
    api = CommentAPI()
    result = publish(api=api)
    payload = result.model_dump_json()
    assert "executive_summary" not in payload
    assert "Correlation ID" not in payload
    assert not hasattr(result, "actions_executed_by_ai")
