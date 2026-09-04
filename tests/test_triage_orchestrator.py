import inspect
import json
from pathlib import Path

from soc_ai.analysis_models import AIAnalysis
from soc_ai.incident_models import RuntimeIncident
from soc_ai.rag_service import RAGResult, RetrievedChunk
from soc_ai.sanitizer import sanitize_runtime_incident
from soc_ai.triage_orchestrator import TriageOrchestrator


FIXTURES = Path(__file__).parent / "fixtures"


def incident():
    runtime = RuntimeIncident.model_validate_json(
        (FIXTURES / "synthetic_runtime_incident.json").read_text()
    )
    return sanitize_runtime_incident(runtime).sanitized_incident


def rag_result() -> RAGResult:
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
        citation_allowlist=[("knowledge_base/runbooks/synthetic.md", "Investigation")],
        quarantine_findings=[],
    )


class FakeRAG:
    def __init__(self) -> None:
        self.calls = 0

    def retrieve(self, selected_incident):
        self.calls += 1
        return rag_result()


class FakeChatModel:
    def __init__(self, data: dict) -> None:
        self.data = data
        self.calls = []

    def generate_analysis(self, **kwargs):
        self.calls.append(kwargs)
        return AIAnalysis.model_validate(self.data)


def valid_data() -> dict:
    return json.loads((FIXTURES / "valid_ai_analysis.json").read_text())


def test_complete_fake_model_orchestration_returns_ready() -> None:
    rag = FakeRAG()
    model = FakeChatModel(valid_data())
    result = TriageOrchestrator(
        rag_service=rag,
        chat_model=model,
        system_prompt="Fixed advisory-only system instructions.",
    ).analyze(incident())
    assert result.outcome == "ready"
    assert result.rendered_comment.startswith("AI TRIAGE - ADVISORY")
    assert len(result.comment_hash) == 64
    assert result.sanitized_analysis is not None
    assert rag.calls == 1
    assert len(model.calls) == 1


def test_unsafe_fake_model_orchestration_returns_rejected_without_comment() -> None:
    data = valid_data()
    data["key_entities"][0]["value"] = "203.0.113.250"
    result = TriageOrchestrator(
        rag_service=FakeRAG(),
        chat_model=FakeChatModel(data),
        system_prompt="Fixed advisory-only system instructions.",
    ).analyze(incident())
    assert result.outcome == "rejected"
    assert "ENTITY_NOT_GROUNDED" in result.validation_result.reason_codes
    assert result.rendered_comment is None
    assert result.comment_hash is None
    assert result.sanitized_analysis is None


def test_orchestration_result_contains_no_raw_model_output() -> None:
    result = TriageOrchestrator(
        rag_service=FakeRAG(),
        chat_model=FakeChatModel(valid_data()),
        system_prompt="Fixed advisory-only system instructions.",
    ).analyze(incident())
    assert "raw" not in type(result).model_fields
    assert "prompt" not in type(result).model_fields


def test_orchestrator_has_no_publisher_or_sentinel_mutation_method() -> None:
    forbidden = {"publish", "put", "patch", "delete", "create_comment", "update_incident", "close_incident"}
    public = {name.casefold() for name in dir(TriageOrchestrator) if not name.startswith("_")}
    assert public.isdisjoint(forbidden)
    source = inspect.getsource(TriageOrchestrator).casefold()
    assert "sentinel" not in source
    assert "publish" not in source
