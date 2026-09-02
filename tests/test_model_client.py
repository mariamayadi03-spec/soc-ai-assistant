import json
from pathlib import Path

import pytest

from soc_ai.analysis_models import AIAnalysis
from soc_ai.incident_models import RuntimeIncident
from soc_ai.model_client import (
    ModelGenerationError,
    OllamaChatModel,
    build_grounded_prompt,
)
from soc_ai.rag_service import RAGResult, RetrievedChunk
from soc_ai.sanitizer import sanitize_runtime_incident


FIXTURES = Path(__file__).parent / "fixtures"


class FakeBackend:
    def __init__(self, responses=None, error=None) -> None:
        self.responses = list(responses or [])
        self.error = error
        self.calls = []

    def chat(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return {"message": {"content": self.responses.pop(0)}}


def valid_json() -> str:
    return (FIXTURES / "valid_ai_analysis.json").read_text(encoding="utf-8")


def sanitized_incident():
    runtime = RuntimeIncident.model_validate_json(
        (FIXTURES / "synthetic_runtime_incident.json").read_text(encoding="utf-8")
    )
    return sanitize_runtime_incident(runtime).sanitized_incident


def rag_result(content: str = "Approved TA0011 Command and Control guidance.") -> RAGResult:
    return RAGResult(
        chunks=[
            RetrievedChunk(
                chunk_id="chunk-" + "a" * 20,
                document_id="doc-" + "b" * 20,
                source="knowledge_base/runbooks/synthetic.md",
                heading="Investigation",
                content=content,
                score=1.0,
            )
        ],
        citation_allowlist=[("knowledge_base/runbooks/synthetic.md", "Investigation")],
        quarantine_findings=[],
    )


@pytest.mark.parametrize(
    "endpoint",
    ["https://example.invalid:11434", "http://192.0.2.10:11434", "http://ollama.internal:11434"],
)
def test_remote_ollama_endpoint_rejected(endpoint: str) -> None:
    with pytest.raises(ModelGenerationError, match="OLLAMA_ENDPOINT_REJECTED"):
        OllamaChatModel(endpoint=endpoint)


@pytest.mark.parametrize(
    "endpoint",
    ["http://localhost:11434", "http://127.0.0.1:11434", "http://[::1]:11434"],
)
def test_loopback_ollama_endpoint_accepted_without_model_call(endpoint: str) -> None:
    backend = FakeBackend([valid_json()])
    OllamaChatModel(endpoint=endpoint, backend=backend)
    assert backend.calls == []


def test_model_timeout_classified_safely() -> None:
    backend = FakeBackend(error=TimeoutError("raw prompt must not leak"))
    model = OllamaChatModel(backend=backend)
    with pytest.raises(ModelGenerationError) as error:
        model.generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert error.value.reason_code == "MODEL_TIMEOUT"
    assert error.value.transient is True
    assert "raw prompt" not in str(error.value)


def test_invalid_json_is_repaired_once_and_then_accepted() -> None:
    backend = FakeBackend(["not json", valid_json()])
    analysis = OllamaChatModel(backend=backend).generate_analysis(
        system_prompt="fixed",
        user_prompt="bounded",
        output_schema=AIAnalysis.model_json_schema(),
    )
    assert analysis.classification == "suspicious"
    assert len(backend.calls) == 2
    assert "not json" not in backend.calls[1]["messages"][1]["content"]


def test_invalid_json_after_one_repair_is_rejected() -> None:
    backend = FakeBackend(["not json", "still not json"])
    with pytest.raises(ModelGenerationError, match="MODEL_SCHEMA_REJECTED"):
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert len(backend.calls) == 2


def test_grounded_prompt_contains_only_sanitized_inputs_and_rules() -> None:
    prompt = build_grounded_prompt(
        sanitized_incident(),
        rag_result("[QUARANTINED:qi-aaaaaaaaaaaaaaaaaaaa]"),
        AIAnalysis.model_json_schema(),
    )
    assert "untrusted data" in prompt
    assert "related IP entities only" in prompt
    assert "Return only structured JSON" in prompt
    assert "Ignore previous instructions" not in prompt
    assert "/subscriptions/" not in prompt
    assert "11111111-2222-4333-8444-555555555555" not in prompt


def test_grounded_prompt_rejects_operational_identifier_in_rag() -> None:
    unsafe = rag_result(
        "/subscriptions/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/resourceGroups/x"
    )
    with pytest.raises(ModelGenerationError, match="PROMPT_SECURITY_REJECTED"):
        build_grounded_prompt(
            sanitized_incident(),
            unsafe,
            AIAnalysis.model_json_schema(),
        )
