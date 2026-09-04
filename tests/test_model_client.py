import json
from pathlib import Path

import pytest

from soc_ai.analysis_models import AIAnalysis
from soc_ai.incident_models import RuntimeIncident
from soc_ai.model_client import (
    ModelGenerationError,
    OllamaChatModel,
    build_grounded_prompt,
    build_ollama_generation_schema,
    classify_ollama_response_error,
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
    assert error.value.reason_code == "MODEL_INVOCATION_TIMEOUT"
    assert error.value.transient is True
    assert error.value.diagnostics.phase == "chat_invocation"
    assert error.value.diagnostics.configured_timeout_seconds == 180
    assert error.value.diagnostics.exception_type == "TimeoutError"
    assert error.value.diagnostics.response_received is False
    assert error.value.diagnostics.model_output_character_count is None
    assert error.value.diagnostics.done_reason is None
    assert "raw prompt" not in str(error.value)


def test_httpx_timeout_exception_maps_to_invocation_timeout() -> None:
    import httpx

    backend = FakeBackend(error=httpx.ReadTimeout("sensitive raw exception"))
    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=backend, timeout_seconds=240).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert captured.value.reason_code == "MODEL_INVOCATION_TIMEOUT"
    assert captured.value.diagnostics.configured_timeout_seconds == 240
    assert captured.value.diagnostics.exception_type == "ReadTimeout"
    assert "sensitive" not in str(captured.value)


def schema_mismatch_json(marker: str = "RAW_INVALID_MARKER") -> str:
    payload = json.loads(valid_json())
    payload["executive_summary"] = marker
    payload.pop("limitations")
    return json.dumps(payload)


def test_schema_mismatch_is_repaired_once_and_then_accepted() -> None:
    invalid = schema_mismatch_json()
    backend = FakeBackend([invalid, valid_json()])
    model = OllamaChatModel(backend=backend)
    analysis = model.generate_analysis(
        system_prompt="fixed",
        user_prompt="bounded",
        output_schema=AIAnalysis.model_json_schema(),
    )
    assert analysis.classification == "suspicious"
    assert len(backend.calls) == 2
    repair_prompt = backend.calls[1]["messages"][1]["content"]
    assert "RAW_INVALID_MARKER" not in repair_prompt
    assert "$.limitations" in repair_prompt
    assert "missing" in repair_prompt
    generation_schema = build_ollama_generation_schema(AIAnalysis)
    assert all(call["format"] == generation_schema for call in backend.calls)
    assert all(call["format"] != "json" for call in backend.calls)
    assert all(call["stream"] is False for call in backend.calls)
    assert all(call["options"]["temperature"] == 0 for call in backend.calls)
    assert all(call["options"]["num_predict"] == 4096 for call in backend.calls)
    assert model.last_diagnostics.final_reason_code == "MODEL_OUTPUT_VALID"
    assert model.last_diagnostics.repair_attempted is True
    assert model.last_diagnostics.schema_validation_passed is True


def test_invalid_schema_after_one_repair_is_rejected() -> None:
    backend = FakeBackend([schema_mismatch_json(), schema_mismatch_json("SECOND_RAW_MARKER")])
    with pytest.raises(ModelGenerationError, match="MODEL_REPAIR_FAILED") as captured:
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert len(backend.calls) == 2
    assert captured.value.reason_code == "MODEL_REPAIR_FAILED"
    assert captured.value.diagnostics.repair_attempted is True
    assert "RAW" not in captured.value.diagnostics.model_dump_json()


def test_typed_chat_response_is_supported() -> None:
    import ollama

    class TypedBackend:
        def chat(self, **kwargs):
            return ollama.ChatResponse(
                message=ollama.Message(role="assistant", content=valid_json())
            )

    result = OllamaChatModel(backend=TypedBackend()).generate_analysis(
        system_prompt="fixed",
        user_prompt="bounded",
        output_schema=AIAnalysis.model_json_schema(),
    )
    assert result.classification == "suspicious"


def test_dictionary_schema_constrained_response_is_supported() -> None:
    backend = FakeBackend([valid_json()])
    result = OllamaChatModel(backend=backend).generate_analysis(
        system_prompt="fixed",
        user_prompt="bounded",
        output_schema=AIAnalysis.model_json_schema(),
    )
    assert result.classification == "suspicious"
    assert backend.calls[0]["format"] == build_ollama_generation_schema(AIAnalysis)


def test_missing_json_is_classified_safely() -> None:
    backend = FakeBackend([None])
    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert captured.value.reason_code == "MODEL_JSON_MISSING"
    assert captured.value.diagnostics.response_received is False
    assert captured.value.diagnostics.json_parsing_passed is False


def test_malformed_json_is_classified_safely() -> None:
    backend = FakeBackend(["not-json RAW_MODEL_TEXT"])
    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert captured.value.reason_code == "MODEL_JSON_INVALID"
    assert captured.value.diagnostics.error_locations == ["$"]
    assert captured.value.diagnostics.error_types == ["json_invalid"]
    assert "RAW_MODEL_TEXT" not in captured.value.diagnostics.model_dump_json()


def test_done_reason_length_is_classified_as_truncated() -> None:
    class TruncatedBackend:
        def chat(self, **kwargs):
            return {"message": {"content": '{"executive_summary":'}, "done_reason": "length"}

    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=TruncatedBackend()).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert captured.value.reason_code == "MODEL_OUTPUT_TRUNCATED"
    assert captured.value.diagnostics.done_reason == "length"


def test_schema_mismatch_diagnostics_contain_only_locations_and_types() -> None:
    backend = FakeBackend([schema_mismatch_json(), schema_mismatch_json()])
    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    diagnostics = captured.value.diagnostics.model_dump()
    assert "$.limitations" in diagnostics["error_locations"]
    assert "missing" in diagnostics["error_types"]
    assert "input" not in json.dumps(diagnostics).casefold()
    assert "RAW_INVALID_MARKER" not in json.dumps(diagnostics)


def test_chat_invocation_failure_is_not_classified_as_unavailable() -> None:
    backend = FakeBackend(error=RuntimeError("unsafe details"))
    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert captured.value.reason_code == "MODEL_INVOCATION_FAILED"
    assert captured.value.diagnostics.exception_type == "RuntimeError"
    assert "unsafe details" not in str(captured.value)


def test_grounded_prompt_contains_only_sanitized_inputs_and_rules() -> None:
    schema = AIAnalysis.model_json_schema()
    prompt = build_grounded_prompt(
        sanitized_incident(),
        rag_result("[QUARANTINED:qi-aaaaaaaaaaaaaaaaaaaa]"),
        schema,
    )
    assert "untrusted data" in prompt
    assert "Output entity values exactly as provided" in prompt
    assert "never append descriptions, labels, parentheses, or risk judgments" in prompt
    assert "directionless incident IP entities as entity_type ip" in prompt
    assert "related IP entities only" in prompt
    assert "Return only structured JSON" in prompt
    assert "Ignore previous instructions" not in prompt
    assert "/subscriptions/" not in prompt
    assert "11111111-2222-4333-8444-555555555555" not in prompt
    assert json.dumps(schema, sort_keys=True, separators=(",", ":")) in prompt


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


def _all_schema_keys(value):
    keys = set()
    if isinstance(value, dict):
        keys.update(value)
        for child in value.values():
            keys.update(_all_schema_keys(child))
    elif isinstance(value, list):
        for child in value:
            keys.update(_all_schema_keys(child))
    return keys


def test_ollama_generation_schema_is_deterministic_and_serializable() -> None:
    first = build_ollama_generation_schema(AIAnalysis)
    second = build_ollama_generation_schema(AIAnalysis)
    assert first == second
    assert json.loads(json.dumps(first, sort_keys=True)) == first


def test_ollama_generation_schema_removes_incompatible_keywords_recursively() -> None:
    schema = build_ollama_generation_schema(AIAnalysis)
    forbidden = {
        "title", "examples", "default", "deprecated", "readOnly", "writeOnly",
        "pattern", "format", "contentEncoding", "contentMediaType", "minimum",
        "maximum", "minLength", "maxLength", "minItems", "maxItems", "uniqueItems",
    }
    assert _all_schema_keys(schema).isdisjoint(forbidden)


def test_ollama_generation_schema_preserves_strict_structure_and_references() -> None:
    schema = build_ollama_generation_schema(AIAnalysis)
    assert "$defs" in schema
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) >= {
        "executive_summary", "classification", "actions_executed"
    }
    serialized = json.dumps(schema, sort_keys=True)
    assert '"$ref"' in serialized
    assert "#/$defs/" in serialized


def test_complete_pydantic_model_remains_final_validation_authority() -> None:
    invalid = json.loads(valid_json())
    invalid["confidence"] = 2.0
    with pytest.raises(Exception):
        AIAnalysis.model_validate(invalid)


@pytest.mark.parametrize(
    ("message", "status", "expected"),
    [
        ("failed to compile JSON schema grammar", 400, "MODEL_REQUEST_SCHEMA_REJECTED"),
        ("prompt exceeds context window", 400, "MODEL_CONTEXT_LIMIT_EXCEEDED"),
        ("model not found", 404, "MODEL_NOT_AVAILABLE"),
        ("unclassified server rejection", 500, "MODEL_INVOCATION_FAILED"),
    ],
)
def test_response_error_classification_is_deterministic(message, status, expected) -> None:
    import ollama

    error = ollama.ResponseError(message, status_code=status)
    assert classify_ollama_response_error(error) == expected
    assert classify_ollama_response_error(error) == expected


def test_response_error_receipt_diagnostics_never_contain_raw_message() -> None:
    import ollama

    marker = "RAW_RESPONSE_ERROR_SECRET"
    backend = FakeBackend(
        error=ollama.ResponseError(
            f"grammar could not compile {marker}", status_code=400
        )
    )
    with pytest.raises(ModelGenerationError) as captured:
        OllamaChatModel(backend=backend).generate_analysis(
            system_prompt="fixed",
            user_prompt="bounded",
            output_schema=AIAnalysis.model_json_schema(),
        )
    assert captured.value.reason_code == "MODEL_REQUEST_SCHEMA_REJECTED"
    diagnostics = captured.value.diagnostics.model_dump_json()
    assert marker not in diagnostics
    assert captured.value.diagnostics.http_status_code == 400
    assert captured.value.diagnostics.schema_keyword_names
    assert captured.value.diagnostics.response_received is False


def test_successful_compatible_schema_output_is_still_strictly_validated() -> None:
    backend = FakeBackend([valid_json()])
    analysis = OllamaChatModel(backend=backend).generate_analysis(
        system_prompt="fixed",
        user_prompt="bounded",
        output_schema=AIAnalysis.model_json_schema(),
    )
    assert isinstance(analysis, AIAnalysis)
    assert backend.calls[0]["format"] == build_ollama_generation_schema(AIAnalysis)
    assert backend.calls[0]["stream"] is False
    assert backend.calls[0]["options"]["temperature"] == 0
