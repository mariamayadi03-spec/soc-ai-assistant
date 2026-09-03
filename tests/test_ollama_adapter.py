from types import SimpleNamespace

import ollama
import pytest

from soc_ai.ollama_adapter import (
    OllamaAdapterError,
    check_ollama_models,
    extract_model_names,
    resolve_model_tag,
)


class FakeClient:
    def __init__(self, list_response, embed_response=None, list_error=None, embed_error=None):
        self.list_response = list_response
        self.embed_response = embed_response or {"embeddings": [[0.1, 0.2]]}
        self.list_error = list_error
        self.embed_error = embed_error
        self.list_calls = 0
        self.embed_calls = []
        self.chat_calls = 0

    def list(self):
        self.list_calls += 1
        if self.list_error:
            raise self.list_error
        return self.list_response

    def embed(self, **kwargs):
        self.embed_calls.append(kwargs)
        if self.embed_error:
            raise self.embed_error
        return self.embed_response

    def chat(self, **kwargs):
        self.chat_calls += 1
        raise AssertionError("diagnostic must not generate chat")


def typed_list_response():
    return ollama.ListResponse(
        models=[
            {"model": "phi4-mini:latest"},
            {"model": "embeddinggemma:latest"},
        ]
    )


def test_actual_sdk_typed_list_response_shape() -> None:
    assert extract_model_names(typed_list_response()) == [
        "phi4-mini:latest",
        "embeddinggemma:latest",
    ]


def test_dictionary_list_response_shape() -> None:
    response = {"models": [{"model": "phi4-mini:latest"}, {"name": "embeddinggemma:latest"}]}
    assert extract_model_names(response) == ["phi4-mini:latest", "embeddinggemma:latest"]


def test_configured_untagged_model_matches_latest() -> None:
    assert resolve_model_tag("phi4-mini", ["phi4-mini:latest"]) == "phi4-mini:latest"


def test_explicit_tagged_model_matches_exactly() -> None:
    assert resolve_model_tag("phi4-mini:q4_K_M", ["phi4-mini:q4_K_M"]) == "phi4-mini:q4_K_M"


@pytest.mark.parametrize("available", [["phi4-mini-tools:latest"], ["my-phi4-mini:latest"], ["phi4-mini:q4"]])
def test_similarly_named_or_differently_tagged_model_is_not_accepted(available) -> None:
    assert resolve_model_tag("phi4-mini", available) is None


@pytest.mark.parametrize(
    ("chat", "embedding", "stage"),
    [
        ("missing-chat", "embeddinggemma", "CHAT_MODEL_MISSING"),
        ("phi4-mini", "missing-embedding", "EMBEDDING_MODEL_MISSING"),
    ],
)
def test_missing_model_classification(chat: str, embedding: str, stage: str) -> None:
    client = FakeClient(typed_list_response())
    with pytest.raises(OllamaAdapterError) as captured:
        check_ollama_models(
            endpoint="http://127.0.0.1:11434",
            chat_model=chat,
            embedding_model=embedding,
            client_factory=lambda **kwargs: client,
        )
    assert captured.value.reason_code == "OLLAMA_MODEL_MISSING"
    assert captured.value.stage_code == stage


def test_client_initialization_failure_is_safe() -> None:
    def fail(**kwargs):
        raise TypeError("unsafe details")
    with pytest.raises(OllamaAdapterError) as captured:
        check_ollama_models(
            endpoint="http://127.0.0.1:11434",
            chat_model="phi4-mini",
            embedding_model="embeddinggemma",
            client_factory=fail,
        )
    assert captured.value.reason_code == "OLLAMA_UNAVAILABLE"
    assert captured.value.stage_code == "OLLAMA_CLIENT_INIT_FAILED"
    assert captured.value.exception_class == "TypeError"
    assert "unsafe details" not in captured.value.diagnostic_text()


def test_configured_timeout_is_passed_to_ollama_client() -> None:
    captured = {}

    def factory(**kwargs):
        captured.update(kwargs)
        return FakeClient(typed_list_response())

    check_ollama_models(
        endpoint="http://127.0.0.1:11434",
        chat_model="phi4-mini",
        embedding_model="embeddinggemma",
        timeout_seconds=240,
        client_factory=factory,
    )
    assert captured == {"host": "http://127.0.0.1:11434", "timeout": 240}


def test_minimal_embedding_success_uses_resolved_tag_without_chat() -> None:
    client = FakeClient(typed_list_response(), ollama.EmbedResponse(embeddings=[[0.1, 0.2]]))
    result = check_ollama_models(
        endpoint="http://127.0.0.1:11434",
        chat_model="phi4-mini",
        embedding_model="embeddinggemma",
        minimal_embedding=True,
        client_factory=lambda **kwargs: client,
    )
    assert result.embedding_model == "embeddinggemma:latest"
    assert client.embed_calls == [{"model": "embeddinggemma:latest", "input": ["local adapter health check"]}]
    assert client.chat_calls == 0


def test_minimal_embedding_failure_is_not_ollama_unavailable() -> None:
    client = FakeClient(typed_list_response(), embed_error=RuntimeError("unsafe"))
    with pytest.raises(OllamaAdapterError) as captured:
        check_ollama_models(
            endpoint="http://127.0.0.1:11434",
            chat_model="phi4-mini",
            embedding_model="embeddinggemma",
            minimal_embedding=True,
            client_factory=lambda **kwargs: client,
        )
    assert captured.value.reason_code == "EMBEDDING_FAILED"
    assert captured.value.stage_code == "EMBEDDING_INVOCATION_FAILED"


def test_model_discovery_failure_is_classified_separately_from_initialization() -> None:
    client = FakeClient({}, list_error=ConnectionError("unsafe endpoint"))
    with pytest.raises(OllamaAdapterError) as captured:
        check_ollama_models(
            endpoint="http://127.0.0.1:11434",
            chat_model="phi4-mini",
            embedding_model="embeddinggemma",
            client_factory=lambda **kwargs: client,
        )
    assert captured.value.reason_code == "OLLAMA_UNAVAILABLE"
    assert captured.value.stage_code == "OLLAMA_MODEL_DISCOVERY_FAILED"
