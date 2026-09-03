"""Safe model discovery and health checks for the loopback Ollama SDK."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable


class OllamaAdapterError(RuntimeError):
    """An Ollama failure containing only safe classification metadata."""

    def __init__(
        self,
        reason_code: str,
        stage_code: str,
        exception_class: str | None = None,
    ) -> None:
        self.reason_code = reason_code
        self.stage_code = stage_code
        self.exception_class = exception_class
        super().__init__(reason_code)

    def diagnostic_text(self) -> str:
        suffix = f": {self.exception_class}" if self.exception_class else ""
        return f"{self.reason_code}: {self.stage_code}{suffix}"


@dataclass(frozen=True, slots=True)
class OllamaCheckResult:
    backend: Any
    chat_model: str
    embedding_model: str


def _safe_exception_class(error: Exception) -> str:
    name = type(error).__name__
    return name if name.isidentifier() and len(name) <= 100 else "Exception"


def extract_model_names(response: Any) -> list[str]:
    """Extract exact model tags from typed or dictionary SDK list responses."""

    try:
        models = response.get("models") if isinstance(response, dict) else response.models
        names: list[str] = []
        for item in models:
            if isinstance(item, dict):
                name = item.get("model") or item.get("name")
            else:
                name = getattr(item, "model", None) or getattr(item, "name", None)
            if isinstance(name, str) and name and len(name) <= 300:
                names.append(name)
        return names
    except Exception:
        raise OllamaAdapterError(
            "OLLAMA_UNAVAILABLE",
            "OLLAMA_MODEL_DISCOVERY_RESPONSE_INVALID",
        ) from None


def resolve_model_tag(configured_name: str, available_names: list[str]) -> str | None:
    """Resolve exact names, allowing only an implicit ``:latest`` suffix."""

    normalized = {name.casefold(): name for name in available_names}
    configured = configured_name.casefold()
    if ":" in configured_name:
        return normalized.get(configured)
    return normalized.get(configured) or normalized.get(f"{configured}:latest")


def _create_client(
    endpoint: str,
    timeout_seconds: float,
    client_factory: Callable[..., Any] | None,
) -> Any:
    try:
        if client_factory is None:
            from ollama import Client

            client_factory = Client
        return client_factory(host=endpoint, timeout=timeout_seconds)
    except Exception as error:
        raise OllamaAdapterError(
            "OLLAMA_UNAVAILABLE",
            "OLLAMA_CLIENT_INIT_FAILED",
            _safe_exception_class(error),
        ) from None


def check_ollama_models(
    *,
    endpoint: str,
    chat_model: str,
    embedding_model: str,
    timeout_seconds: float = 180.0,
    minimal_embedding: bool = False,
    client_factory: Callable[..., Any] | None = None,
) -> OllamaCheckResult:
    """Create the SDK client, discover exact tags, and optionally test embedding."""

    backend = _create_client(endpoint, timeout_seconds, client_factory)
    try:
        response = backend.list()
    except Exception as error:
        raise OllamaAdapterError(
            "OLLAMA_UNAVAILABLE",
            "OLLAMA_MODEL_DISCOVERY_FAILED",
            _safe_exception_class(error),
        ) from None
    names = extract_model_names(response)
    resolved_chat = resolve_model_tag(chat_model, names)
    if resolved_chat is None:
        raise OllamaAdapterError("OLLAMA_MODEL_MISSING", "CHAT_MODEL_MISSING")
    resolved_embedding = resolve_model_tag(embedding_model, names)
    if resolved_embedding is None:
        raise OllamaAdapterError(
            "OLLAMA_MODEL_MISSING",
            "EMBEDDING_MODEL_MISSING",
        )

    if minimal_embedding:
        try:
            response = backend.embed(
                model=resolved_embedding,
                input=["local adapter health check"],
            )
            embeddings = (
                response.get("embeddings")
                if isinstance(response, dict)
                else response.embeddings
            )
            vectors = [[float(value) for value in vector] for vector in embeddings]
            if (
                len(vectors) != 1
                or not vectors[0]
                or not all(math.isfinite(value) for value in vectors[0])
            ):
                raise ValueError
        except Exception as error:
            raise OllamaAdapterError(
                "EMBEDDING_FAILED",
                "EMBEDDING_INVOCATION_FAILED",
                _safe_exception_class(error),
            ) from None

    return OllamaCheckResult(
        backend=backend,
        chat_model=resolved_chat,
        embedding_model=resolved_embedding,
    )
