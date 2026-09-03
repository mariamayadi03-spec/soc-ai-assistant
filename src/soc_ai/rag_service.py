"""Bounded, injection-aware retrieval over an approved Markdown directory."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .incident_models import QuarantineFinding, SanitizedAIIncident
from .injection import quarantine_text


class RAGSecurityError(RuntimeError):
    pass


class EmbeddingGenerator(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


class OllamaEmbeddingGenerator:
    """Lazy, loopback-only EmbeddingGemma production adapter."""

    def __init__(
        self,
        *,
        endpoint: str = "http://127.0.0.1:11434",
        model: str = "embeddinggemma",
        timeout_seconds: float = 180.0,
        backend: object | None = None,
    ) -> None:
        parsed = urlsplit(endpoint)
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise RAGSecurityError("OLLAMA_ENDPOINT_REJECTED")
        if not math.isfinite(timeout_seconds) or not 30 <= timeout_seconds <= 600:
            raise RAGSecurityError("EMBEDDING_TIMEOUT_INVALID")
        self._endpoint = endpoint.rstrip("/")
        self._model = model
        self._timeout = timeout_seconds
        self._backend = backend

    def _get_backend(self) -> object:
        if self._backend is None:
            try:
                from ollama import Client

                self._backend = Client(host=self._endpoint, timeout=self._timeout)
            except Exception:
                raise RAGSecurityError("EMBEDDING_CLIENT_UNAVAILABLE") from None
        return self._backend

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts or len(texts) > 5_001 or any(len(text) > 12_000 for text in texts):
            raise RAGSecurityError("EMBEDDING_INPUT_REJECTED")
        backend = self._get_backend()
        try:
            response = backend.embed(model=self._model, input=texts)
        except TimeoutError:
            raise RAGSecurityError("EMBEDDING_TIMEOUT") from None
        except Exception as error:
            if "timeout" in type(error).__name__.casefold():
                raise RAGSecurityError("EMBEDDING_TIMEOUT") from None
            raise RAGSecurityError("EMBEDDING_INVOCATION_FAILED") from None
        try:
            embeddings = (
                response["embeddings"]
                if isinstance(response, dict)
                else response.embeddings
            )
            result = [[float(value) for value in vector] for vector in embeddings]
        except RAGSecurityError:
            raise
        except Exception:
            raise RAGSecurityError("EMBEDDING_RESPONSE_INVALID") from None
        if len(result) != len(texts):
            raise RAGSecurityError("EMBEDDING_RESPONSE_INVALID")
        return result


class KnowledgeDocumentLoader(Protocol):
    def load(self) -> list["KnowledgeDocument"]: ...


class KnowledgeDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: str = Field(pattern=r"^doc-[0-9a-f]{20}$")
    source: str = Field(min_length=1, max_length=500)
    content: str = Field(min_length=1, max_length=200_000)


class KnowledgeChunk(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(pattern=r"^chunk-[0-9a-f]{20}$")
    document_id: str = Field(pattern=r"^doc-[0-9a-f]{20}$")
    source: str = Field(min_length=1, max_length=500)
    heading: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1)


class RetrievedChunk(KnowledgeChunk):
    score: float


class RAGResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    chunks: list[RetrievedChunk]
    citation_allowlist: list[tuple[str, str]]
    quarantine_findings: list[QuarantineFinding]


class ApprovedMarkdownLoader:
    """Load UTF-8 Markdown only from one approved knowledge_base root."""

    def __init__(
        self,
        approved_directory: Path,
        *,
        max_document_bytes: int = 200_000,
        max_documents: int = 200,
    ) -> None:
        if approved_directory.is_symlink():
            raise RAGSecurityError("KNOWLEDGE_SYMLINK_REJECTED")
        self._root = approved_directory.resolve()
        if self._root.name.casefold() != "knowledge_base":
            raise RAGSecurityError("KNOWLEDGE_ROOT_REJECTED")
        self._max_document_bytes = max_document_bytes
        self._max_documents = max_documents

    def load_document(self, path: Path) -> KnowledgeDocument:
        candidate = path
        try:
            lexical_relative = candidate.absolute().relative_to(self._root)
            cursor = self._root
            for part in lexical_relative.parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise RAGSecurityError("KNOWLEDGE_SYMLINK_REJECTED")
            resolved = candidate.resolve(strict=True)
            relative = resolved.relative_to(self._root)
        except RAGSecurityError:
            raise
        except (OSError, ValueError):
            raise RAGSecurityError("KNOWLEDGE_PATH_REJECTED") from None
        if any(part.casefold() in {".git", "outputs", "data", "evidence", "tests"} for part in relative.parts):
            raise RAGSecurityError("KNOWLEDGE_PATH_REJECTED")
        if resolved.suffix.casefold() != ".md":
            raise RAGSecurityError("KNOWLEDGE_EXTENSION_REJECTED")
        if not resolved.is_file():
            raise RAGSecurityError("KNOWLEDGE_PATH_REJECTED")
        size = resolved.stat().st_size
        if size <= 0 or size > self._max_document_bytes:
            raise RAGSecurityError("KNOWLEDGE_SIZE_REJECTED")
        raw = resolved.read_bytes()
        if b"\x00" in raw:
            raise RAGSecurityError("KNOWLEDGE_TEXT_REJECTED")
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise RAGSecurityError("KNOWLEDGE_TEXT_REJECTED") from None
        if not content.strip():
            raise RAGSecurityError("KNOWLEDGE_TEXT_REJECTED")
        source = f"knowledge_base/{relative.as_posix()}"
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", source):
            raise RAGSecurityError("KNOWLEDGE_PATH_REJECTED")
        digest = hashlib.sha256(f"{source}\0{content}".encode("utf-8")).hexdigest()
        return KnowledgeDocument(
            document_id=f"doc-{digest[:20]}",
            source=source,
            content=content,
        )

    def load(self) -> list[KnowledgeDocument]:
        if not self._root.is_dir():
            raise RAGSecurityError("KNOWLEDGE_ROOT_REJECTED")
        entries = sorted(self._root.rglob("*"), key=lambda item: item.as_posix())
        files = [entry for entry in entries if entry.is_file() or entry.is_symlink()]
        if len(files) > self._max_documents:
            raise RAGSecurityError("KNOWLEDGE_COUNT_REJECTED")
        return [self.load_document(path) for path in files]


class RAGService:
    def __init__(
        self,
        *,
        loader: KnowledgeDocumentLoader,
        embedding_generator: EmbeddingGenerator,
        chunk_characters: int = 2_000,
        max_documents: int = 200,
        max_chunks: int = 1_000,
        top_k: int = 5,
        max_retrieved_characters: int = 12_000,
    ) -> None:
        if not 200 <= chunk_characters <= 8_000:
            raise RAGSecurityError("RAG_LIMIT_INVALID")
        if not 1 <= max_documents <= 1_000 or not 1 <= max_chunks <= 5_000 or not 1 <= top_k <= 20:
            raise RAGSecurityError("RAG_LIMIT_INVALID")
        if not 500 <= max_retrieved_characters <= 50_000:
            raise RAGSecurityError("RAG_LIMIT_INVALID")
        self._loader = loader
        self._embedding = embedding_generator
        self._chunk_characters = chunk_characters
        self._max_documents = max_documents
        self._max_chunks = max_chunks
        self._top_k = top_k
        self._max_retrieved_characters = max_retrieved_characters

    def _chunk_documents(self, documents: list[KnowledgeDocument]) -> list[KnowledgeChunk]:
        chunks: list[KnowledgeChunk] = []
        for document in documents:
            sections = re.split(r"(?m)(?=^#{1,6}\s+)", document.content)
            for section in sections:
                section = section.strip()
                if not section:
                    continue
                heading_match = re.search(r"(?m)^#{1,6}\s+(.+)$", section)
                heading = heading_match.group(1).strip() if heading_match else "Document introduction"
                for offset in range(0, len(section), self._chunk_characters):
                    content = section[offset : offset + self._chunk_characters].strip()
                    if not content:
                        continue
                    identity = f"{document.document_id}\0{heading}\0{offset}\0{content}"
                    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
                    chunks.append(
                        KnowledgeChunk(
                            chunk_id=f"chunk-{digest[:20]}",
                            document_id=document.document_id,
                            source=document.source,
                            heading=heading[:300],
                            content=content,
                        )
                    )
                    if len(chunks) > self._max_chunks:
                        raise RAGSecurityError("RAG_CHUNK_COUNT_REJECTED")
        if not chunks:
            raise RAGSecurityError("RAG_EMPTY")
        return chunks

    @staticmethod
    def _query(incident: SanitizedAIIncident) -> str:
        values = [
            incident.title,
            incident.description or "",
            incident.severity,
            *incident.accounts,
            *incident.hosts,
            *incident.ip_addresses,
            *incident.source_ips,
            *incident.destination_ips,
            *incident.file_hashes,
            *incident.known_context,
        ]
        return "\n".join(value for value in values if value)[:12_000]

    @staticmethod
    def _cosine(left: list[float], right: list[float]) -> float:
        if len(left) != len(right) or not left:
            raise RAGSecurityError("EMBEDDING_RESPONSE_INVALID")
        if not all(math.isfinite(value) for value in [*left, *right]):
            raise RAGSecurityError("EMBEDDING_RESPONSE_INVALID")
        denominator = math.sqrt(sum(value * value for value in left)) * math.sqrt(
            sum(value * value for value in right)
        )
        return 0.0 if denominator == 0 else sum(a * b for a, b in zip(left, right)) / denominator

    def retrieve(self, incident: SanitizedAIIncident) -> RAGResult:
        documents = self._loader.load()
        if not documents or len(documents) > self._max_documents:
            raise RAGSecurityError("KNOWLEDGE_COUNT_REJECTED")
        chunks = self._chunk_documents(documents)
        texts = [chunk.content for chunk in chunks]
        embeddings = self._embedding.embed([*texts, self._query(incident)])
        if len(embeddings) != len(chunks) + 1:
            raise RAGSecurityError("EMBEDDING_RESPONSE_INVALID")
        query_embedding = embeddings[-1]
        ranked = sorted(
            zip(chunks, embeddings[:-1]),
            key=lambda item: (-self._cosine(query_embedding, item[1]), item[0].chunk_id),
        )[: self._top_k]

        retrieved: list[RetrievedChunk] = []
        findings: list[QuarantineFinding] = []
        total = 0
        for chunk, embedding in ranked:
            sanitized, finding = quarantine_text(
                chunk.content,
                f"knowledge.{chunk.chunk_id}",
            )
            if finding is not None:
                findings.append(finding)
            sanitized_heading, heading_finding = quarantine_text(
                chunk.heading,
                f"knowledge.{chunk.chunk_id}.heading",
            )
            if heading_finding is not None:
                findings.append(heading_finding)
            remaining = self._max_retrieved_characters - total
            if remaining <= 0:
                break
            sanitized = sanitized[:remaining]
            if not sanitized:
                continue
            total += len(sanitized)
            retrieved.append(
                RetrievedChunk(
                    **chunk.model_dump(exclude={"content", "heading"}),
                    heading=sanitized_heading,
                    content=sanitized,
                    score=self._cosine(query_embedding, embedding),
                )
            )
        allowlist = list(dict.fromkeys((item.source, item.heading) for item in retrieved))
        return RAGResult(
            chunks=retrieved,
            citation_allowlist=allowlist,
            quarantine_findings=findings,
        )
