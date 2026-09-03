"""Shared live Sentinel/RAG/Ollama triage composition for nonpublishing runs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .auth import (
    DevelopmentAuthenticationError,
    DevelopmentTransportError,
    create_development_credential,
    create_development_transport,
)
from .config import LiveAIDryRunConfig, SentinelWritebackConfig
from .message_processor import (
    TriageDependencyError,
    TriageExecutionResult,
    execution_from_triage_result,
)
from .model_client import OllamaChatModel
from .models import DispatchMessage
from .ollama_adapter import OllamaAdapterError, check_ollama_models
from .rag_service import ApprovedMarkdownLoader, OllamaEmbeddingGenerator, RAGService
from .sentinel_adapter import retrieve_authorized_runtime_incident
from .sentinel_client import SentinelReadClient
from .sentinel_comment_publisher import (
    PublicationResult,
    SentinelCommentPublisher,
    SentinelCommentWriteClient,
)
from .sentinel_types import (
    AuthorizedIncidentResult,
    SentinelAuthenticationError,
    SentinelAuthorizationError,
    SentinelNotFoundError,
    SentinelReadError,
)
from .triage_orchestrator import TriageOrchestrator, TriageResult


class LiveTriageError(RuntimeError):
    """Sanitized shared-pipeline failure with an explicit retry decision."""

    def __init__(self, reason_code: str, *, retryable: bool = False) -> None:
        self.reason_code = reason_code
        self.retryable = retryable
        super().__init__(reason_code)


@dataclass(frozen=True)
class LiveTriageDetails:
    authorized_incident: AuthorizedIncidentResult
    triage_result: TriageResult


def authorization_failure_code(reason_code: str) -> str:
    if reason_code in {
        "RELATED_ANALYTIC_RULE_IDS_MISSING",
        "RELATED_ANALYTIC_RULE_IDS_EMPTY",
        "RELATED_ANALYTIC_RULE_ID_INVALID",
        "APPROVED_RULE_NOT_PRESENT",
    }:
        return "ANALYTIC_RULE_NOT_AUTHORIZED"
    return "INCIDENT_BINDING_FAILED"


def analysis_failure_code(reason_code: str) -> str:
    if reason_code == "EMBEDDING_CLIENT_UNAVAILABLE":
        return "OLLAMA_UNAVAILABLE"
    if reason_code == "OLLAMA_MODEL_MISSING":
        return "OLLAMA_MODEL_MISSING"
    if reason_code.startswith("EMBEDDING_"):
        return "EMBEDDING_FAILED"
    if reason_code.startswith(("RAG_", "KNOWLEDGE_")):
        return "RAG_REJECTED"
    if reason_code == "MODEL_CLIENT_UNAVAILABLE":
        return "OLLAMA_UNAVAILABLE"
    if reason_code in {"MODEL_SCHEMA_REJECTED", "MODEL_RESPONSE_INVALID"}:
        return "MODEL_OUTPUT_INVALID"
    if reason_code in {
        "MODEL_JSON_MISSING",
        "MODEL_JSON_INVALID",
        "MODEL_OUTPUT_TRUNCATED",
        "MODEL_SCHEMA_MISMATCH",
        "MODEL_REPAIR_FAILED",
        "MODEL_INVOCATION_FAILED",
        "MODEL_INVOCATION_TIMEOUT",
        "MODEL_REQUEST_SCHEMA_REJECTED",
        "MODEL_CONTEXT_LIMIT_EXCEEDED",
        "MODEL_NOT_AVAILABLE",
    }:
        return reason_code
    if reason_code == "MODEL_TIMEOUT":
        return "MODEL_INVOCATION_TIMEOUT"
    return "ANALYSIS_VALIDATION_FAILED"


def execute_live_triage(
    message: DispatchMessage,
    *,
    config: LiveAIDryRunConfig,
    system_prompt_path: Path,
    auth_mode: str = "azure-cli",
    credential_factory: Callable[[str], Any] = create_development_credential,
    transport_factory: Callable[[], Any] = create_development_transport,
    client_factory: Callable[..., Any] = SentinelReadClient,
    embedding_factory: Callable[..., Any] = OllamaEmbeddingGenerator,
    chat_factory: Callable[..., Any] = OllamaChatModel,
    rag_factory: Callable[..., Any] | None = None,
    ollama_check_factory: Callable[..., Any] = check_ollama_models,
) -> LiveTriageDetails:
    """Execute the single shared live pipeline without publishing or artifacts."""

    if auth_mode != "azure-cli":
        raise LiveTriageError("AZURE_AUTHENTICATION_FAILED")
    credential = None
    transport = None
    try:
        credential = credential_factory(auth_mode)
        transport = transport_factory()
        client = client_factory(
            credential=credential,
            transport=transport,
            subscription_id=config.subscription_id,
            resource_group=config.resource_group,
            workspace_name=config.workspace_name,
        )
        authorized = retrieve_authorized_runtime_incident(
            message,
            client,
            config.approved_rule_id,
            workspace_alias=config.workspace_alias,
        )
    except (DevelopmentAuthenticationError, SentinelAuthenticationError):
        raise LiveTriageError("AZURE_AUTHENTICATION_FAILED") from None
    except SentinelAuthorizationError:
        raise LiveTriageError("SENTINEL_ACCESS_DENIED") from None
    except SentinelNotFoundError:
        raise LiveTriageError("INCIDENT_NOT_FOUND") from None
    except SentinelReadError as error:
        raise LiveTriageError(
            "SENTINEL_TEMPORARY_FAILURE" if error.transient else "INCIDENT_BINDING_FAILED",
            retryable=error.transient,
        ) from None
    except DevelopmentTransportError:
        raise LiveTriageError("SENTINEL_TEMPORARY_FAILURE", retryable=True) from None
    except Exception:
        raise LiveTriageError("INCIDENT_BINDING_FAILED") from None
    finally:
        for resource in (transport, credential):
            if resource is not None and hasattr(resource, "close"):
                try:
                    resource.close()
                except Exception:
                    pass

    if not authorized.authorization.authorized:
        raise LiveTriageError(
            authorization_failure_code(authorized.authorization.reason_code)
        )
    sanitization = authorized.sanitization_result
    if (
        sanitization is None
        or not sanitization.safe_to_process
        or sanitization.sanitized_incident is None
    ):
        raise LiveTriageError("SANITIZATION_REJECTED")

    try:
        ollama_check = ollama_check_factory(
            endpoint=config.ollama_endpoint,
            chat_model=config.chat_model,
            embedding_model=config.embedding_model,
            timeout_seconds=config.ollama_timeout_seconds,
            minimal_embedding=False,
        )
    except OllamaAdapterError as error:
        raise LiveTriageError(
            error.reason_code,
            retryable=error.reason_code == "OLLAMA_UNAVAILABLE",
        ) from None
    except Exception:
        raise LiveTriageError("OLLAMA_UNAVAILABLE", retryable=True) from None

    try:
        embedding = embedding_factory(
            endpoint=config.ollama_endpoint,
            model=ollama_check.embedding_model,
            backend=ollama_check.backend,
            timeout_seconds=config.ollama_timeout_seconds,
        )
        rag_service = (
            rag_factory(config=config, embedding_generator=embedding)
            if rag_factory is not None
            else RAGService(
                loader=ApprovedMarkdownLoader(config.knowledge_base_directory),
                embedding_generator=embedding,
            )
        )
        chat_model = chat_factory(
            endpoint=config.ollama_endpoint,
            model=ollama_check.chat_model,
            backend=ollama_check.backend,
            timeout_seconds=config.ollama_timeout_seconds,
        )
        system_prompt = system_prompt_path.read_text(encoding="utf-8")
        triage = TriageOrchestrator(
            rag_service=rag_service,
            chat_model=chat_model,
            system_prompt=system_prompt,
        ).analyze(sanitization.sanitized_incident)
    except Exception:
        raise LiveTriageError("RAG_REJECTED") from None
    return LiveTriageDetails(authorized_incident=authorized, triage_result=triage)


class LiveTriageRunner:
    """Processor dependency that exposes only a sanitized execution result."""

    def __init__(
        self,
        *,
        config: LiveAIDryRunConfig,
        system_prompt_path: Path,
        writeback_config: SentinelWritebackConfig | None = None,
        publisher_factory: Callable[..., Any] | None = None,
        comment_client_factory: Callable[..., Any] = SentinelCommentWriteClient,
        **factories: Any,
    ) -> None:
        self._config = config
        self._system_prompt_path = system_prompt_path
        self._writeback_config = writeback_config or SentinelWritebackConfig(
            enabled=False,
            mode="disabled",
            comment_marker="SOC-AI-TRIAGE-V2",
        )
        self._publisher_factory = publisher_factory
        self._comment_client_factory = comment_client_factory
        self._factories = factories

    def __call__(self, message: DispatchMessage) -> TriageExecutionResult:
        try:
            details = execute_live_triage(
                message,
                config=self._config,
                system_prompt_path=self._system_prompt_path,
                **self._factories,
            )
        except LiveTriageError as error:
            raise TriageDependencyError(
                error.reason_code, retryable=error.retryable
            ) from None
        execution = execution_from_triage_result(details.triage_result)
        if not execution.ready or not execution.all_security_gates_passed:
            reason_code = analysis_failure_code(execution.reason_code)
            raise TriageDependencyError(
                reason_code,
                retryable=reason_code
                in {
                    "OLLAMA_UNAVAILABLE",
                    "MODEL_INVOCATION_TIMEOUT",
                    "SENTINEL_TEMPORARY_FAILURE",
                },
            )
        if execution.actions_executed_by_ai != "none":
            raise TriageDependencyError("AUTONOMOUS_ACTION_CLAIMED", retryable=False)
        publication = self._execute_writeback(message, details)
        if publication.reason_code in {
            "COMMENT_PUBLICATION_RETRYABLE_FAILURE",
            "COMMENT_PUBLICATION_TERMINAL_FAILURE",
            "COMMENT_VERIFICATION_FAILED",
        }:
            raise TriageDependencyError(
                publication.reason_code,
                retryable=publication.retryable,
                writeback_mode=publication.writeback_mode,
                writeback_attempted=publication.writeback_attempted,
                comment_duplicate_detected=publication.comment_duplicate_detected,
                comment_verification_passed=publication.comment_verification_passed,
                publication_reason_code=publication.reason_code,
                analysis_hash=execution.analysis_hash,
                comment_hash=execution.comment_hash,
            )
        return execution.model_copy(
            update={
                "reason_code": (
                    publication.reason_code
                    if publication.reason_code
                    in {"COMMENT_PUBLISHED", "COMMENT_ALREADY_EXISTS"}
                    else "PASSED"
                ),
                "writeback_mode": publication.writeback_mode,
                "writeback_attempted": publication.writeback_attempted,
                "sentinel_comment_published": publication.sentinel_comment_published,
                "comment_duplicate_detected": publication.comment_duplicate_detected,
                "comment_verification_passed": publication.comment_verification_passed,
                "publication_reason_code": publication.reason_code,
            }
        )

    def _execute_writeback(
        self, message: DispatchMessage, details: LiveTriageDetails
    ) -> PublicationResult:
        credential = None
        transport = None
        try:
            if self._publisher_factory is not None:
                publisher = self._publisher_factory(config=self._writeback_config)
            elif self._writeback_config.mode == "publish":
                credential = create_development_credential("azure-cli")
                transport = create_development_transport()
                client = self._comment_client_factory(
                    credential=credential,
                    transport=transport,
                    subscription_id=self._config.subscription_id,
                    resource_group=self._config.resource_group,
                    workspace_name=self._config.workspace_name,
                )
                publisher = SentinelCommentPublisher(
                    config=self._writeback_config, client=client
                )
            else:
                publisher = SentinelCommentPublisher(config=self._writeback_config)
            return publisher.publish(
                dispatch=message,
                authorized=details.authorized_incident,
                triage=details.triage_result,
            )
        except Exception:
            return PublicationResult(
                reason_code="COMMENT_PUBLICATION_TERMINAL_FAILURE",
                writeback_mode=self._writeback_config.mode,
            )
        finally:
            for resource in (transport, credential):
                if resource is not None and hasattr(resource, "close"):
                    try:
                        resource.close()
                    except Exception:
                        pass
