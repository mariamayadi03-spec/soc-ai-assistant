"""Explicit live, end-to-end, nonpublishing grounded-AI dry run."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any
from uuid import UUID, uuid4

from soc_ai.analysis_models import AIAnalysis
from soc_ai.analysis_validator import SanitizedValidationReport
from soc_ai.auth import (
    DevelopmentAuthenticationError,
    DevelopmentTransportError,
    create_development_credential,
    create_development_transport,
)
from soc_ai.config import (
    ConfigurationError,
    load_live_ai_dry_run_config,
    load_ollama_config,
)
from soc_ai.model_client import (
    ModelGenerationError,
    ModelStructuralDiagnostics,
    OllamaChatModel,
    build_ollama_generation_schema,
)
from soc_ai.models import DispatchMessage, calculate_idempotency_key
from soc_ai.ollama_adapter import (
    OllamaAdapterError,
    check_ollama_models,
)
from soc_ai.rag_service import ApprovedMarkdownLoader, OllamaEmbeddingGenerator, RAGService
from soc_ai.runtime_artifacts import (
    ArtifactSecurityError,
    RuntimeArtifactWriter,
    ensure_safe_artifact_content,
)
from soc_ai.sentinel_adapter import retrieve_authorized_runtime_incident
from soc_ai.sentinel_client import SentinelReadClient
from soc_ai.sentinel_types import (
    SentinelAuthenticationError,
    SentinelAuthorizationError,
    SentinelNotFoundError,
    SentinelReadError,
)
from soc_ai.triage_orchestrator import TriageOrchestrator


ROOT_DIR = Path(__file__).resolve().parents[1]
SYSTEM_PROMPT_PATH = ROOT_DIR / "prompts" / "soc_system_prompt.txt"
ANALYSIS_SCHEMA_PATH = ROOT_DIR / "schemas" / "ai_output.schema.json"

SUCCESS_ENDING = (
    "[PASS] Sentinel incident authorization passed.",
    "[PASS] Incident sanitization passed.",
    "[PASS] RAG retrieval passed.",
    "[PASS] Structured AI output passed.",
    "[PASS] Grounding and safety validation passed.",
    "[PASS] Advisory comment preview rendered.",
    "[DRY-RUN] No Sentinel comment was published.",
    "[READY] Live grounded AI triage dry run completed.",
)


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("INVALID_ARGUMENT")


def build_parser() -> argparse.ArgumentParser:
    parser = SafeArgumentParser(description="Live nonpublishing grounded-AI dry run.")
    parser.add_argument("--check-ollama", action="store_true")
    parser.add_argument("--check-structured-output", action="store_true")
    parser.add_argument("--auth", choices=("azure-cli",))
    parser.add_argument("--incident-resource-name")
    parser.add_argument("--incident-number")
    parser.add_argument("--dry-run", action="store_true")
    return parser


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _failure_code(reason_code: str) -> str:
    if reason_code in {"EMBEDDING_CLIENT_UNAVAILABLE"}:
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
    }:
        return reason_code
    if reason_code == "MODEL_INVOCATION_FAILED":
        return "MODEL_INVOCATION_FAILED"
    if reason_code in {"MODEL_TIMEOUT", "MODEL_INVOCATION_TIMEOUT"}:
        return "MODEL_INVOCATION_TIMEOUT"
    if reason_code in {
        "MODEL_REQUEST_SCHEMA_REJECTED",
        "MODEL_CONTEXT_LIMIT_EXCEEDED",
        "MODEL_NOT_AVAILABLE",
    }:
        return reason_code
    return "ANALYSIS_VALIDATION_FAILED"


def _authorization_failure_code(reason_code: str) -> str:
    if reason_code in {
        "INCIDENT_RESOURCE_NAME_MISMATCH",
        "INCIDENT_NUMBER_MISMATCH",
        "DISPATCH_INVALID",
    }:
        return "INCIDENT_BINDING_FAILED"
    if reason_code in {
        "RELATED_ANALYTIC_RULE_IDS_MISSING",
        "RELATED_ANALYTIC_RULE_IDS_EMPTY",
        "RELATED_ANALYTIC_RULE_ID_INVALID",
        "APPROVED_RULE_NOT_PRESENT",
    }:
        return "ANALYTIC_RULE_NOT_AUTHORIZED"
    return "INCIDENT_BINDING_FAILED"


def _safe_failure_receipt(
    writer: RuntimeArtifactWriter | None,
    *,
    started_at: datetime,
    incident_number: int | None,
    reason_code: str,
    model_diagnostics: Mapping[str, Any] | None = None,
    failed_control_count: int | None = None,
    validation_report_created: bool = False,
) -> None:
    if writer is None:
        return
    receipt = {
        "schema_version": "1.0",
        "started_at_utc": started_at.isoformat().replace("+00:00", "Z"),
        "ended_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "incident_number": incident_number,
        "result": "FAILED",
        "reason_code": reason_code,
        "actions_executed_by_ai": "none",
        "sentinel_comment_published": False,
        "failed_control_count": failed_control_count,
        "validation_report_created": validation_report_created,
    }
    if model_diagnostics is not None:
        response_received = bool(model_diagnostics.get("response_received", False))
        receipt.update(
            {
                "phase": model_diagnostics.get("phase", "structured_output"),
                "configured_timeout_seconds": model_diagnostics.get(
                    "configured_timeout_seconds", 180
                ),
                "elapsed_duration_bucket": model_diagnostics.get(
                    "elapsed_duration_bucket", "under-1-second"
                ),
                "exception_type": model_diagnostics.get("exception_type"),
                "http_status_code": model_diagnostics.get("http_status_code"),
                "schema_character_count_bucket": model_diagnostics.get(
                    "schema_character_count_bucket", "1-4096"
                ),
                "schema_keyword_names": model_diagnostics.get(
                    "schema_keyword_names", []
                ),
                "response_received": response_received,
                "output_character_count_bucket": model_diagnostics.get(
                    "output_character_count_bucket", "none"
                ),
                "json_parsing_passed": model_diagnostics.get(
                    "json_parsing_passed", False
                ),
                "schema_validation_passed": model_diagnostics.get(
                    "schema_validation_passed", False
                ),
                "repair_attempted": model_diagnostics.get(
                    "repair_attempted", False
                ),
                "error_locations": model_diagnostics.get("error_locations", []),
                "error_types": model_diagnostics.get("error_types", []),
                "final_reason_code": model_diagnostics.get(
                    "final_reason_code", reason_code
                ),
            }
        )
        if response_received:
            receipt["model_output_character_count"] = model_diagnostics.get(
                "model_output_character_count", 0
            )
            receipt["done_reason"] = model_diagnostics.get("done_reason")
    try:
        writer.write_artifacts({"dry_run_receipt.json": receipt})
    except ArtifactSecurityError:
        return


def _fail(
    output: Callable[[str], None],
    reason_code: str,
    *,
    writer: RuntimeArtifactWriter | None,
    started_at: datetime,
    incident_number: int | None,
    model_diagnostics: Mapping[str, Any] | None = None,
    failed_control_count: int | None = None,
    validation_report_created: bool = False,
) -> int:
    _safe_failure_receipt(
        writer,
        started_at=started_at,
        incident_number=incident_number,
        reason_code=reason_code,
        model_diagnostics=model_diagnostics,
        failed_control_count=failed_control_count,
        validation_report_created=validation_report_created,
    )
    output(f"[FAIL] {reason_code}")
    return 1


def _write_validation_report(
    writer: RuntimeArtifactWriter,
    report: SanitizedValidationReport,
) -> None:
    writer.write_artifacts(
        {"analysis_validation.json": report.model_dump(mode="json")}
    )


def _emit_failed_controls(
    report: SanitizedValidationReport,
    output: Callable[[str], None],
) -> None:
    for control in report.controls:
        if not control.passed:
            output(
                f"[FAIL] {control.control_id} - {control.reason_code} - "
                f"violations={control.violation_count}"
            )


def run_ollama_check(
    *,
    environ: Mapping[str, str] | None = None,
    ollama_check_factory: Callable[..., Any] = check_ollama_models,
    output: Callable[[str], None] = print,
) -> int:
    """Check only loopback discovery and embedding; never authenticate to Azure."""

    try:
        config = load_ollama_config(environ)
    except ConfigurationError:
        output("[FAIL] CONFIGURATION_INVALID")
        return 1
    try:
        ollama_check_factory(
            endpoint=config.ollama_endpoint,
            chat_model=config.chat_model,
            embedding_model=config.embedding_model,
            timeout_seconds=config.ollama_timeout_seconds,
            minimal_embedding=True,
        )
    except OllamaAdapterError as error:
        output(f"[FAIL] {error.diagnostic_text()}")
        return 1
    except Exception as error:
        name = type(error).__name__
        safe_name = name if name.isidentifier() and len(name) <= 100 else "Exception"
        output(f"[FAIL] OLLAMA_UNAVAILABLE: OLLAMA_CHECK_FAILED: {safe_name}")
        return 1

    for line in (
        "[PASS] Ollama loopback endpoint available.",
        f"[PASS] Chat model available: {config.chat_model}",
        f"[PASS] Embedding model available: {config.embedding_model}",
        "[PASS] Minimal embedding test succeeded.",
        "[READY] Ollama adapter check passed.",
    ):
        output(line)
    return 0


def _emit_structural_diagnostics(
    diagnostics: ModelStructuralDiagnostics | None,
    *,
    status: str,
    output: Callable[[str], None],
) -> None:
    if diagnostics is None:
        return
    values = (
        ("response_received", str(diagnostics.response_received).lower()),
        ("done_reason", diagnostics.done_reason or "none"),
        ("output_character_count_bucket", diagnostics.output_character_count_bucket),
        ("schema_character_count_bucket", diagnostics.schema_character_count_bucket),
        ("schema_keyword_names", ",".join(diagnostics.schema_keyword_names)),
        ("configured_timeout_seconds", str(diagnostics.configured_timeout_seconds)),
        ("exception_type", diagnostics.exception_type or "none"),
        ("http_status_code", str(diagnostics.http_status_code or "none")),
        ("classified_reason_code", diagnostics.final_reason_code),
    )
    for name, value in values:
        output(f"[{status}] {name}={value}")


def run_structured_output_check(
    *,
    environ: Mapping[str, str] | None = None,
    ollama_check_factory: Callable[..., Any] = check_ollama_models,
    chat_factory: Callable[..., Any] = OllamaChatModel,
    output: Callable[[str], None] = print,
) -> int:
    """Exercise only production structured generation with synthetic data."""

    try:
        config = load_ollama_config(environ)
        discovery = ollama_check_factory(
            endpoint=config.ollama_endpoint,
            chat_model=config.chat_model,
            embedding_model=config.embedding_model,
            timeout_seconds=config.ollama_timeout_seconds,
            minimal_embedding=False,
        )
        generation_schema = build_ollama_generation_schema(AIAnalysis)
        prompt = "\n".join(
            (
                "Return a synthetic non-incident SOC analysis as JSON.",
                "Use no real people, systems, addresses, identifiers, or events.",
                "No action was executed and every response action requires approval.",
                "OUTPUT_SCHEMA:",
                json.dumps(generation_schema, sort_keys=True, separators=(",", ":")),
            )
        )
        model = chat_factory(
            endpoint=config.ollama_endpoint,
            model=discovery.chat_model,
            backend=discovery.backend,
            timeout_seconds=config.ollama_timeout_seconds,
        )
        analysis = model.generate_analysis(
            system_prompt="Produce only schema-constrained synthetic JSON.",
            user_prompt=prompt,
            output_schema=AIAnalysis.model_json_schema(),
        )
        AIAnalysis.model_validate(analysis)
    except ConfigurationError:
        output("[FAIL] CONFIGURATION_INVALID")
        return 1
    except OllamaAdapterError as error:
        output(f"[FAIL] {error.reason_code}")
        return 1
    except ModelGenerationError as error:
        output(f"[FAIL] {error.reason_code}")
        _emit_structural_diagnostics(error.diagnostics, status="FAIL", output=output)
        return 1
    except Exception as error:
        name = type(error).__name__
        safe_name = name if name.isidentifier() and len(name) <= 100 else "Exception"
        output(f"[FAIL] STRUCTURED_OUTPUT_CHECK_FAILED: {safe_name}")
        return 1

    output("[PASS] Structured output validated with the production generation schema.")
    _emit_structural_diagnostics(
        getattr(model, "last_diagnostics", None), status="PASS", output=output
    )
    return 0


def run_live_ai_dry_run(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    credential_factory: Callable[[str], Any] = create_development_credential,
    transport_factory: Callable[[], Any] = create_development_transport,
    client_factory: Callable[..., Any] = SentinelReadClient,
    embedding_factory: Callable[..., Any] = OllamaEmbeddingGenerator,
    chat_factory: Callable[..., Any] = OllamaChatModel,
    rag_factory: Callable[..., Any] | None = None,
    ollama_check_factory: Callable[..., Any] = check_ollama_models,
    artifact_writer_factory: Callable[..., RuntimeArtifactWriter] = RuntimeArtifactWriter,
    output: Callable[[str], None] = print,
) -> int:
    """Run the pipeline with injectable boundaries for wholly offline tests."""

    started_at = datetime.now(timezone.utc)
    started_clock = monotonic()
    writer: RuntimeArtifactWriter | None = None
    incident_number: int | None = None
    try:
        arguments = build_parser().parse_args(argv)
        if arguments.check_structured_output:
            if any(
                (
                    arguments.check_ollama,
                    arguments.auth,
                    arguments.incident_resource_name,
                    arguments.incident_number,
                    arguments.dry_run,
                )
            ):
                raise ValueError
            return run_structured_output_check(
                environ=environ,
                ollama_check_factory=ollama_check_factory,
                chat_factory=chat_factory,
                output=output,
            )
        if arguments.check_ollama:
            if any(
                (
                    arguments.auth,
                    arguments.incident_resource_name,
                    arguments.incident_number,
                    arguments.dry_run,
                )
            ):
                raise ValueError
            return run_ollama_check(
                environ=environ,
                ollama_check_factory=ollama_check_factory,
                output=output,
            )
        if not arguments.dry_run:
            raise ValueError
        if arguments.auth != "azure-cli":
            raise ValueError
        if arguments.incident_resource_name is None or arguments.incident_number is None:
            raise ValueError
        incident_name = UUID(arguments.incident_resource_name)
        if "/" in arguments.incident_resource_name:
            raise ValueError
        incident_number = int(arguments.incident_number)
        if incident_number <= 0 or str(incident_number) != arguments.incident_number.strip():
            raise ValueError
    except (ValueError, TypeError, argparse.ArgumentError, SystemExit):
        return _fail(
            output,
            "INCIDENT_BINDING_FAILED",
            writer=None,
            started_at=started_at,
            incident_number=None,
        )

    try:
        config = load_live_ai_dry_run_config(environ, repository_root=ROOT_DIR)
    except ConfigurationError:
        return _fail(
            output,
            "CONFIGURATION_INVALID",
            writer=None,
            started_at=started_at,
            incident_number=incident_number,
        )

    correlation_id = uuid4()
    correlation_hash = _sha256_bytes(str(correlation_id).encode("ascii"))[:24]
    forbidden_values = (
        str(config.subscription_id),
        str(incident_name),
        str(config.approved_rule_id),
    )
    try:
        writer = artifact_writer_factory(
            repository_root=ROOT_DIR,
            runtime_directory=config.runtime_directory,
            correlation_hash=correlation_hash,
            forbidden_values=forbidden_values,
        )
    except ArtifactSecurityError:
        return _fail(
            output,
            "ARTIFACT_REDACTION_FAILED",
            writer=None,
            started_at=started_at,
            incident_number=incident_number,
        )

    dispatch = DispatchMessage(
        schema_version="2.0",
        event_type="sentinel.incident.created",
        source_playbook="PB-03-Enrich-Threat-Intelligence",
        incident_resource_name=incident_name,
        incident_number=incident_number,
        enqueued_at_utc=started_at,
        correlation_id=correlation_id,
        idempotency_key=calculate_idempotency_key(config.workspace_alias, incident_name),
    )
    try:
        credential = credential_factory(arguments.auth)
        transport = transport_factory()
        client = client_factory(
            credential=credential,
            transport=transport,
            subscription_id=config.subscription_id,
            resource_group=config.resource_group,
            workspace_name=config.workspace_name,
        )
        authorized = retrieve_authorized_runtime_incident(
            dispatch,
            client,
            config.approved_rule_id,
            workspace_alias=config.workspace_alias,
        )
    except (DevelopmentAuthenticationError, SentinelAuthenticationError):
        return _fail(output, "AZURE_AUTHENTICATION_FAILED", writer=writer, started_at=started_at, incident_number=incident_number)
    except SentinelAuthorizationError:
        return _fail(output, "SENTINEL_ACCESS_DENIED", writer=writer, started_at=started_at, incident_number=incident_number)
    except SentinelNotFoundError:
        return _fail(output, "INCIDENT_NOT_FOUND", writer=writer, started_at=started_at, incident_number=incident_number)
    except (DevelopmentTransportError, SentinelReadError):
        return _fail(output, "INCIDENT_BINDING_FAILED", writer=writer, started_at=started_at, incident_number=incident_number)
    except Exception:
        return _fail(output, "INCIDENT_BINDING_FAILED", writer=writer, started_at=started_at, incident_number=incident_number)

    if not authorized.authorization.authorized:
        return _fail(
            output,
            _authorization_failure_code(authorized.authorization.reason_code),
            writer=writer,
            started_at=started_at,
            incident_number=incident_number,
        )
    sanitization = authorized.sanitization_result
    if sanitization is None or not sanitization.safe_to_process or sanitization.sanitized_incident is None:
        return _fail(output, "SANITIZATION_REJECTED", writer=writer, started_at=started_at, incident_number=incident_number)
    incident = sanitization.sanitized_incident

    try:
        ollama_check = ollama_check_factory(
            endpoint=config.ollama_endpoint,
            chat_model=config.chat_model,
            embedding_model=config.embedding_model,
            timeout_seconds=config.ollama_timeout_seconds,
            minimal_embedding=False,
        )
    except OllamaAdapterError as error:
        return _fail(output, error.reason_code, writer=writer, started_at=started_at, incident_number=incident_number)
    except Exception:
        return _fail(output, "OLLAMA_UNAVAILABLE", writer=writer, started_at=started_at, incident_number=incident_number)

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
        system_prompt = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")
        result = TriageOrchestrator(
            rag_service=rag_service,
            chat_model=chat_model,
            system_prompt=system_prompt,
        ).analyze(incident)
    except Exception:
        return _fail(output, "RAG_REJECTED", writer=writer, started_at=started_at, incident_number=incident_number)

    if result.outcome != "ready" or result.sanitized_analysis is None or result.rendered_comment is None:
        reason = result.validation_result.reason_codes[0] if result.validation_result.reason_codes else "ANALYSIS_REJECTED"
        diagnostics = (
            result.model_diagnostics.model_dump(mode="json")
            if result.model_diagnostics is not None
            else None
        )
        report_created = False
        failed_control_count: int | None = None
        if result.validation_report is not None:
            failed_control_count = result.validation_report.failed_control_count
            try:
                _write_validation_report(writer, result.validation_report)
                report_created = True
            except ArtifactSecurityError:
                return _fail(
                    output,
                    "ARTIFACT_REDACTION_FAILED",
                    writer=writer,
                    started_at=started_at,
                    incident_number=incident_number,
                )
            _emit_failed_controls(result.validation_report, output)
        return _fail(
            output,
            _failure_code(reason),
            writer=writer,
            started_at=started_at,
            incident_number=incident_number,
            model_diagnostics=diagnostics,
            failed_control_count=failed_control_count,
            validation_report_created=report_created,
        )

    retrieval_manifest = {
        "documents": [
            {"source": source, "heading": heading}
            for source, heading in result.citation_allowlist
        ],
        "finding_codes": result.finding_codes,
        "retrieved_chunk_count": len(result.citation_allowlist),
    }
    validation_payload = result.validation_result.model_dump(mode="json")
    analysis_payload = result.sanitized_analysis.model_dump(mode="json")
    ended_at = datetime.now(timezone.utc)
    receipt = {
        "schema_version": "1.0",
        "started_at_utc": started_at.isoformat().replace("+00:00", "Z"),
        "ended_at_utc": ended_at.isoformat().replace("+00:00", "Z"),
        "incident_number": incident.incident_number,
        "alert_count": len(incident.evidence),
        "entity_counts": {
            "account": len(incident.accounts),
            "host": len(incident.hosts),
            "generic_ip": len(incident.ip_addresses),
            "source_ip": len(incident.source_ips),
            "destination_ip": len(incident.destination_ips),
            "file_hash": len(incident.file_hashes),
        },
        "comment_count": authorized.comment_count,
        "chat_model": config.chat_model,
        "embedding_model": config.embedding_model,
        "configured_timeout_seconds": config.ollama_timeout_seconds,
        "knowledge_hash": _sha256_bytes(json.dumps(retrieval_manifest, sort_keys=True).encode("utf-8")),
        "schema_hash": _sha256_bytes(ANALYSIS_SCHEMA_PATH.read_bytes()),
        "validation_gates": result.validation_result.validation_gates,
        "analysis_hash": result.validation_result.analysis_hash,
        "comment_hash": result.comment_hash,
        "result": "READY",
        "actions_executed_by_ai": "none",
        "sentinel_comment_published": False,
        "failed_control_count": 0,
        "validation_report_created": True,
    }
    artifacts = {
        "analysis_validation.json": result.validation_report.model_dump(mode="json"),
        "sanitized_incident.json": incident.model_dump(mode="json"),
        "retrieval_manifest.json": retrieval_manifest,
        "validated_analysis.json": analysis_payload,
        "validation_result.json": validation_payload,
        "dry_run_receipt.json": receipt,
        "advisory_comment_preview.txt": result.rendered_comment,
    }
    summary_lines = [
        f"[INFO] Incident {incident.incident_number}: {incident.title}",
        f"[INFO] Severity={incident.severity}; Status={incident.status}",
        f"[INFO] Alerts={len(incident.evidence)}; Existing comment count={authorized.comment_count}",
        f"[INFO] Models: chat={config.chat_model}; embedding={config.embedding_model}",
        *[
            f"[INFO] Retrieved: {source} | {heading}"
            for source, heading in result.citation_allowlist
        ],
        f"[INFO] Analysis hash prefix: {result.validation_result.analysis_hash[:12]}",
        f"[INFO] Comment hash prefix: {result.comment_hash[:12]}",
        f"[INFO] Runtime duration: {monotonic() - started_clock:.3f}s",
        *SUCCESS_ENDING,
    ]
    try:
        ensure_safe_artifact_content("\n".join(summary_lines), forbidden_values=forbidden_values)
        writer.write_artifacts(artifacts)
    except ArtifactSecurityError:
        return _fail(output, "ARTIFACT_REDACTION_FAILED", writer=writer, started_at=started_at, incident_number=incident_number)

    for line in summary_lines:
        output(line)
    return 0


def main() -> int:
    return run_live_ai_dry_run(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
