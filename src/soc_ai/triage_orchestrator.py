"""In-memory RAG, analysis, validation, and rendering orchestration."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from .analysis_models import AIAnalysis
from .analysis_validator import (
    AnalysisValidationError,
    AnalysisValidationResult,
    SanitizedValidationReport,
    rejected_validation,
    validate_analysis,
)
from .comment_renderer import CommentRenderError, render_advisory_comment
from .incident_models import SanitizedAIIncident
from .model_client import (
    ChatModel,
    ModelGenerationError,
    ModelStructuralDiagnostics,
    build_grounded_prompt,
    build_ollama_generation_schema,
)
from .rag_service import RAGResult, RAGSecurityError, RAGService


class TriageResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: Literal["ready", "rejected"]
    validation_result: AnalysisValidationResult
    sanitized_analysis: AIAnalysis | None = None
    rendered_comment: str | None = None
    comment_hash: str | None = None
    citation_allowlist: list[tuple[str, str]]
    finding_codes: list[str]
    model_diagnostics: ModelStructuralDiagnostics | None = None
    validation_report: SanitizedValidationReport | None = None


class TriageOrchestrator:
    def __init__(
        self,
        *,
        rag_service: RAGService,
        chat_model: ChatModel,
        system_prompt: str,
    ) -> None:
        self._rag_service = rag_service
        self._chat_model = chat_model
        self._system_prompt = system_prompt

    def analyze(self, incident: SanitizedAIIncident) -> TriageResult:
        try:
            rag_result = self._rag_service.retrieve(incident)
            output_schema = AIAnalysis.model_json_schema()
            generation_schema = build_ollama_generation_schema(AIAnalysis)
            prompt = build_grounded_prompt(incident, rag_result, generation_schema)
            analysis = self._chat_model.generate_analysis(
                system_prompt=self._system_prompt,
                user_prompt=prompt,
                output_schema=output_schema,
            )
        except RAGSecurityError as error:
            reason_code = str(error)
            return self._rejected(
                reason_code if reason_code.isupper() else "RAG_REJECTED"
            )
        except ModelGenerationError as error:
            return self._rejected(
                error.reason_code,
                model_diagnostics=error.diagnostics,
            )
        except Exception:
            return self._rejected("AI_PIPELINE_REJECTED")

        try:
            validation = validate_analysis(
                analysis,
                incident=incident,
                rag_result=rag_result,
                output_schema=output_schema,
            )
        except AnalysisValidationError as error:
            return self._rejected(
                "ANALYSIS_VALIDATOR_EXCEPTION",
                validation_report=error.report,
            )
        finding_codes = [
            finding.reason_code for finding in rag_result.quarantine_findings
        ]
        if not validation.valid_for_advisory:
            return TriageResult(
                outcome="rejected",
                validation_result=validation,
                citation_allowlist=rag_result.citation_allowlist,
                finding_codes=finding_codes,
                validation_report=validation.validation_report,
            )
        try:
            rendered = render_advisory_comment(validation)
        except CommentRenderError:
            return TriageResult(
                outcome="rejected",
                validation_result=rejected_validation("COMMENT_REJECTED"),
                citation_allowlist=rag_result.citation_allowlist,
                finding_codes=finding_codes,
                validation_report=validation.validation_report,
            )
        return TriageResult(
            outcome="ready",
            validation_result=validation,
            sanitized_analysis=validation.sanitized_analysis,
            rendered_comment=rendered.text,
            comment_hash=rendered.sha256,
            citation_allowlist=rag_result.citation_allowlist,
            finding_codes=finding_codes,
            validation_report=validation.validation_report,
        )

    @staticmethod
    def _rejected(
        reason_code: str,
        *,
        model_diagnostics: ModelStructuralDiagnostics | None = None,
        validation_report: SanitizedValidationReport | None = None,
    ) -> TriageResult:
        return TriageResult(
            outcome="rejected",
            validation_result=rejected_validation(reason_code),
            citation_allowlist=[],
            finding_codes=[],
            model_diagnostics=model_diagnostics,
            validation_report=validation_report,
        )
