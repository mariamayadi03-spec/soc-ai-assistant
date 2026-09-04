import json
from pathlib import Path

import pytest

from soc_ai.analysis_validator import rejected_validation, validate_analysis
from soc_ai.comment_renderer import CommentRenderError, render_advisory_comment
from soc_ai.incident_models import RuntimeIncident
from soc_ai.rag_service import RAGResult, RetrievedChunk
from soc_ai.sanitizer import sanitize_runtime_incident


FIXTURES = Path(__file__).parent / "fixtures"


def valid_validation():
    runtime = RuntimeIncident.model_validate_json(
        (FIXTURES / "synthetic_runtime_incident.json").read_text()
    )
    incident = sanitize_runtime_incident(runtime).sanitized_incident
    rag = RAGResult(
        chunks=[
            RetrievedChunk(
                chunk_id="chunk-" + "a" * 20,
                document_id="doc-" + "b" * 20,
                source="knowledge_base/runbooks/synthetic.md",
                heading="Investigation",
                content="TA0011 Command and Control guidance.",
                score=1.0,
            )
        ],
        citation_allowlist=[("knowledge_base/runbooks/synthetic.md", "Investigation")],
        quarantine_findings=[],
    )
    analysis = json.loads((FIXTURES / "valid_ai_analysis.json").read_text())
    return validate_analysis(analysis, incident=incident, rag_result=rag)


def test_valid_analysis_produces_deterministic_comment_and_hash() -> None:
    validation = valid_validation()
    first = render_advisory_comment(validation)
    second = render_advisory_comment(validation)
    assert first == second
    assert len(first.sha256) == 64


def test_invalid_analysis_cannot_be_rendered() -> None:
    with pytest.raises(CommentRenderError, match="ANALYSIS_NOT_VALIDATED"):
        render_advisory_comment(rejected_validation("TEST_REJECTED"))


def test_comment_begins_with_required_advisory_header() -> None:
    assert render_advisory_comment(valid_validation()).text.startswith(
        "AI TRIAGE - ADVISORY\n"
    )


def test_comment_contains_trace_approval_and_no_action_statement() -> None:
    text = render_advisory_comment(valid_validation()).text
    assert "[SOC-AI-TRACE: advisory-v2-" in text
    assert "analyst approval required" in text
    assert "No action was executed by the AI" in text


def test_comment_contains_no_control_plane_identifier_or_prompt() -> None:
    text = render_advisory_comment(valid_validation()).text
    assert "/subscriptions/" not in text
    assert "11111111-2222-4333-8444-555555555555" not in text
    assert "OUTPUT_SCHEMA" not in text
    assert "SANITIZED_INCIDENT" not in text
