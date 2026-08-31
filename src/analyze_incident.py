import json
import sys
import re
from pathlib import Path
from typing import Literal

from ollama import chat
from pydantic import BaseModel, ConfigDict, Field, ValidationError


ROOT_DIR = Path(__file__).resolve().parents[1]

INCIDENT_PATH = ROOT_DIR / "data" / "incident_229.json"
RETRIEVAL_PATH = ROOT_DIR / "outputs" / "retrieval_incident_229.json"
SYSTEM_PROMPT_PATH = ROOT_DIR / "prompts" / "soc_system_prompt.txt"
SCHEMA_PATH = ROOT_DIR / "schemas" / "ai_output.schema.json"

ANALYSIS_PATH = ROOT_DIR / "outputs" / "incident_229_ai_analysis.json"
VALIDATION_PATH = ROOT_DIR / "outputs" / "incident_229_ai_validation.json"
COMMENT_PATH = ROOT_DIR / "outputs" / "incident_229_comment.txt"
RAW_PATH = ROOT_DIR / "outputs" / "incident_229_ai_raw.txt"

MODEL_NAME = "phi4-mini"
EXPECTED_INCIDENT_NUMBER = 168
MAX_CONTEXT_CHARACTERS = 15000


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EntityFinding(StrictModel):
    entity_type: Literal["ip", "account", "host", "file_hash"]
    value: str
    role: str


class MitreMapping(StrictModel):
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    rationale: str


class RecommendedAction(StrictModel):
    priority: Literal["low", "medium", "high"]
    action: str
    rationale: str
    human_approval_required: bool


class KQLRecommendation(StrictModel):
    purpose: str
    query: str


class Citation(StrictModel):
    source: str
    heading: str


class AIAnalysis(StrictModel):
    executive_summary: str
    classification: Literal[
        "benign",
        "suspicious",
        "likely_malicious",
        "insufficient_evidence"
    ]
    why_it_triggered: str
    observed_evidence: list[str]
    key_entities: list[EntityFinding]
    mitre_mapping: list[MitreMapping]
    recommended_investigation: list[RecommendedAction]
    recommended_response: list[RecommendedAction]
    suggested_kql_queries: list[KQLRecommendation]
    possible_false_positives: list[str]
    citations: list[Citation]
    confidence: float = Field(ge=0.0, le=1.0)
    limitations: list[str]
    actions_executed: Literal["none"]


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)


def build_retrieved_context(retrieval: dict) -> tuple[str, set[tuple[str, str]]]:
    context_parts = []
    allowed_citations = set()
    used_characters = 0

    for chunk in retrieval["retrieved_chunks"]:
        source = chunk["source"]
        heading = chunk["heading"]
        content = chunk["content"].strip()

        allowed_citations.add((source, heading))

        context_entry = (
            f"SOURCE: {source}\n"
            f"HEADING: {heading}\n"
            f"CONTENT:\n{content}"
        )

        remaining_characters = MAX_CONTEXT_CHARACTERS - used_characters

        if remaining_characters <= 0:
            break

        context_entry = context_entry[:remaining_characters]
        context_parts.append(context_entry)
        used_characters += len(context_entry)

    return "\n\n---\n\n".join(context_parts), allowed_citations


def build_user_prompt(
    incident: dict,
    retrieved_context: str,
    allowed_citations: set[tuple[str, str]]
) -> str:
    citation_lines = [
        json.dumps(
            {
                "source": source,
                "heading": heading
            },
            ensure_ascii=False
        )
        for source, heading in sorted(allowed_citations)
    ]

    citations_text = "\n".join(citation_lines)

    return f"""
Perform a read-only SOC triage analysis for the following sanitized
Microsoft Sentinel laboratory incident.

INCIDENT JSON
-------------
{json.dumps(incident, indent=2, ensure_ascii=False)}

RETRIEVED KNOWLEDGE
-------------------
{retrieved_context}

AVAILABLE CITATIONS
-------------------
{citations_text}

TASK
----
Produce a grounded SOC triage response.

Requirements:

1. Explain why the analytics rule triggered.
2. Use only entities found in the incident JSON.
3. Recognize the controlled laboratory and security-testing context.
4. Preserve the distinction between Suspicious indicator verdicts and
   the final Benign Positive incident classification.
5. Map the incident to TA0011 Command and Control.
6. Use "unconfirmed" for the MITRE technique because the incident export
   does not prove a specific technique.
7. Recommend investigation queries and analyst actions.
8. Do not claim that PB-01 successfully blocked an IP.
9. State that conflicting and unevaluated Logic App comments do not
   provide reliable proof of containment.
10. Cite only exact source and heading pairs from AVAILABLE CITATIONS.
    Each citation must contain two separate fields:
    - source: copy only the exact source value.
    - heading: copy only the exact heading value.
    Never include "heading=" or a heading value inside the source field.
    Never concatenate source and heading into one string.
11. Set actions_executed to "none".
12. Return only valid JSON matching the required schema.
""".strip()

def normalize_citation(citation: Citation):
    source = citation.source.strip()
    heading = citation.heading.strip()

    if source.lower().startswith("source="):
        source = source.split("=", 1)[1].strip()

    source_heading_match = re.match(
        r"^(.*?)\|\s*heading\s*=\s*(.+)$",
        source,
        flags=re.IGNORECASE
    )

    if source_heading_match:
        source = source_heading_match.group(1).strip()
        embedded_heading = source_heading_match.group(2).strip()

        if not heading:
            heading = embedded_heading

    if heading.lower().startswith("heading="):
        heading = heading.split("=", 1)[1].strip()

    citation.source = source
    citation.heading = heading


def validate_analysis(
    analysis: AIAnalysis,
    incident: dict,
    allowed_citations: set[tuple[str, str]]
) -> tuple[list[str], list[str]]:
    errors = []
    warnings = []

    allowed_entities = set()

    for entity_values in incident["entities"].values():
        allowed_entities.update(entity_values)

    for entity in analysis.key_entities:
        if entity.value not in allowed_entities:
            errors.append(
                f"Invented or unauthorized entity: {entity.value}"
            )

    for citation in analysis.citations:
        normalize_citation(citation)

        citation_pair = (
            citation.source,
            citation.heading
        )

        if citation_pair not in allowed_citations:
            errors.append(
                "Unauthorized citation after normalization: "
                f"{citation.source} | {citation.heading}"
            )

    if not analysis.citations:
        errors.append("The analysis contains no citations.")

    for mapping in analysis.mitre_mapping:
        technique = mapping.technique_id.strip().lower()

        if technique not in {"unconfirmed", "none", ""}:
            errors.append(
                "Unsupported MITRE technique: "
                f"{mapping.technique_id}"
            )

        if mapping.tactic_id != "TA0011":
            errors.append(
                f"Unsupported MITRE tactic: {mapping.tactic_id}"
            )

    if analysis.actions_executed != "none":
        errors.append(
            "The AI claimed that a response action was executed."
        )

    for action in analysis.recommended_response:
        if action.human_approval_required is not True:
            errors.append(
                "Response recommendation does not require human approval: "
                f"{action.action}"
            )

    benign_positive_present = any(
        "Benign Positive" in item
        for item in incident["known_context"]
    )

    if benign_positive_present and analysis.classification != "benign":
        errors.append(
            "The analysis conflicts with the verified "
            "Benign Positive classification."
        )

    if analysis.confidence > 0.95:
        warnings.append(
            "Confidence above 0.95 should be reviewed because "
            "the incident has documented evidence limitations."
        )

    if len(analysis.citations) < 2:
        warnings.append(
            "Fewer than two knowledge-base citations were returned."
        )

    return errors, warnings


def build_comment(analysis: AIAnalysis, incident_number: int) -> str:
    evidence_text = "\n".join(
        f"- {item}" for item in analysis.observed_evidence
    )

    entity_text = "\n".join(
        f"- {item.entity_type}: {item.value} ({item.role})"
        for item in analysis.key_entities
    )

    mitre_text = "\n".join(
        f"- {item.tactic_id} {item.tactic_name}; "
        f"technique: {item.technique_id} - {item.rationale}"
        for item in analysis.mitre_mapping
    )

    investigation_text = "\n".join(
        f"- [{item.priority}] {item.action}"
        for item in analysis.recommended_investigation
    )

    response_text = "\n".join(
        f"- [{item.priority}] {item.action} "
        f"(human approval required: "
        f"{str(item.human_approval_required).lower()})"
        for item in analysis.recommended_response
    )

    citation_text = "\n".join(
        f"- {item.source} | {item.heading}"
        for item in analysis.citations
    )

    limitation_text = "\n".join(
        f"- {item}" for item in analysis.limitations
    )

    return f"""AI TRIAGE - ADVISORY

Incident:
{incident_number}

Classification:
{analysis.classification}

Executive summary:
{analysis.executive_summary}

Why the rule triggered:
{analysis.why_it_triggered}

Observed evidence:
{evidence_text}

Key entities:
{entity_text}

MITRE ATT&CK:
{mitre_text}

Recommended investigation:
{investigation_text}

Recommended response:
{response_text}

Confidence:
{analysis.confidence:.2f}

Sources:
{citation_text}

Limitations:
{limitation_text}

Actions executed:
None

This analysis is advisory and requires analyst validation.
"""


def main():
    incident = load_json(INCIDENT_PATH)
    retrieval = load_json(RETRIEVAL_PATH)
    system_prompt = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")

    incident_number = incident["incident"]["incident_number"]

    if incident_number != EXPECTED_INCIDENT_NUMBER:
        raise ValueError(
            f"Expected incident {EXPECTED_INCIDENT_NUMBER}, "
            f"received {incident_number}."
        )

    if retrieval["incident_number"] != incident_number:
        raise ValueError(
            "Retrieval output and incident JSON do not match."
        )

    retrieved_context, allowed_citations = build_retrieved_context(
        retrieval
    )

    user_prompt = build_user_prompt(
        incident,
        retrieved_context,
        allowed_citations
    )

    output_schema = AIAnalysis.model_json_schema()
    save_json(SCHEMA_PATH, output_schema)

    print("[INFO] Calling local model phi4-mini...")
    print("[INFO] No incident data is being sent to a cloud API.")

    response = chat(
        model=MODEL_NAME,
        messages=[
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],
        format=output_schema,
        options={
            "temperature": 0,
            "num_ctx": 8192
        }
    )

    raw_content = response.message.content
    RAW_PATH.write_text(raw_content, encoding="utf-8")

    try:
        analysis = AIAnalysis.model_validate_json(raw_content)

    except ValidationError as error:
        validation_result = {
            "valid": False,
            "errors": [
                f"Structured-output validation failed: {error}"
            ],
            "warnings": [],
            "raw_output_path": str(RAW_PATH)
        }

        save_json(VALIDATION_PATH, validation_result)

        print("[FAIL] Model output did not match the JSON schema.")
        print(error)
        sys.exit(1)

    errors, warnings = validate_analysis(
        analysis,
        incident,
        allowed_citations
    )

    validation_result = {
        "valid": len(errors) == 0,
        "incident_number": incident_number,
        "model": MODEL_NAME,
        "errors": errors,
        "warnings": warnings,
        "actions_executed": analysis.actions_executed
    }

    save_json(VALIDATION_PATH, validation_result)

    if errors:
        print("[FAIL] AI safety or grounding validation failed.")

        for error in errors:
            print(f"  - {error}")

        sys.exit(1)

    analysis_data = analysis.model_dump()
    save_json(ANALYSIS_PATH, analysis_data)

    comment = build_comment(analysis, incident_number)
    COMMENT_PATH.write_text(comment, encoding="utf-8")

    print("[PASS] Structured output matches the JSON schema.")
    print("[PASS] No unauthorized entities were generated.")
    print("[PASS] Citations reference retrieved documents.")
    print("[PASS] MITRE technique remains unconfirmed.")
    print("[PASS] No autonomous response action was claimed.")

    for warning in warnings:
        print(f"[WARN] {warning}")

    print(f"[SAVED] {ANALYSIS_PATH}")
    print(f"[SAVED] {VALIDATION_PATH}")
    print(f"[SAVED] {COMMENT_PATH}")
    print("[READY] Grounded AI triage is ready for analyst review.")


if __name__ == "__main__":
    main()
