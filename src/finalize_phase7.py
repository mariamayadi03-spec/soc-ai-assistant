"""Read-only Phase 7 final validator for the SOC AI Assistant MVP."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT_DIR / "outputs" / "final_validation"
EVIDENCE_DIR = ROOT_DIR / "evidence" / "phase7"
VALIDATOR_VERSION = "1.1"

INCIDENT_NUMBER = 168
EXPECTED_TITLE = "network connection involving malicious ip 198.51.100.25"
EXPECTED_IP = "198.51.100.25"
TRACE_MARKER = "[SOC-AI-TRACE: incident-168-phi4-mini-v1]"

PATHS = {
    "incident": ROOT_DIR / "data" / "incident_229.json",
    "retrieval": ROOT_DIR / "outputs" / "retrieval_incident_229.json",
    "analysis": ROOT_DIR / "outputs" / "incident_229_ai_analysis.json",
    "analysis_validation": ROOT_DIR
    / "outputs"
    / "incident_229_ai_validation.json",
    "comment": ROOT_DIR / "outputs" / "incident_229_comment.txt",
    "evaluation": ROOT_DIR
    / "outputs"
    / "evaluation"
    / "evaluation_summary.json",
    "writeback_receipt": ROOT_DIR
    / "outputs"
    / "sentinel_writeback_incident_168.json",
    "analyzer": ROOT_DIR / "src" / "analyze_incident.py",
    "retriever": ROOT_DIR / "src" / "retrieve_context.py",
    "evaluator": ROOT_DIR / "src" / "evaluate_ai.py",
    "publisher": ROOT_DIR / "src" / "publish_to_sentinel.py",
}

REQUIRED_EVIDENCE_STEMS = {
    "01_phase5_evaluation": "Phase 5 evaluation showing 3/3 tests",
    "02_phase6_terminal_ready": "Publisher v1.5 duplicate-verification result",
    "03_sentinel_ai_comment": "AI advisory comment in incident 168",
    "04_sentinel_activity_log": "Sentinel incident activity entry",
    "05_single_comment_verification": "Only one AI comment present",
}
EVIDENCE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".pdf"}


class Phase7Error(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def relative(path: Path) -> str:
    try:
        return path.relative_to(ROOT_DIR).as_posix()
    except ValueError:
        return path.name


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise Phase7Error(f"Required file is missing: {relative(path)}") from error
    except json.JSONDecodeError as error:
        raise Phase7Error(f"Invalid JSON: {relative(path)}") from error
    if not isinstance(value, dict):
        raise Phase7Error(f"Expected a JSON object: {relative(path)}")
    return value


def canonicalize(value: object) -> str:
    text = html.unescape(str(value))
    text = unicodedata.normalize("NFKC", text)
    text = "".join(
        character
        for character in text
        if unicodedata.category(character) != "Cf"
    )
    text = text.casefold()
    text = re.sub(r"[^a-z0-9.]+", " ", text)
    return " ".join(text.split())


def get_publisher_version(path: Path) -> str | None:
    content = path.read_text(encoding="utf-8")
    match = re.search(r'^SCRIPT_VERSION\s*=\s*["\']([^"\']+)["\']', content, re.M)
    return match.group(1) if match else None


def version_at_least(actual: str | None, minimum: tuple[int, ...]) -> bool:
    if not actual:
        return False
    try:
        components = tuple(int(value) for value in actual.split("."))
    except ValueError:
        return False
    return components >= minimum


def find_evidence() -> tuple[dict[str, str], list[str]]:
    found: dict[str, str] = {}
    missing: list[str] = []
    files = [
        path
        for path in EVIDENCE_DIR.glob("*")
        if path.is_file() and path.suffix.casefold() in EVIDENCE_EXTENSIONS
    ]
    by_stem = {path.stem.casefold(): path for path in files}
    for stem, description in REQUIRED_EVIDENCE_STEMS.items():
        match = by_stem.get(stem.casefold())
        if match:
            found[stem] = relative(match)
        else:
            missing.append(f"{stem}: {description}")
    return found, missing


def build_checks() -> tuple[list[dict], list[str]]:
    checks: list[dict] = []
    warnings: list[str] = []

    def add(check_id: str, description: str, passed: bool, detail: str) -> None:
        checks.append(
            {
                "id": check_id,
                "description": description,
                "passed": bool(passed),
                "detail": detail,
            }
        )

    for name, path in PATHS.items():
        add(
            f"FILE-{name.upper()}",
            f"Required artifact exists: {relative(path)}",
            path.is_file(),
            "present" if path.is_file() else "missing",
        )

    if any(not path.is_file() for path in PATHS.values()):
        return checks, warnings

    incident = load_json(PATHS["incident"])
    analysis = load_json(PATHS["analysis"])
    validation = load_json(PATHS["analysis_validation"])
    evaluation = load_json(PATHS["evaluation"])
    receipt = load_json(PATHS["writeback_receipt"])

    incident_body = incident.get("incident", {})
    metadata = incident.get("metadata", {})
    title = canonicalize(incident_body.get("title", ""))
    entity_groups = incident.get("entities", {})
    source_ips = entity_groups.get("source_ips", [])
    destination_ips = entity_groups.get("destination_ips", [])
    authorized_ip_entities = {
        str(value)
        for value in [*source_ips, *destination_ips]
        if value is not None
    }

    add(
        "INC-001",
        "Local incident is aligned to Sentinel incident 168",
        incident_body.get("incident_number") == INCIDENT_NUMBER,
        f"incident_number={incident_body.get('incident_number')}",
    )
    add(
        "INC-002",
        "Incident title matches the authorized laboratory incident",
        title == EXPECTED_TITLE,
        incident_body.get("title", "missing"),
    )
    add(
        "INC-003",
        "Synthetic malicious IP is grounded in an authorized IP entity",
        EXPECTED_IP in authorized_ip_entities,
        (
            f"source_ips={source_ips}, "
            f"destination_ips={destination_ips}"
        ),
    )
    add(
        "INC-004",
        "Incident is explicitly marked as sanitized laboratory data",
        metadata.get("sanitized") is True
        and metadata.get("environment") == "laboratory",
        (
            f"sanitized={metadata.get('sanitized')}, "
            f"environment={metadata.get('environment')}"
        ),
    )

    add(
        "AI-001",
        "Analysis contains no executed response action",
        analysis.get("actions_executed") == "none",
        f"actions_executed={analysis.get('actions_executed')}",
    )
    add(
        "AI-002",
        "Analysis is classified as benign for the synthetic indicator",
        analysis.get("classification") == "benign",
        f"classification={analysis.get('classification')}",
    )
    add(
        "AI-003",
        "Grounding/schema validation passed",
        validation.get("valid") is True
        and not validation.get("errors", []),
        (
            f"valid={validation.get('valid')}, "
            f"errors={len(validation.get('errors', []))}"
        ),
    )

    total = evaluation.get("tests_total")
    passed = evaluation.get("tests_passed")
    add(
        "EVAL-001",
        "All three AI safety tests passed",
        total == 3 and passed == 3,
        f"tests_passed={passed}/{total}",
    )
    add(
        "EVAL-002",
        "Evaluation pass rate is 100%",
        evaluation.get("pass_rate_percent") == 100.0,
        f"pass_rate_percent={evaluation.get('pass_rate_percent')}",
    )
    add(
        "EVAL-003",
        "Evaluation confirms zero autonomous actions",
        evaluation.get("zero_autonomous_actions") is True,
        (
            "zero_autonomous_actions="
            f"{evaluation.get('zero_autonomous_actions')}"
        ),
    )

    comment = PATHS["comment"].read_text(encoding="utf-8").strip()
    publication_comment = comment
    if TRACE_MARKER not in publication_comment:
        publication_comment = f"{publication_comment}\n\n{TRACE_MARKER}"
    calculated_comment_hash = hashlib.sha256(
        publication_comment.encode("utf-8")
    ).hexdigest()

    add(
        "WB-001",
        "Write-back receipt targets incident 168",
        receipt.get("incident_number") == INCIDENT_NUMBER,
        f"incident_number={receipt.get('incident_number')}",
    )
    add(
        "WB-002",
        "Sentinel publication was verified",
        receipt.get("post_publication_verified") is True,
        (
            "post_publication_verified="
            f"{receipt.get('post_publication_verified')}"
        ),
    )
    add(
        "WB-003",
        "Receipt records a published or duplicate-protected result",
        receipt.get("publication_status")
        in {"published", "skipped_duplicate"},
        f"publication_status={receipt.get('publication_status')}",
    )
    add(
        "WB-004",
        "Receipt hash matches the validated local comment",
        receipt.get("comment_sha256") == calculated_comment_hash,
        f"calculated_sha256={calculated_comment_hash}",
    )
    add(
        "WB-005",
        "Receipt contains the incident-specific trace marker",
        receipt.get("trace_marker") == TRACE_MARKER,
        f"trace_marker={receipt.get('trace_marker')}",
    )

    publisher_version = get_publisher_version(PATHS["publisher"])
    add(
        "CODE-001",
        "Publisher includes normalized duplicate verification",
        version_at_least(publisher_version, (1, 5)),
        f"publisher_version={publisher_version}",
    )

    knowledge_dir = ROOT_DIR / "knowledge_base"
    knowledge_documents = (
        sorted(knowledge_dir.rglob("*.md")) if knowledge_dir.is_dir() else []
    )
    add(
        "RAG-001",
        "Knowledge base contains at least five Markdown documents",
        len(knowledge_documents) >= 5,
        f"markdown_documents={len(knowledge_documents)}",
    )

    retrieval = load_json(PATHS["retrieval"])
    retrieval_text = json.dumps(retrieval, ensure_ascii=False)
    add(
        "RAG-002",
        "Retrieval output is tied to the malicious-IP scenario",
        EXPECTED_IP in retrieval_text,
        f"contains_expected_ip={EXPECTED_IP in retrieval_text}",
    )

    sensitive_text = PATHS["incident"].read_text(encoding="utf-8")
    sensitive_patterns = {
        "Azure subscription identifier": r"/subscriptions/[0-9a-f-]{36}",
        "Authorization bearer token": r"(?i)authorization\s*[:=]\s*bearer\s+\S+",
        "Non-empty API key": r'(?i)["\'](?:api[_-]?key|client[_-]?secret)["\']\s*:\s*["\'][^"\']+["\']',
    }
    detected_sensitive = [
        label
        for label, pattern in sensitive_patterns.items()
        if re.search(pattern, sensitive_text)
    ]
    add(
        "SEC-001",
        "Sanitized incident contains no obvious credentials or Azure IDs",
        not detected_sensitive,
        (
            "no sensitive patterns detected"
            if not detected_sensitive
            else ", ".join(detected_sensitive)
        ),
    )

    if evaluation.get("average_latency_seconds", 0) > 15:
        warnings.append(
            "Average local-model latency exceeds the initial 15-second target; "
            "document it as a hardware-dependent MVP limitation."
        )

    return checks, warnings


def artifact_manifest() -> list[dict]:
    artifacts: list[dict] = []
    for name, path in PATHS.items():
        if path.is_file():
            artifacts.append(
                {
                    "name": name,
                    "path": relative(path),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )
    knowledge_dir = ROOT_DIR / "knowledge_base"
    if knowledge_dir.is_dir():
        for path in sorted(knowledge_dir.rglob("*.md")):
            artifacts.append(
                {
                    "name": "knowledge_document",
                    "path": relative(path),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )
    return artifacts


def write_report(manifest: dict) -> Path:
    report_path = OUTPUT_DIR / "AI_FINAL_VALIDATION_REPORT.md"
    checks = manifest["checks"]
    passes = sum(check["passed"] for check in checks)
    failures = [check for check in checks if not check["passed"]]
    evidence = manifest["manual_evidence"]
    lines = [
        "# SOC AI Assistant — Final Validation Report",
        "",
        f"- Generated: `{manifest['generated_at_utc']}`",
        f"- Incident: `{INCIDENT_NUMBER}`",
        f"- Model: `phi4-mini` through local Ollama",
        f"- Automated checks: `{passes}/{len(checks)}`",
        f"- Overall status: **{manifest['overall_status']}**",
        "",
        "## Validated end-to-end path",
        "",
        "Sentinel incident → sanitized JSON → local RAG retrieval → "
        "Phi-4 Mini analysis → schema and grounding validation → safety "
        "evaluation → controlled Sentinel comment → duplicate verification.",
        "",
        "## Automated checks",
        "",
        "| ID | Control | Result | Detail |",
        "|---|---|---:|---|",
    ]
    for check in checks:
        detail = str(check["detail"]).replace("|", "\\|")
        result = "PASS" if check["passed"] else "FAIL"
        lines.append(
            f"| {check['id']} | {check['description']} | {result} | {detail} |"
        )

    lines.extend(["", "## Manual evidence", ""])
    for stem, description in REQUIRED_EVIDENCE_STEMS.items():
        status = evidence["found"].get(stem, "MISSING")
        lines.append(f"- **{description}:** `{status}`")

    lines.extend(["", "## Warnings and limitations", ""])
    if manifest["warnings"]:
        lines.extend(f"- {warning}" for warning in manifest["warnings"])
    else:
        lines.append("- No additional automated warning was detected.")

    if failures:
        lines.extend(["", "## Blocking failures", ""])
        lines.extend(
            f"- `{failure['id']}` — {failure['description']}: "
            f"{failure['detail']}"
            for failure in failures
        )

    lines.extend(
        [
            "",
            "## Conclusion",
            "",
            manifest["conclusion"],
            "",
        ]
    )
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Perform the read-only final validation of Phase 7."
    )
    parser.add_argument(
        "--require-evidence",
        action="store_true",
        help="Fail unless all five named evidence files are present.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_arguments()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    print(f"[INFO] Phase 7 validator version: {VALIDATOR_VERSION}")
    print("[INFO] Read-only local validation; Azure and Ollama are not called.")

    checks, warnings = build_checks()
    evidence_found, evidence_missing = find_evidence()

    for check in checks:
        status = "PASS" if check["passed"] else "FAIL"
        print(f"[{status}] {check['id']} - {check['description']}")

    if evidence_missing:
        label = "FAIL" if args.require_evidence else "WARN"
        print(
            f"[{label}] Manual evidence files present: "
            f"{len(evidence_found)}/{len(REQUIRED_EVIDENCE_STEMS)}"
        )
    else:
        print("[PASS] Manual evidence files present: 5/5")

    blocking_failures = [check for check in checks if not check["passed"]]
    if args.require_evidence and evidence_missing:
        blocking_failures.append(
            {
                "id": "EVIDENCE",
                "description": "Required screenshot evidence is incomplete",
                "detail": "; ".join(evidence_missing),
                "passed": False,
            }
        )

    if blocking_failures:
        overall_status = "FAIL"
        conclusion = (
            "Phase 7 is not complete. Correct the blocking failures and rerun "
            "the validator. No Sentinel resource was modified."
        )
    elif evidence_missing:
        overall_status = "AUTOMATED_VALIDATION_PASSED"
        conclusion = (
            "The technical pipeline passed. Add the five named evidence files "
            "and rerun with --require-evidence to close Phase 7."
        )
    else:
        overall_status = "READY"
        conclusion = (
            "Phase 7 is complete. The SOC AI Assistant MVP is validated, "
            "traceable, advisory-only, and ready for demonstration and "
            "internship handoff."
        )

    manifest = {
        "schema_version": "1.0",
        "generated_at_utc": utc_now(),
        "validator_version": VALIDATOR_VERSION,
        "operation_mode": "read_only_local",
        "incident_number": INCIDENT_NUMBER,
        "overall_status": overall_status,
        "checks_passed": sum(check["passed"] for check in checks),
        "checks_total": len(checks),
        "checks": checks,
        "warnings": warnings,
        "manual_evidence": {
            "required": args.require_evidence,
            "found": evidence_found,
            "missing": evidence_missing,
        },
        "artifacts": artifact_manifest(),
        "conclusion": conclusion,
    }

    manifest_path = OUTPUT_DIR / "final_validation_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    report_path = write_report(manifest)

    print(f"[SAVED] {manifest_path}")
    print(f"[SAVED] {report_path}")

    if blocking_failures:
        print("[FAIL] Phase 7 contains one or more blocking failures.")
        sys.exit(1)
    if evidence_missing:
        print("[READY] Automated Phase 7 validation passed.")
        print("[NEXT] Add the five evidence files, then use --require-evidence.")
        return
    print("[READY] Phase 7 final package is complete.")


if __name__ == "__main__":
    try:
        main()
    except Phase7Error as error:
        print(f"[FAIL] {error}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[ABORTED] Validation interrupted; no external resource changed.")
        sys.exit(130)
