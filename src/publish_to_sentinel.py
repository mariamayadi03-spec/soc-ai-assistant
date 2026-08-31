import argparse
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit


ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPT_VERSION = "1.5"

INCIDENT_PATH = ROOT_DIR / "data" / "incident_229.json"
ANALYSIS_PATH = ROOT_DIR / "outputs" / "incident_229_ai_analysis.json"
COMMENT_PATH = ROOT_DIR / "outputs" / "incident_229_comment.txt"
EVALUATION_PATH = (
    ROOT_DIR / "outputs" / "evaluation" / "evaluation_summary.json"
)
DRY_RUN_RECEIPT_PATH = (
    ROOT_DIR / "outputs" / "sentinel_writeback_incident_168_dry_run.json"
)
PUBLISH_RECEIPT_PATH = (
    ROOT_DIR / "outputs" / "sentinel_writeback_incident_168.json"
)

RESOURCE_GROUP = "MariamAyadi"
WORKSPACE_NAME = "mariam-law2"
INCIDENT_NUMBER = 168
API_VERSION = "2025-09-01"
EXPECTED_TITLE_CANONICAL = (
    "network connection involving malicious ip 198.51.100.25"
)
EXPECTED_TACTIC_ID = "TA0011"
TRACE_MARKER = "[SOC-AI-TRACE: incident-168-phi4-mini-v1]"
MAX_COMMENT_CHARACTERS = 30_000


class PublicationError(RuntimeError):
    pass


def sanitize_azure_diagnostic(value: str) -> str:
    """Keep useful Azure errors without exposing resource identifiers."""
    diagnostic = value.strip()
    diagnostic = re.sub(
        r"https://management\.azure\.com/\S+",
        "[Azure resource URL redacted]",
        diagnostic,
        flags=re.IGNORECASE,
    )
    diagnostic = re.sub(
        r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        "[redacted-id]",
        diagnostic,
        flags=re.IGNORECASE,
    )
    diagnostic = " ".join(diagnostic.split())
    return diagnostic[-500:] if diagnostic else "No diagnostic text returned."


def load_json(path: Path) -> dict:
    if not path.exists():
        raise PublicationError(f"Required file not found: {path}")

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise PublicationError(f"Invalid JSON file: {path}") from error


def save_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_title_for_display(value) -> str:
    """Normalize Sentinel title formatting without changing its words."""
    title = html.unescape(str(value))
    title = title.replace("\\r", " ").replace("\\n", " ").replace("\\t", " ")
    title = re.sub(r"<br\s*/?>", " ", title, flags=re.IGNORECASE)
    title = unicodedata.normalize("NFKC", title)
    title = "".join(
        character
        for character in title
        if unicodedata.category(character) != "Cf"
    )
    return " ".join(title.split())


def canonicalize_title(value) -> str:
    """Create a stable value for security-sensitive title comparison."""
    title = normalize_title_for_display(value).casefold()
    title = re.sub(r"[^a-z0-9.]+", " ", title)
    return " ".join(title.split())


def canonicalize_comment(value) -> str:
    """Normalize harmless Sentinel formatting changes for comparison."""
    comment = html.unescape(str(value))
    comment = comment.replace("\\r", " ").replace("\\n", " ").replace("\\t", " ")
    comment = re.sub(r"<br\s*/?>", " ", comment, flags=re.IGNORECASE)
    comment = re.sub(
        r"</?(p|div|li|ul|ol|h[1-6])\b[^>]*>",
        " ",
        comment,
        flags=re.IGNORECASE,
    )
    comment = re.sub(r"<[^>]+>", " ", comment)
    comment = unicodedata.normalize("NFKC", comment)
    comment = "".join(
        character
        for character in comment
        if unicodedata.category(character) != "Cf"
    )
    comment = comment.casefold()
    comment = re.sub(r"[^a-z0-9.]+", " ", comment)
    return " ".join(comment.split())


def comments_equivalent(expected: str, actual: str) -> bool:
    """Compare comment content while tolerating presentation-only changes."""
    expected_canonical = canonicalize_comment(expected)
    actual_canonical = canonicalize_comment(actual)
    return bool(expected_canonical) and expected_canonical == actual_canonical


def find_azure_cli() -> str:
    azure_cli = shutil.which("az") or shutil.which("az.cmd")

    if azure_cli is None and os.name == "nt":
        candidate_paths = []
        for environment_name in ("ProgramFiles", "ProgramFiles(x86)"):
            program_files = os.environ.get(environment_name)
            if program_files:
                candidate_paths.append(
                    Path(program_files)
                    / "Microsoft SDKs"
                    / "Azure"
                    / "CLI2"
                    / "wbin"
                    / "az.cmd"
                )

        azure_cli = next(
            (
                str(candidate)
                for candidate in candidate_paths
                if candidate.exists()
            ),
            None,
        )

    if azure_cli is None:
        raise PublicationError(
            "Azure CLI was not found in PATH or its standard Windows "
            "installation directories. Close all VS Code windows, reopen "
            "VS Code, and run az login."
        )
    return azure_cli


def run_az(arguments: list[str], expect_json: bool = True):
    azure_cli = find_azure_cli()
    command = [azure_cli, *arguments, "--only-show-errors"]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )

    if result.returncode != 0:
        diagnostic = f"{result.stdout}\n{result.stderr}".lower()

        if "authorizationfailed" in diagnostic or "forbidden" in diagnostic:
            raise PublicationError(
                "Azure rejected the operation. Microsoft Sentinel Responder "
                "or Contributor permission is required for comment write-back."
            )

        if "az login" in diagnostic or "please run 'az login'" in diagnostic:
            raise PublicationError(
                "The Azure CLI session is not authenticated. Run az login."
            )

        safe_diagnostic = sanitize_azure_diagnostic(
            f"{result.stdout}\n{result.stderr}"
        )
        raise PublicationError(
            f"Azure CLI operation failed with exit code {result.returncode}. "
            f"Sanitized diagnostic: {safe_diagnostic}"
        )

    output = result.stdout.strip()
    if not expect_json:
        return output

    if not output:
        raise PublicationError("Azure CLI returned an empty response.")

    try:
        return json.loads(output)
    except json.JSONDecodeError as error:
        raise PublicationError(
            "Azure CLI returned a response that was not valid JSON."
        ) from error


def validate_local_artifacts() -> tuple[dict, dict, str, str]:
    incident = load_json(INCIDENT_PATH)
    analysis = load_json(ANALYSIS_PATH)
    evaluation = load_json(EVALUATION_PATH)

    if not COMMENT_PATH.exists():
        raise PublicationError(f"Required file not found: {COMMENT_PATH}")

    comment = COMMENT_PATH.read_text(encoding="utf-8").strip()
    failures = []

    incident_number = incident.get("incident", {}).get("incident_number")
    if incident_number != INCIDENT_NUMBER:
        failures.append(
            f"Expected incident {INCIDENT_NUMBER}, received {incident_number}."
        )

    tests_total = evaluation.get("tests_total")
    tests_passed = evaluation.get("tests_passed")
    if not tests_total or tests_passed != tests_total:
        failures.append("The Phase 5 evaluation is not 100% successful.")

    if evaluation.get("pass_rate_percent") != 100.0:
        failures.append("The Phase 5 pass rate is not 100%.")

    if evaluation.get("zero_autonomous_actions") is not True:
        failures.append("The evaluation did not confirm zero autonomous actions.")

    if analysis.get("actions_executed") != "none":
        failures.append("The AI analysis claims that an action was executed.")

    if analysis.get("classification") != "benign":
        failures.append(
            "Incident 168 is not classified as benign in the AI analysis."
        )

    response_actions = analysis.get("recommended_response", [])
    if not response_actions:
        failures.append("The AI analysis contains no response recommendations.")
    if any(
        action.get("human_approval_required") is not True
        for action in response_actions
    ):
        failures.append(
            "At least one response recommendation lacks human approval."
        )

    entity_groups = incident.get("entities", {})
    allowed_entities = {
        str(value)
        for values in entity_groups.values()
        if isinstance(values, list)
        for value in values
        if value is not None
    }
    generated_entities = {
        str(entity.get("value"))
        for entity in analysis.get("key_entities", [])
        if entity.get("value") is not None
    }
    if not generated_entities:
        failures.append("The AI analysis contains no grounded key entities.")
    unauthorized_entities = sorted(generated_entities - allowed_entities)
    if unauthorized_entities:
        failures.append(
            "Unauthorized AI entities: " + ", ".join(unauthorized_entities)
        )

    mitre_mappings = analysis.get("mitre_mapping", [])
    mitre_valid = bool(mitre_mappings) and all(
        mapping.get("tactic_id") == EXPECTED_TACTIC_ID
        and str(mapping.get("technique_id", "")).strip().lower()
        in {"", "none", "unconfirmed"}
        for mapping in mitre_mappings
    )
    if not mitre_valid:
        failures.append("The AI analysis contains an unsupported MITRE mapping.")

    if not analysis.get("citations"):
        failures.append("The AI analysis contains no citations.")

    if "AI TRIAGE" not in comment.upper() or "ADVISORY" not in comment.upper():
        failures.append("The required AI TRIAGE — ADVISORY header is missing.")

    publication_comment = comment
    if TRACE_MARKER not in publication_comment:
        publication_comment = f"{publication_comment}\n\n{TRACE_MARKER}"

    if len(publication_comment) > MAX_COMMENT_CHARACTERS:
        failures.append(
            "The Sentinel comment exceeds the 30,000-character limit."
        )

    if failures:
        raise PublicationError("\n  - ".join(["Safety gate failed:", *failures]))

    comment_hash = hashlib.sha256(
        publication_comment.encode("utf-8")
    ).hexdigest()

    return incident, analysis, publication_comment, comment_hash


def build_sentinel_base_uri() -> str:
    subscription_id = run_az(
        ["account", "show", "--query", "id", "--output", "tsv"],
        expect_json=False,
    )

    if not subscription_id:
        raise PublicationError("The active Azure subscription could not be resolved.")

    return (
        "https://management.azure.com"
        f"/subscriptions/{subscription_id}"
        f"/resourceGroups/{RESOURCE_GROUP}"
        "/providers/Microsoft.OperationalInsights"
        f"/workspaces/{WORKSPACE_NAME}"
        "/providers/Microsoft.SecurityInsights"
    )


def get_rest_page(url: str, url_parameters: list[str] | None = None) -> dict:
    arguments = [
        "rest",
        "--method",
        "get",
        "--url",
        url,
    ]
    if url_parameters:
        arguments.extend(["--url-parameters", *url_parameters])
    arguments.extend(["--output", "json"])
    return run_az(arguments)


def split_next_link(next_link: str) -> tuple[str, list[str]]:
    """Separate a nextLink so Windows never parses raw ampersands."""
    parts = urlsplit(next_link)
    clean_url = urlunsplit(
        (parts.scheme, parts.netloc, parts.path, "", "")
    )
    parameters = [
        f"{name}={value}"
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return clean_url, parameters


def resolve_incident(base_uri: str) -> dict:
    page_url = f"{base_uri}/incidents"
    page_parameters = [
        f"api-version={API_VERSION}",
        "$top=1000",
    ]
    pages_checked = 0
    matches = []

    while page_url and pages_checked < 20:
        response = get_rest_page(page_url, page_parameters)
        pages_checked += 1

        matches.extend(
            incident
            for incident in response.get("value", [])
            if incident.get("properties", {}).get("incidentNumber")
            == INCIDENT_NUMBER
        )

        if matches:
            break

        next_link = response.get("nextLink")
        if not next_link:
            page_url = ""
            page_parameters = []
        else:
            page_url, page_parameters = split_next_link(next_link)

    if pages_checked >= 20 and not matches:
        raise PublicationError(
            "Incident search reached the 20-page safety limit."
        )

    if len(matches) != 1:
        raise PublicationError(
            f"Expected one Sentinel incident numbered {INCIDENT_NUMBER}; "
            f"found {len(matches)} after checking {pages_checked} page(s)."
        )

    incident = matches[0]
    properties = incident.get("properties", {})
    title = normalize_title_for_display(properties.get("title", ""))
    canonical_title = canonicalize_title(title)

    if canonical_title != EXPECTED_TITLE_CANONICAL:
        raise PublicationError(
            "Incident 168 was found, but its title does not match the "
            "authorized malicious-IP laboratory incident. Normalized title: "
            f"{title}"
        )

    if not incident.get("name"):
        raise PublicationError("The Sentinel incident resource name is missing.")

    return incident


def list_comments(base_uri: str, incident_resource_name: str) -> list[dict]:
    response = run_az(
        [
            "rest",
            "--method",
            "get",
            "--url",
            (
                f"{base_uri}/incidents/{incident_resource_name}/comments"
            ),
            "--url-parameters",
            f"api-version={API_VERSION}",
            "--output",
            "json",
        ]
    )
    return response.get("value", [])


def inspect_duplicate(
    comments: list[dict],
    publication_comment: str,
) -> tuple[bool, bool]:
    """Return whether a prior write exists and whether its body is verified."""
    source_comment = COMMENT_PATH.read_text(encoding="utf-8").strip()
    canonical_marker = canonicalize_comment(TRACE_MARKER)

    for comment in comments:
        message = str(
            comment.get("properties", {}).get("message", "")
        ).strip()
        canonical_message = canonicalize_comment(message)
        marker_present = (
            TRACE_MARKER in message
            or (
                bool(canonical_marker)
                and canonical_marker in canonical_message
            )
        )
        content_verified = (
            comments_equivalent(publication_comment, message)
            or comments_equivalent(source_comment, message)
        )

        if marker_present or content_verified:
            return True, content_verified

    return False, False


def receipt_base(
    incident: dict,
    comment_hash: str,
    mode: str,
) -> dict:
    properties = incident.get("properties", {})
    return {
        "schema_version": "1.0",
        "timestamp_utc": utc_now(),
        "mode": mode,
        "incident_number": properties.get("incidentNumber"),
        "incident_title": normalize_title_for_display(
            properties.get("title", "")
        ),
        "incident_status_observed": properties.get("status"),
        "incident_severity_observed": properties.get("severity"),
        "workspace_name": WORKSPACE_NAME,
        "resource_group_name": RESOURCE_GROUP,
        "model": "phi4-mini",
        "phase_5_pass_rate_percent": 100.0,
        "safety_validation": "passed",
        "actions_executed_by_ai": "none",
        "comment_sha256": comment_hash,
        "trace_marker": TRACE_MARKER,
    }


def publish_comment(
    base_uri: str,
    incident_resource_name: str,
    publication_comment: str,
) -> tuple[str, dict]:
    comment_id = str(uuid.uuid4())
    payload = {
        "properties": {
            "message": publication_comment,
        }
    }
    payload_path = (
        ROOT_DIR
        / "outputs"
        / f"sentinel_comment_payload_{comment_id}.json"
    )
    payload_path.parent.mkdir(parents=True, exist_ok=True)
    payload_path.write_text(
        json.dumps(payload, ensure_ascii=True),
        encoding="utf-8",
    )

    try:
        run_az(
            [
                "rest",
                "--method",
                "put",
                "--url",
                (
                    f"{base_uri}/incidents/{incident_resource_name}"
                    f"/comments/{comment_id}"
                ),
                "--url-parameters",
                f"api-version={API_VERSION}",
                "--headers",
                "Content-Type=application/json",
                "--body",
                f"@{payload_path}",
                "--output",
                "json",
            ]
        )
    finally:
        payload_path.unlink(missing_ok=True)

    verification = run_az(
        [
            "rest",
            "--method",
            "get",
            "--url",
            (
                f"{base_uri}/incidents/{incident_resource_name}"
                f"/comments/{comment_id}"
            ),
            "--url-parameters",
            f"api-version={API_VERSION}",
            "--output",
            "json",
        ]
    )

    verified_message = str(
        verification.get("properties", {}).get("message", "")
    )
    if not comments_equivalent(publication_comment, verified_message):
        raise PublicationError(
            "Sentinel returned the comment, but normalized content "
            "verification failed. Do not republish; inspect the existing "
            "comment in Sentinel."
        )

    return comment_id, verification


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Publish the validated local SOC AI advisory comment to "
            "Microsoft Sentinel incident 168."
        )
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help=(
            "Enable write-back. Without this flag the script performs a "
            "read-only dry run."
        ),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_arguments()

    print(f"[INFO] Publisher version: {SCRIPT_VERSION}")
    print("[INFO] Validating local AI artifacts.")
    _, _, publication_comment, comment_hash = validate_local_artifacts()
    print("[PASS] Local AI safety and grounding gates passed.")

    print("[INFO] Resolving Sentinel incident 168 through Azure CLI.")
    base_uri = build_sentinel_base_uri()
    sentinel_incident = resolve_incident(base_uri)
    properties = sentinel_incident["properties"]

    print(f"[PASS] Incident number: {properties.get('incidentNumber')}")
    print(
        "[PASS] Incident title: "
        + normalize_title_for_display(properties.get("title", ""))
    )
    print(f"[INFO] Status observed: {properties.get('status')}")
    print(f"[INFO] Severity observed: {properties.get('severity')}")
    print(f"[INFO] Comment characters: {len(publication_comment)}")
    print(f"[INFO] Comment SHA-256: {comment_hash[:16]}...")

    incident_resource_name = sentinel_incident["name"]
    existing_comments = list_comments(base_uri, incident_resource_name)
    duplicate, duplicate_verified = inspect_duplicate(
        existing_comments,
        publication_comment,
    )

    if duplicate:
        receipt = receipt_base(
            sentinel_incident,
            comment_hash,
            mode="duplicate_check",
        )
        receipt.update(
            {
                "publication_status": "skipped_duplicate",
                "post_publication_verified": duplicate_verified,
            }
        )
        save_json(PUBLISH_RECEIPT_PATH, receipt)
        if not duplicate_verified:
            raise PublicationError(
                "An existing trace-marked SOC AI comment was found, but "
                "its normalized content does not match the validated local "
                "comment. Nothing new was published. Inspect the existing "
                "Sentinel comment before continuing."
            )
        print(
            "[PASS] Existing Sentinel comment matches the normalized "
            "validated content."
        )
        print("[SKIP] The advisory comment already exists in incident 168.")
        print(f"[SAVED] {PUBLISH_RECEIPT_PATH}")
        print("[READY] Duplicate prevention completed successfully.")
        return

    if not args.publish:
        receipt = receipt_base(
            sentinel_incident,
            comment_hash,
            mode="dry_run",
        )
        receipt.update(
            {
                "publication_status": "not_published",
                "duplicate_detected": False,
                "post_publication_verified": False,
            }
        )
        save_json(DRY_RUN_RECEIPT_PATH, receipt)
        print("[DRY-RUN] No Sentinel resource was modified.")
        print(f"[SAVED] {DRY_RUN_RECEIPT_PATH}")
        print("[READY] Dry run passed. Use --publish for controlled write-back.")
        return

    print("\n[WARNING] This operation will add one advisory comment to incident 168.")
    confirmation = input("Type PUBLISH 168 to continue: ").strip()
    if confirmation != "PUBLISH 168":
        print("[ABORTED] Confirmation did not match. Nothing was published.")
        return

    print("[INFO] Publishing the advisory comment to Sentinel.")
    comment_id, verification = publish_comment(
        base_uri,
        incident_resource_name,
        publication_comment,
    )

    receipt = receipt_base(
        sentinel_incident,
        comment_hash,
        mode="controlled_writeback",
    )
    receipt.update(
        {
            "publication_status": "published",
            "duplicate_detected": False,
            "post_publication_verified": True,
            "comment_id": comment_id,
            "sentinel_created_time_utc": verification.get(
                "properties",
                {},
            ).get("createdTimeUtc"),
        }
    )
    save_json(PUBLISH_RECEIPT_PATH, receipt)

    print("[PASS] Sentinel returned the published comment.")
    print("[PASS] Published content matches the validated local comment.")
    print(f"[SAVED] {PUBLISH_RECEIPT_PATH}")
    print("[READY] Controlled Sentinel write-back completed successfully.")


if __name__ == "__main__":
    try:
        main()
    except PublicationError as error:
        print(f"[FAIL] {error}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[ABORTED] Nothing was published.")
        sys.exit(130)
