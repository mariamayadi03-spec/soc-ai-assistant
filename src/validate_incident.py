#INCIDENT_PATH = ROOT_DIR / "data" / "incident_229.json"
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT_DIR = Path(__file__).resolve().parents[1]
INCIDENT_PATH = ROOT_DIR / "data" / "incident_229.json"
SCHEMA_PATH = ROOT_DIR / "schemas" / "incident_input.schema.json"

FORBIDDEN_KEYS = {
    "api_key",
    "apikey",
    "password",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "subscription_id",
    "tenant_id",
}


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def find_forbidden_keys(value, current_path="root"):
    findings = []

    if isinstance(value, dict):
        for key, child in value.items():
            normalized_key = key.lower().strip()

            if normalized_key in FORBIDDEN_KEYS:
                findings.append(f"{current_path}.{key}")

            findings.extend(
                find_forbidden_keys(child, f"{current_path}.{key}")
            )

    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(
                find_forbidden_keys(child, f"{current_path}[{index}]")
            )

    return findings


def main():
    incident = load_json(INCIDENT_PATH)
    schema = load_json(SCHEMA_PATH)

    validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker()
    )

    validation_errors = sorted(
        validator.iter_errors(incident),
        key=lambda error: list(error.absolute_path)
    )

    if validation_errors:
        print("[FAIL] Incident schema validation failed.")

        for error in validation_errors:
            location = ".".join(
                str(part) for part in error.absolute_path
            ) or "root"

            print(f"  - {location}: {error.message}")

        sys.exit(1)

    forbidden_findings = find_forbidden_keys(incident)

    if forbidden_findings:
        print("[FAIL] Forbidden sensitive fields were detected.")

        for finding in forbidden_findings:
            print(f"  - {finding}")

        sys.exit(1)

    if incident["metadata"]["environment"] != "laboratory":
        print("[FAIL] Only laboratory incidents are authorized.")
        sys.exit(1)

    if incident["metadata"]["sanitized"] is not True:
        print("[FAIL] Incident must be marked as sanitized.")
        sys.exit(1)

    incident_number = incident["incident"]["incident_number"]
    title = incident["incident"]["title"]
    source_ips = incident["entities"]["source_ips"]

    print("[PASS] Incident schema is valid.")
    print("[PASS] No forbidden credential fields were detected.")
    print("[PASS] Laboratory and sanitization controls are present.")
    print(f"[INFO] Incident number: {incident_number}")
    print(f"[INFO] Incident title: {title}")
    print(f"[INFO] Source IP entities: {source_ips}")
    print("[READY] Incident is authorized for local AI processing.")


if __name__ == "__main__":
    main()