"""Build and validate a nondeploying PB-03 Service Bus dispatch patch."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / ".runtime" / "azure-backups" / "PB03-before-service-bus.json"
DEFAULT_OUTPUT = ROOT / ".runtime" / "azure-deploy"
EXPECTED_TRIGGER = "Microsoft_Sentinel_incident"
EXPECTED_ACTIONS = frozenset({"Entities_-_Get_IPs", "For_each"})
EXPECTED_FOREACH_ACTIONS = frozenset(
    {"QUERY-TI-By-IP", "CONDITION-TI-Match-Found"}
)
DISPATCH_FIELDS = (
    "schema_version",
    "event_type",
    "source_playbook",
    "incident_resource_name",
    "incident_number",
    "enqueued_at_utc",
    "correlation_id",
    "idempotency_key",
)
ADDED_ACTION_NAMES = (
    "AI_Triage_Dispatch",
    "AI_Incident_Resource_Name",
    "AI_Correlation_Id",
    "AI_Idempotency_Key",
    "AI_Dispatch_Message",
    "AI_Send_To_Service_Bus",
    "AI_Triage_Dispatch_Failure",
    "AI_Triage_Dispatch_Failure_Status",
    "AI_Triage_Dispatch_Handled",
)
_NAMESPACE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"servicebus\.windows\.net$",
    re.IGNORECASE,
)
_QUEUE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._/-]{0,258}[A-Za-z0-9])?$")


class PatchValidationError(RuntimeError):
    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _action_names(actions: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for name, action in actions.items():
        names.append(name)
        if not isinstance(action, dict):
            continue
        nested = action.get("actions")
        if isinstance(nested, dict):
            names.extend(_action_names(nested))
        alternative = action.get("else")
        if isinstance(alternative, dict) and isinstance(alternative.get("actions"), dict):
            names.extend(_action_names(alternative["actions"]))
    return names


def _validate_target(namespace: str, queue: str) -> tuple[str, str]:
    if "://" in namespace or not _NAMESPACE.fullmatch(namespace):
        raise PatchValidationError("TARGET_NAMESPACE_INVALID")
    if not _QUEUE.fullmatch(queue) or "//" in queue or ".." in queue:
        raise PatchValidationError("TARGET_QUEUE_INVALID")
    return namespace.casefold(), queue


def validate_backup(backup: dict[str, Any]) -> None:
    """Fail closed unless the exported workflow matches the inspected baseline."""

    try:
        definition = backup["definition"]
        triggers = definition["triggers"]
        actions = definition["actions"]
    except (KeyError, TypeError):
        raise PatchValidationError("PB03_BASELINE_INVALID") from None
    if set(triggers) != {EXPECTED_TRIGGER}:
        raise PatchValidationError("PB03_TRIGGER_MISMATCH")
    if not EXPECTED_ACTIONS.issubset(actions):
        raise PatchValidationError("PB03_ACTIONS_MISSING")
    try:
        foreach_actions = actions["For_each"]["actions"]
    except (KeyError, TypeError):
        raise PatchValidationError("PB03_NESTED_ACTIONS_MISSING") from None
    if not EXPECTED_FOREACH_ACTIONS.issubset(foreach_actions):
        raise PatchValidationError("PB03_NESTED_ACTIONS_MISSING")
    if "$connections" not in definition.get("parameters", {}):
        raise PatchValidationError("PB03_CONNECTIONS_MISSING")
    if "$connections" not in backup.get("parameters", {}):
        raise PatchValidationError("PB03_WORKFLOW_CONNECTIONS_MISSING")
    if backup.get("identity", {}).get("type") != "SystemAssigned":
        raise PatchValidationError("PB03_IDENTITY_MISMATCH")
    if not backup.get("state") or not backup.get("location"):
        raise PatchValidationError("PB03_METADATA_MISSING")
    if any(name in actions for name in ADDED_ACTION_NAMES):
        raise PatchValidationError("PB03_ALREADY_PATCHED")


def _normalized_uuid_expression() -> str:
    return "toLower(replace(outputs('AI_Incident_Resource_Name'), '-', ''))"


def _idempotency_expression() -> str:
    normalized = _normalized_uuid_expression()
    stripped = normalized
    for character in "0123456789abcdef":
        stripped = f"replace({stripped}, '{character}', '')"
    valid = (
        f"and(equals(length({normalized}), 32), "
        f"equals(length({stripped}), 0))"
    )
    return f"@if({valid}, concat({normalized}, {normalized}), '')"


def _dispatch_scope(namespace: str, queue: str) -> dict[str, Any]:
    message = {
        "schema_version": "2.0",
        "event_type": "sentinel.incident.created",
        "source_playbook": "PB-03-Enrich-Threat-Intelligence",
        "incident_resource_name": "@outputs('AI_Incident_Resource_Name')",
        "incident_number": "@triggerBody()?['object']?['properties']?['incidentNumber']",
        "enqueued_at_utc": "@utcNow()",
        "correlation_id": "@outputs('AI_Correlation_Id')",
        "idempotency_key": "@outputs('AI_Idempotency_Key')",
    }
    broker_properties = (
        "@concat('{\"MessageId\":\"', outputs('AI_Idempotency_Key'), "
        "'\",\"CorrelationId\":\"', outputs('AI_Correlation_Id'), "
        "'\",\"ContentType\":\"application/json\"}')"
    )
    actions = {
        "AI_Incident_Resource_Name": {
            "type": "Compose",
            "inputs": "@last(split(triggerBody()?['object']?['id'], '/'))",
            "runAfter": {},
        },
        "AI_Correlation_Id": {
            "type": "Compose",
            "inputs": "@guid()",
            "runAfter": {"AI_Incident_Resource_Name": ["Succeeded"]},
        },
        "AI_Idempotency_Key": {
            "type": "Compose",
            "inputs": _idempotency_expression(),
            "runAfter": {"AI_Correlation_Id": ["Succeeded"]},
        },
        "AI_Dispatch_Message": {
            "type": "Compose",
            "inputs": message,
            "runAfter": {"AI_Idempotency_Key": ["Succeeded"]},
        },
        "AI_Send_To_Service_Bus": {
            "type": "Http",
            "inputs": {
                "uri": f"https://{namespace}/{queue}/messages",
                "method": "POST",
                "headers": {
                    "Content-Type": "application/json",
                    "BrokerProperties": broker_properties,
                },
                "authentication": {
                    "type": "ManagedServiceIdentity",
                    "audience": "https://servicebus.azure.net/",
                },
                "body": "@outputs('AI_Dispatch_Message')",
                "retryPolicy": {
                    "type": "exponential",
                    "count": 3,
                    "interval": "PT5S",
                    "minimumInterval": "PT5S",
                    "maximumInterval": "PT30S",
                },
            },
            "runAfter": {"AI_Dispatch_Message": ["Succeeded"]},
        },
    }
    return {
        "type": "Scope",
        "actions": actions,
        "runAfter": {
            "For_each": ["Succeeded", "Failed", "Skipped", "TimedOut"]
        },
    }


def build_patch(
    backup: dict[str, Any], *, namespace: str, queue: str
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return patched definition, deployment body, and verification manifest."""

    namespace, queue = _validate_target(namespace, queue)
    validate_backup(backup)
    original_definition = copy.deepcopy(backup["definition"])
    patched_definition = copy.deepcopy(original_definition)
    actions = patched_definition["actions"]
    actions["AI_Triage_Dispatch"] = _dispatch_scope(namespace, queue)
    actions["AI_Triage_Dispatch_Failure"] = {
        "type": "Scope",
        "actions": {
            "AI_Triage_Dispatch_Failure_Status": {
                "type": "Compose",
                "inputs": "AI_TRIAGE_DISPATCH_FAILED",
                "runAfter": {},
            }
        },
        "runAfter": {"AI_Triage_Dispatch": ["Failed", "TimedOut"]},
    }
    actions["AI_Triage_Dispatch_Handled"] = {
        "type": "Compose",
        "inputs": "AI_TRIAGE_DISPATCH_HANDLED",
        "runAfter": {
            "AI_Triage_Dispatch": ["Succeeded", "Failed", "TimedOut"],
            "AI_Triage_Dispatch_Failure": ["Succeeded", "Skipped"],
        },
    }
    deployment_body = {
        "location": copy.deepcopy(backup["location"]),
        "identity": copy.deepcopy(backup["identity"]),
        "properties": {
            "state": copy.deepcopy(backup["state"]),
            "definition": patched_definition,
            "parameters": copy.deepcopy(backup["parameters"]),
        },
    }
    manifest = {
        "schema_version": "1.0",
        "original_definition_sha256": _sha256(original_definition),
        "patched_definition_sha256": _sha256(patched_definition),
        "existing_action_count": len(_action_names(original_definition["actions"])),
        "added_action_names": list(ADDED_ACTION_NAMES),
        "trigger_unchanged": (
            patched_definition["triggers"] == original_definition["triggers"]
        ),
        "existing_actions_unchanged": all(
            patched_definition["actions"][name]
            == original_definition["actions"][name]
            for name in original_definition["actions"]
        ),
        "connections_unchanged": (
            patched_definition["parameters"]["$connections"]
            == original_definition["parameters"]["$connections"]
            and deployment_body["properties"]["parameters"]["$connections"]
            == backup["parameters"]["$connections"]
        ),
        "identity_preserved": deployment_body["identity"] == backup["identity"],
        "state_preserved": deployment_body["properties"]["state"] == backup["state"],
        "location_preserved": deployment_body["location"] == backup["location"],
        "dispatch_field_names": list(DISPATCH_FIELDS),
        "target_hostname": namespace,
        "target_queue": queue,
        "deployment_performed": False,
    }
    validate_patch(backup, patched_definition, deployment_body, manifest)
    return patched_definition, deployment_body, manifest


def validate_patch(
    backup: dict[str, Any],
    patched: dict[str, Any],
    deployment_body: dict[str, Any],
    manifest: dict[str, Any],
) -> None:
    """Prove the additive patch invariants before any artifact is written."""

    original = backup["definition"]
    for name, action in original["actions"].items():
        if patched["actions"].get(name) != action:
            raise PatchValidationError("EXISTING_ACTION_CHANGED")
    if patched["triggers"] != original["triggers"]:
        raise PatchValidationError("TRIGGER_CHANGED")
    if patched["parameters"]["$connections"] != original["parameters"]["$connections"]:
        raise PatchValidationError("CONNECTIONS_CHANGED")
    dispatch = patched["actions"].get("AI_Triage_Dispatch")
    if not isinstance(dispatch, dict) or dispatch.get("type") != "Scope":
        raise PatchValidationError("DISPATCH_SCOPE_INVALID")
    if dispatch.get("runAfter") != {
        "For_each": ["Succeeded", "Failed", "Skipped", "TimedOut"]
    }:
        raise PatchValidationError("DISPATCH_RUN_AFTER_INVALID")
    if "AI_Triage_Dispatch" in patched["actions"]["For_each"].get("actions", {}):
        raise PatchValidationError("DISPATCH_INSIDE_FOREACH")
    scope_actions = dispatch.get("actions", {})
    if set(scope_actions) != {
        "AI_Incident_Resource_Name",
        "AI_Correlation_Id",
        "AI_Idempotency_Key",
        "AI_Dispatch_Message",
        "AI_Send_To_Service_Bus",
    }:
        raise PatchValidationError("DISPATCH_ACTIONS_INVALID")
    generated_names = _action_names(patched["actions"])
    if any(generated_names.count(name) != 1 for name in ADDED_ACTION_NAMES):
        raise PatchValidationError("ADDED_ACTION_INVENTORY_INVALID")
    message = scope_actions["AI_Dispatch_Message"].get("inputs")
    if not isinstance(message, dict) or tuple(message) != DISPATCH_FIELDS:
        raise PatchValidationError("DISPATCH_FIELDS_INVALID")
    serialized_message = _canonical_bytes(message).decode("ascii")
    if "/subscriptions/" in serialized_message.casefold() or "['id']" in serialized_message:
        raise PatchValidationError("FULL_ARM_ID_IN_DISPATCH")
    if not isinstance(message["incident_number"], str) or "incidentNumber" not in message["incident_number"]:
        raise PatchValidationError("INCIDENT_NUMBER_INVALID")
    http = scope_actions["AI_Send_To_Service_Bus"]
    inputs = http.get("inputs", {})
    if inputs.get("body") != "@outputs('AI_Dispatch_Message')":
        raise PatchValidationError("HTTP_BODY_INVALID")
    if inputs.get("authentication") != {
        "type": "ManagedServiceIdentity",
        "audience": "https://servicebus.azure.net/",
    }:
        raise PatchValidationError("HTTP_AUTHENTICATION_INVALID")
    serialized_http = _canonical_bytes(http).decode("ascii").casefold()
    if any(term in serialized_http for term in ("connectionstring", "sharedaccesskey", "sas=")):
        raise PatchValidationError("SECRET_AUTHENTICATION_PRESENT")
    retry = inputs.get("retryPolicy", {})
    if retry.get("type") != "exponential" or retry.get("count") != 3:
        raise PatchValidationError("HTTP_RETRY_INVALID")
    failure = patched["actions"].get("AI_Triage_Dispatch_Failure", {})
    if failure.get("runAfter") != {"AI_Triage_Dispatch": ["Failed", "TimedOut"]}:
        raise PatchValidationError("FAILURE_BRANCH_INVALID")
    if tuple(failure.get("actions", {})) != ("AI_Triage_Dispatch_Failure_Status",):
        raise PatchValidationError("FAILURE_BRANCH_UNSAFE")
    handled = patched["actions"].get("AI_Triage_Dispatch_Handled", {})
    if handled.get("runAfter") != {
        "AI_Triage_Dispatch": ["Succeeded", "Failed", "TimedOut"],
        "AI_Triage_Dispatch_Failure": ["Succeeded", "Skipped"],
    }:
        raise PatchValidationError("COMPLETION_MARKER_INVALID")
    if deployment_body.get("identity") != backup["identity"]:
        raise PatchValidationError("IDENTITY_CHANGED")
    if deployment_body.get("location") != backup["location"]:
        raise PatchValidationError("LOCATION_CHANGED")
    if deployment_body.get("properties", {}).get("state") != backup["state"]:
        raise PatchValidationError("STATE_CHANGED")
    if not all(
        manifest.get(key) is True
        for key in (
            "trigger_unchanged",
            "existing_actions_unchanged",
            "connections_unchanged",
            "identity_preserved",
            "state_preserved",
            "location_preserved",
        )
    ) or manifest.get("deployment_performed") is not False:
        raise PatchValidationError("MANIFEST_INVARIANT_FAILED")
    json.loads(_canonical_bytes(deployment_body))


def _safe_repository_path(path: Path, *, required_parent: str) -> Path:
    try:
        resolved = path.resolve()
        relative = resolved.relative_to(ROOT.resolve())
    except (OSError, ValueError):
        raise PatchValidationError("RUNTIME_PATH_INVALID") from None
    if len(relative.parts) < 2 or relative.parts[0] != ".runtime" or relative.parts[1] != required_parent:
        raise PatchValidationError("RUNTIME_PATH_INVALID")
    return resolved


def _write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_name = handle.name
            json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    except OSError:
        if temporary_name:
            try:
                Path(temporary_name).unlink(missing_ok=True)
            except OSError:
                pass
        raise PatchValidationError("ARTIFACT_WRITE_FAILED") from None


def generate_artifacts(
    *, input_path: Path, output_directory: Path, namespace: str, queue: str
) -> tuple[Path, Path, Path]:
    source = _safe_repository_path(input_path, required_parent="azure-backups")
    output = _safe_repository_path(output_directory, required_parent="azure-deploy")
    try:
        backup = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise PatchValidationError("PB03_BACKUP_READ_FAILED") from None
    if not isinstance(backup, dict):
        raise PatchValidationError("PB03_BASELINE_INVALID")
    patched, deployment, manifest = build_patch(
        backup, namespace=namespace, queue=queue
    )
    targets = (
        output / "PB03-service-bus-patched-definition.json",
        output / "PB03-service-bus-deployment-body.json",
        output / "PB03-service-bus-patch-manifest.json",
    )
    for target, value in zip(targets, (patched, deployment, manifest), strict=True):
        _write_json_atomic(target, value)
    return targets


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build a nondeploying PB-03 patch.")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output-directory", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--queue", default="soc-ai-triage")
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        generate_artifacts(
            input_path=arguments.input,
            output_directory=arguments.output_directory,
            namespace=arguments.namespace,
            queue=arguments.queue,
        )
    except PatchValidationError as error:
        print(f"[FAIL] {error.reason_code}")
        return 1
    print("[PASS] PB03_SERVICE_BUS_PATCH_GENERATED")
    print("[INFO] deployment_performed=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
