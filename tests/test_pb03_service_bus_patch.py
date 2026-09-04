import copy
import json
from pathlib import Path

import pytest

from scripts import build_pb03_service_bus_patch as patcher


NAMESPACE = "synthetic.servicebus.windows.net"
QUEUE = "soc-ai-triage"


def backup() -> dict:
    return {
        "name": "PB-03-Enrich-Threat-Intelligence",
        "type": "Microsoft.Logic/workflows",
        "location": "synthetic-region",
        "state": "Enabled",
        "identity": {"type": "SystemAssigned", "principalId": "synthetic-principal"},
        "parameters": {
            "$connections": {
                "value": {
                    "sentinel": {
                        "connectionId": "synthetic-connection",
                        "connectionName": "synthetic-sentinel",
                    }
                }
            }
        },
        "definition": {
            "$schema": "https://schema.example.invalid/workflow.json",
            "contentVersion": "1.0.0.0",
            "parameters": {
                "$connections": {"type": "Object", "defaultValue": {}}
            },
            "triggers": {
                "Microsoft_Sentinel_incident": {
                    "type": "ApiConnectionWebhook",
                    "inputs": {"path": "/incident-creation"},
                }
            },
            "actions": {
                "Entities_-_Get_IPs": {
                    "type": "ApiConnection",
                    "inputs": {"method": "post", "path": "/entities/ip"},
                    "runAfter": {},
                },
                "For_each": {
                    "type": "Foreach",
                    "foreach": "@body('Entities_-_Get_IPs')?['IPs']",
                    "runAfter": {"Entities_-_Get_IPs": ["Succeeded"]},
                    "actions": {
                        "QUERY-TI-By-IP": {
                            "type": "ApiConnection",
                            "inputs": {"method": "post"},
                            "runAfter": {},
                        },
                        "CONDITION-TI-Match-Found": {
                            "type": "If",
                            "expression": {"equals": [1, 1]},
                            "actions": {
                                "SENTINEL-Add-TI-Match-Comment": {
                                    "type": "ApiConnection"
                                }
                            },
                            "else": {
                                "actions": {
                                    "SENTINEL-Add-No-TI-Match-Comment": {
                                        "type": "ApiConnection"
                                    }
                                }
                            },
                            "runAfter": {"QUERY-TI-By-IP": ["Succeeded"]},
                        },
                    },
                },
            },
        },
    }


def build():
    source = backup()
    return source, patcher.build_patch(source, namespace=NAMESPACE, queue=QUEUE)


@pytest.mark.parametrize(
    "mutation,reason",
    [
        (lambda value: value["definition"]["triggers"].clear(), "PB03_TRIGGER_MISMATCH"),
        (lambda value: value["definition"]["actions"].pop("For_each"), "PB03_ACTIONS_MISSING"),
        (
            lambda value: value["definition"]["actions"]["For_each"]["actions"].pop("QUERY-TI-By-IP"),
            "PB03_NESTED_ACTIONS_MISSING",
        ),
        (lambda value: value["definition"]["parameters"].clear(), "PB03_CONNECTIONS_MISSING"),
        (lambda value: value.update(identity={"type": "None"}), "PB03_IDENTITY_MISMATCH"),
    ],
)
def test_generator_fails_closed_on_unexpected_baseline(mutation, reason) -> None:
    value = backup()
    mutation(value)
    with pytest.raises(patcher.PatchValidationError) as captured:
        patcher.build_patch(value, namespace=NAMESPACE, queue=QUEUE)
    assert captured.value.reason_code == reason


def test_trigger_existing_actions_nested_actions_and_connections_are_unchanged() -> None:
    source, (definition, deployment, manifest) = build()
    original = source["definition"]
    assert definition["triggers"] == original["triggers"]
    assert definition["actions"]["Entities_-_Get_IPs"] == original["actions"]["Entities_-_Get_IPs"]
    assert definition["actions"]["For_each"] == original["actions"]["For_each"]
    assert definition["actions"]["For_each"]["actions"] == original["actions"]["For_each"]["actions"]
    assert definition["parameters"]["$connections"] == original["parameters"]["$connections"]
    assert deployment["properties"]["parameters"]["$connections"] == source["parameters"]["$connections"]
    assert manifest["trigger_unchanged"] is True
    assert manifest["existing_actions_unchanged"] is True
    assert manifest["connections_unchanged"] is True


def test_identity_state_and_location_are_preserved() -> None:
    source, (_, deployment, manifest) = build()
    assert deployment["identity"] == source["identity"]
    assert deployment["location"] == source["location"]
    assert deployment["properties"]["state"] == source["state"]
    assert manifest["identity_preserved"] is True
    assert manifest["state_preserved"] is True
    assert manifest["location_preserved"] is True


def test_dispatch_scope_is_top_level_and_runs_once_after_every_foreach_outcome() -> None:
    _, (definition, _, _) = build()
    dispatch = definition["actions"]["AI_Triage_Dispatch"]
    assert dispatch["type"] == "Scope"
    assert dispatch["runAfter"] == {
        "For_each": ["Succeeded", "Failed", "Skipped", "TimedOut"]
    }
    assert "AI_Triage_Dispatch" not in definition["actions"]["For_each"]["actions"]
    serialized = json.dumps(definition)
    assert serialized.count('"AI_Triage_Dispatch"') == 3  # action plus two runAfter references


def test_resource_name_number_and_correlation_expressions_are_safe_and_reused() -> None:
    _, (definition, _, _) = build()
    actions = definition["actions"]["AI_Triage_Dispatch"]["actions"]
    assert actions["AI_Incident_Resource_Name"]["inputs"] == (
        "@last(split(triggerBody()?['object']?['id'], '/'))"
    )
    assert actions["AI_Correlation_Id"]["inputs"] == "@guid()"
    message = actions["AI_Dispatch_Message"]["inputs"]
    assert message["incident_resource_name"] == "@outputs('AI_Incident_Resource_Name')"
    assert message["incident_number"] == (
        "@triggerBody()?['object']?['properties']?['incidentNumber']"
    )
    assert message["correlation_id"] == "@outputs('AI_Correlation_Id')"
    assert json.dumps(definition).count("@guid()") == 1


def test_idempotency_expression_checks_32_hex_and_duplicates_normalized_uuid() -> None:
    _, (definition, _, _) = build()
    expression = definition["actions"]["AI_Triage_Dispatch"]["actions"]["AI_Idempotency_Key"]["inputs"]
    assert "equals(length(" in expression
    assert ", 32)" in expression
    assert "concat(" in expression
    assert "toLower(replace(outputs('AI_Incident_Resource_Name'), '-', ''))" in expression
    for character in "0123456789abcdef":
        assert f"'{character}', ''" in expression
    assert "sha" not in expression.casefold()


def test_dispatch_message_has_only_approved_fields_and_no_arm_id() -> None:
    _, (definition, _, manifest) = build()
    message = definition["actions"]["AI_Triage_Dispatch"]["actions"]["AI_Dispatch_Message"]["inputs"]
    assert tuple(message) == patcher.DISPATCH_FIELDS
    assert manifest["dispatch_field_names"] == list(patcher.DISPATCH_FIELDS)
    text = json.dumps(message).casefold()
    for forbidden in (
        "title",
        "description",
        "entities",
        "alerts",
        "comments",
        "subscription",
        "tenant",
        "resource_group",
        "workspace",
        "token",
        "/subscriptions/",
    ):
        assert forbidden not in text


def test_http_uses_managed_identity_object_body_and_bounded_retry() -> None:
    _, (definition, _, _) = build()
    http = definition["actions"]["AI_Triage_Dispatch"]["actions"]["AI_Send_To_Service_Bus"]
    assert http["type"] == "Http"
    assert http["inputs"]["uri"] == f"https://{NAMESPACE}/{QUEUE}/messages"
    assert http["inputs"]["authentication"] == {
        "type": "ManagedServiceIdentity",
        "audience": "https://servicebus.azure.net/",
    }
    assert http["inputs"]["body"] == "@outputs('AI_Dispatch_Message')"
    assert http["inputs"]["retryPolicy"]["type"] == "exponential"
    assert http["inputs"]["retryPolicy"]["count"] == 3
    text = json.dumps(http).casefold()
    assert "connectionstring" not in text
    assert "sharedaccesskey" not in text
    assert "sas=" not in text


def test_broker_properties_reuse_one_correlation_and_idempotency_output() -> None:
    _, (definition, _, _) = build()
    headers = definition["actions"]["AI_Triage_Dispatch"]["actions"]["AI_Send_To_Service_Bus"]["inputs"]["headers"]
    assert headers["Content-Type"] == "application/json"
    broker = headers["BrokerProperties"]
    assert "outputs('AI_Idempotency_Key')" in broker
    assert "outputs('AI_Correlation_Id')" in broker
    assert "MessageId" in broker and "CorrelationId" in broker
    assert "ContentType" in broker


def test_failure_branch_is_sanitized_bounded_and_handled() -> None:
    _, (definition, _, _) = build()
    failure = definition["actions"]["AI_Triage_Dispatch_Failure"]
    assert failure["runAfter"] == {"AI_Triage_Dispatch": ["Failed", "TimedOut"]}
    assert failure["actions"] == {
        "AI_Triage_Dispatch_Failure_Status": {
            "type": "Compose",
            "inputs": "AI_TRIAGE_DISPATCH_FAILED",
            "runAfter": {},
        }
    }
    handled = definition["actions"]["AI_Triage_Dispatch_Handled"]
    assert handled["runAfter"] == {
        "AI_Triage_Dispatch": ["Succeeded", "Failed", "TimedOut"],
        "AI_Triage_Dispatch_Failure": ["Succeeded", "Skipped"],
    }
    text = json.dumps(failure).casefold()
    assert "body" not in text and "exception" not in text and "comment" not in text


def test_manifest_contains_hashes_inventory_and_no_deployment_claim() -> None:
    source, (definition, _, manifest) = build()
    assert manifest["original_definition_sha256"] == patcher._sha256(source["definition"])
    assert manifest["patched_definition_sha256"] == patcher._sha256(definition)
    assert manifest["existing_action_count"] == 6
    assert manifest["added_action_names"] == list(patcher.ADDED_ACTION_NAMES)
    assert manifest["target_hostname"] == NAMESPACE
    assert manifest["target_queue"] == QUEUE
    assert manifest["deployment_performed"] is False


def test_generated_deployment_body_is_json_serializable() -> None:
    _, (_, deployment, _) = build()
    assert json.loads(json.dumps(deployment)) == deployment


def test_artifacts_are_written_only_to_runtime_deploy_directory(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(patcher, "ROOT", tmp_path)
    source_directory = tmp_path / ".runtime" / "azure-backups"
    source_directory.mkdir(parents=True)
    source = source_directory / "PB03-before-service-bus.json"
    source.write_text(json.dumps(backup()), encoding="utf-8")
    output = tmp_path / ".runtime" / "azure-deploy"
    targets = patcher.generate_artifacts(
        input_path=source,
        output_directory=output,
        namespace=NAMESPACE,
        queue=QUEUE,
    )
    assert {path.name for path in targets} == {
        "PB03-service-bus-patched-definition.json",
        "PB03-service-bus-deployment-body.json",
        "PB03-service-bus-patch-manifest.json",
    }
    assert all(path.parent == output and path.is_file() for path in targets)
    manifest = json.loads(targets[2].read_text(encoding="utf-8"))
    assert manifest["deployment_performed"] is False


def test_generator_source_contains_no_azure_deployment_client() -> None:
    source = Path(patcher.__file__).read_text(encoding="utf-8").casefold()
    assert "azure.identity" not in source
    assert "azure.mgmt" not in source
    assert "az rest" not in source
    assert "requests." not in source
