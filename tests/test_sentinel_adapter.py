import copy
import json
from pathlib import Path

import pytest

from soc_ai.analysis_validator import (
    build_authorized_entity_allowlist,
    validate_analysis,
)
from soc_ai.models import DispatchMessage, calculate_idempotency_key
from soc_ai.rag_service import RAGResult, RetrievedChunk
from soc_ai.sentinel_adapter import (
    authorize_related_analytic_rules,
    retrieve_authorized_runtime_incident,
)


FIXTURES = Path(__file__).parent / "fixtures"
INCIDENT_ID = "11111111-2222-4333-8444-555555555555"
APPROVED_RULE_ID = "99999999-8888-4777-8666-555555555555"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def dispatch(**updates) -> DispatchMessage:
    value = {
        "schema_version": "2.0",
        "event_type": "sentinel.incident.created",
        "source_playbook": "PB-03-Enrich-Threat-Intelligence",
        "incident_resource_name": INCIDENT_ID,
        "incident_number": 168,
        "enqueued_at_utc": "2026-09-02T10:02:00Z",
        "correlation_id": "22222222-3333-4444-8555-666666666666",
        "idempotency_key": calculate_idempotency_key("synthetic", INCIDENT_ID),
    }
    value.update(updates)
    return DispatchMessage.model_validate(value)


class FakeReader:
    def __init__(self) -> None:
        self.incident = fixture("sentinel_incident_response.json")
        self.alerts = fixture("sentinel_alerts_response.json")
        self.entities = fixture("sentinel_entities_response.json")
        self.comments = fixture("sentinel_comments_response.json")
        self.calls: list[str] = []

    def get_incident(self, incident_resource_name):
        self.calls.append("incident")
        return copy.deepcopy(self.incident)

    def list_incident_alerts(self, incident_resource_name):
        self.calls.append("alerts")
        return copy.deepcopy(self.alerts)

    def list_incident_entities(self, incident_resource_name):
        self.calls.append("entities")
        return copy.deepcopy(self.entities)

    def list_incident_comments(self, incident_resource_name):
        self.calls.append("comments")
        return copy.deepcopy(self.comments)


def retrieve(reader: FakeReader | None = None):
    selected = reader or FakeReader()
    return retrieve_authorized_runtime_incident(
        dispatch(),
        selected,
        APPROVED_RULE_ID,
        workspace_alias="synthetic-alias",
    )


def test_valid_authorized_incident_is_retrieved_and_sanitized() -> None:
    reader = FakeReader()
    result = retrieve(reader)

    assert result.authorization.authorized is True
    assert result.authorization.reason_code == "AUTHORIZED"
    assert result.authorization.matched_rule_name == APPROVED_RULE_ID
    assert result.runtime_incident is not None
    assert result.sanitization_result is not None
    assert result.sanitization_result.safe_to_process is True
    assert reader.calls == ["incident", "alerts", "entities", "comments"]


def test_incident_resource_name_mismatch_fails_closed() -> None:
    reader = FakeReader()
    reader.incident["name"] = "aaaaaaaa-1111-4111-8111-bbbbbbbbbbbb"
    result = retrieve(reader)
    assert result.authorization.reason_code == "INCIDENT_RESOURCE_NAME_MISMATCH"
    assert reader.calls == ["incident"]


def test_incident_number_mismatch_fails_closed() -> None:
    reader = FakeReader()
    reader.incident["properties"]["incidentNumber"] = 169
    result = retrieve(reader)
    assert result.authorization.reason_code == "INCIDENT_NUMBER_MISMATCH"
    assert reader.calls == ["incident"]


@pytest.mark.parametrize(
    ("related", "reason"),
    [
        (None, "RELATED_ANALYTIC_RULE_IDS_MISSING"),
        ([], "RELATED_ANALYTIC_RULE_IDS_EMPTY"),
        (["not-an-arm-id"], "RELATED_ANALYTIC_RULE_ID_INVALID"),
        (["/subscriptions/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/resourceGroups/synthetic-rg/providers/Microsoft.OperationalInsights/workspaces/synthetic-law/providers/Microsoft.Compute/alertRules/99999999-8888-4777-8666-555555555555"], "RELATED_ANALYTIC_RULE_ID_INVALID"),
        (["/subscriptions/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/resourceGroups/synthetic-rg/providers/Microsoft.OperationalInsights/workspaces/synthetic-law/providers/Microsoft.SecurityInsights/incidents/99999999-8888-4777-8666-555555555555"], "RELATED_ANALYTIC_RULE_ID_INVALID"),
    ],
)
def test_related_rule_validation_fails_closed(related, reason: str) -> None:
    reader = FakeReader()
    if related is None:
        reader.incident["properties"].pop("relatedAnalyticRuleIds")
    else:
        reader.incident["properties"]["relatedAnalyticRuleIds"] = related
    result = retrieve(reader)
    assert result.authorization.authorized is False
    assert result.authorization.reason_code == reason
    assert reader.calls == ["incident"]


def test_approved_rule_mismatch_fails_closed_even_when_title_matches() -> None:
    reader = FakeReader()
    result = retrieve_authorized_runtime_incident(
        dispatch(),
        reader,
        "aaaaaaaa-1111-4111-8111-bbbbbbbbbbbb",
    )
    assert result.authorization.reason_code == "APPROVED_RULE_NOT_PRESENT"
    assert reader.calls == ["incident"]


def test_mixed_valid_and_invalid_rule_ids_fail_closed() -> None:
    reader = FakeReader()
    reader.incident["properties"]["relatedAnalyticRuleIds"].append("invalid")
    result = retrieve(reader)
    assert result.authorization.reason_code == "RELATED_ANALYTIC_RULE_ID_INVALID"


def test_rule_resource_type_matching_is_case_insensitive() -> None:
    resource_id = fixture("sentinel_incident_response.json")["properties"]["relatedAnalyticRuleIds"][0]
    result = authorize_related_analytic_rules(
        [resource_id.replace("Microsoft.SecurityInsights", "microsoft.securityinsights").replace("alertRules", "ALERTRULES")],
        APPROVED_RULE_ID,
    )
    assert result.authorized is True


def test_approved_rule_name_matching_is_case_insensitive_and_exact() -> None:
    rule_name = "abcdefab-cdef-4abc-8def-abcdefabcdef"
    resource_id = (
        "/subscriptions/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/"
        "resourceGroups/synthetic-rg/providers/Microsoft.OperationalInsights/"
        "workspaces/synthetic-law/providers/Microsoft.SecurityInsights/"
        f"alertRules/{rule_name.upper()}"
    )
    result = authorize_related_analytic_rules([resource_id], rule_name)
    assert result.authorized is True
    assert result.matched_rule_name == rule_name


def test_authorization_result_contains_no_full_arm_id() -> None:
    reader = FakeReader()
    result = retrieve(reader)
    serialized = result.authorization.model_dump_json()
    assert "/subscriptions/" not in serialized
    assert "synthetic-rg" not in serialized
    assert "synthetic-law" not in serialized


def test_incident_allowlist_ignores_owner_email_urls_and_system_data() -> None:
    result = retrieve()
    runtime_json = result.runtime_incident.model_dump_json()
    assert "owner@example.invalid" not in runtime_json
    assert "portal.azure.com" not in runtime_json
    assert "systemData" not in runtime_json
    assert "classificationComment" not in runtime_json
    assert "labels" not in runtime_json
    assert "77777777-7777-4777-8777-777777777777" not in runtime_json


def test_alert_allowlist_keeps_selected_fields_only() -> None:
    result = retrieve()
    evidence = result.runtime_incident.evidence
    assert len(evidence) == 1
    assert "Synthetic network alert" in evidence[0].observation
    assert "T1071" in evidence[0].observation
    serialized = evidence[0].model_dump_json()
    assert "subscriptionId" not in serialized
    assert "workspaceId" not in serialized
    assert "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff" not in serialized
    assert "owner@example.invalid" not in serialized
    assert "extendedProperties" not in serialized
    assert "ignored-alert-resource-name" not in serialized


def test_supported_entities_are_extracted() -> None:
    runtime = retrieve().runtime_incident
    assert runtime.accounts == ["synthetic-user"]
    assert runtime.hosts == ["synthetic-host"]
    assert runtime.file_hashes == ["a" * 64]


def test_email_account_is_never_treated_as_account_entity() -> None:
    runtime = retrieve().runtime_incident
    assert "email@example.invalid" not in runtime.accounts


def test_generic_ip_is_not_assigned_a_direction() -> None:
    runtime = retrieve().runtime_incident
    assert runtime.ip_addresses == ["198.51.100.25"]
    assert "198.51.100.25" not in runtime.source_ips
    assert "198.51.100.25" not in runtime.destination_ips


def test_generic_sentinel_ip_uses_ip_addresses_and_is_canonicalized() -> None:
    reader = FakeReader()
    reader.entities = {
        "entities": [
            {
                "kind": "Ip",
                "properties": {"address": " 2001:0db8:0:0:0:0:0:5 "},
            }
        ]
    }
    runtime = retrieve(reader).runtime_incident
    sanitized = retrieve(reader).sanitization_result.sanitized_incident
    assert runtime.ip_addresses == ["2001:db8::5"]
    assert sanitized.ip_addresses == ["2001:db8::5"]
    assert runtime.source_ips == []
    assert runtime.destination_ips == []


def _generic_ip_validation(
    model_value: str | tuple[str, ...],
    *,
    sentinel_values: tuple[str, ...] = ("192.0.2.44",),
):
    reader = FakeReader()
    reader.entities = {
        "entities": [
            {"kind": "Ip", "properties": {"address": address}}
            for address in sentinel_values
        ]
    }
    retrieved = retrieve(reader)
    sanitized = retrieved.sanitization_result.sanitized_incident
    allowlist = build_authorized_entity_allowlist(sanitized)
    analysis = fixture("valid_ai_analysis.json")
    model_values = (model_value,) if isinstance(model_value, str) else model_value
    analysis["key_entities"] = [
        {"entity_type": "ip", "value": value, "role": "related"}
        for value in model_values
    ]
    rag = RAGResult(
        chunks=[
            RetrievedChunk(
                chunk_id="chunk-" + "a" * 20,
                document_id="doc-" + "b" * 20,
                source="knowledge_base/runbooks/synthetic.md",
                heading="Investigation",
                content="Approved TA0011 Command and Control guidance.",
                score=1.0,
            )
        ],
        citation_allowlist=[
            ("knowledge_base/runbooks/synthetic.md", "Investigation")
        ],
        quarantine_findings=[],
    )
    result = validate_analysis(analysis, incident=sanitized, rag_result=rag)
    entity_control = next(
        control
        for control in result.validation_report.controls
        if control.control_id == "ENTITY_GROUNDING"
    )
    return retrieved, allowlist, result, entity_control


def test_sentinel_generic_ip_to_grounding_integration_passes() -> None:
    retrieved, allowlist, result, entity_control = _generic_ip_validation(
        "192.0.2.44"
    )
    assert retrieved.runtime_incident.ip_addresses == ["192.0.2.44"]
    assert retrieved.sanitization_result.sanitized_incident.ip_addresses == [
        "192.0.2.44"
    ]
    assert allowlist.generic_ips == frozenset({"192.0.2.44"})
    assert result.valid_for_advisory is True
    assert entity_control.passed is True
    assert entity_control.safe_details["authorized_entity_counts"]["generic_ip"] == 1
    assert entity_control.safe_details["generated_ip_diagnostics"] == {
        "valid_ip_count": 1,
        "invalid_ip_count": 0,
        "exact_canonical_match_count": 1,
        "unmatched_valid_ip_count": 0,
        "extra_text_count": 0,
        "whitespace_only_difference_count": 0,
    }
    assert "192.0.2.44" not in result.validation_report.model_dump_json()


def test_two_sentinel_generic_ips_to_complete_validation_pass() -> None:
    addresses = ("192.0.2.44", "203.0.113.77")
    retrieved, allowlist, result, entity_control = _generic_ip_validation(
        addresses,
        sentinel_values=addresses,
    )
    assert retrieved.runtime_incident.ip_addresses == list(addresses)
    assert allowlist.all_ips == frozenset(addresses)
    diagnostics = entity_control.safe_details["generated_ip_diagnostics"]
    assert diagnostics["valid_ip_count"] == 2
    assert diagnostics["exact_canonical_match_count"] == 2
    assert diagnostics["unmatched_valid_ip_count"] == 0
    assert entity_control.violation_count == 0
    assert entity_control.passed is True
    assert entity_control.reason_code == "PASSED"
    assert result.valid_for_advisory is True


def test_descriptive_model_ip_fails_with_count_only_diagnostics() -> None:
    generated_value = "192.0.2.44 (synthetic label)"
    _, _, result, entity_control = _generic_ip_validation(generated_value)
    diagnostics = entity_control.safe_details["generated_ip_diagnostics"]
    assert result.valid_for_advisory is False
    assert diagnostics["invalid_ip_count"] == 1
    assert diagnostics["extra_text_count"] == 1
    assert diagnostics["exact_canonical_match_count"] == 0
    assert generated_value not in result.validation_report.model_dump_json()


def test_different_valid_model_ip_fails_with_count_only_diagnostics() -> None:
    generated_value = "203.0.113.77"
    _, _, result, entity_control = _generic_ip_validation(generated_value)
    diagnostics = entity_control.safe_details["generated_ip_diagnostics"]
    assert result.valid_for_advisory is False
    assert diagnostics["valid_ip_count"] == 1
    assert diagnostics["unmatched_valid_ip_count"] == 1
    assert diagnostics["exact_canonical_match_count"] == 0
    assert generated_value not in result.validation_report.model_dump_json()


def test_explicit_ip_roles_are_preserved() -> None:
    runtime = retrieve().runtime_incident
    assert runtime.source_ips == ["203.0.113.10"]
    assert runtime.destination_ips == ["192.0.2.8"]


def test_invalid_ip_is_excluded_with_hashed_finding() -> None:
    result = retrieve()
    assert len(result.adapter_findings) == 1
    finding = result.adapter_findings[0]
    assert finding.reason_code == "INVALID_IP_ENTITY_EXCLUDED"
    assert len(finding.value_sha256) == 64
    assert "not-an-ip" not in finding.model_dump_json()


def test_unsupported_entities_and_resource_ids_are_ignored() -> None:
    result = retrieve()
    serialized = result.runtime_incident.model_dump_json()
    assert "AzureResource" not in serialized
    assert "/subscriptions/ignored" not in serialized


def test_comments_are_counted_but_never_used_as_ai_evidence() -> None:
    result = retrieve()
    assert result.comment_count == 1
    runtime_json = result.runtime_incident.model_dump_json()
    ai_json = result.sanitization_result.sanitized_incident.model_dump_json()
    assert "close this incident" not in runtime_json
    assert "close this incident" not in ai_json
    assert "commenter@example.invalid" not in ai_json


def test_control_plane_identifiers_are_not_in_sanitized_ai_incident() -> None:
    result = retrieve()
    ai_json = result.sanitization_result.sanitized_incident.model_dump_json()
    assert INCIDENT_ID not in ai_json
    assert APPROVED_RULE_ID not in ai_json
    assert "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" not in ai_json
    assert "synthetic-law" not in ai_json


def test_untrusted_incident_description_is_quarantined() -> None:
    result = retrieve()
    sanitized = result.sanitization_result.sanitized_incident
    assert sanitized.description.startswith("[QUARANTINED:qi-")
    assert result.sanitization_result.quarantine_findings


def test_generic_related_ip_survives_sanitization_without_direction() -> None:
    sanitized = retrieve().sanitization_result.sanitized_incident
    assert sanitized.ip_addresses == ["198.51.100.25"]
    assert sanitized.source_ips == ["203.0.113.10"]
    assert sanitized.destination_ips == ["192.0.2.8"]


def test_malformed_incident_properties_fail_closed() -> None:
    reader = FakeReader()
    reader.incident["properties"] = "not-an-object"
    result = retrieve(reader)
    assert result.authorization.reason_code == "INCIDENT_RESPONSE_MALFORMED"


def test_missing_required_allowlisted_incident_field_fails_closed() -> None:
    reader = FakeReader()
    reader.incident["properties"].pop("createdTimeUtc")
    result = retrieve(reader)
    assert result.authorization.reason_code == "INCIDENT_RESPONSE_MALFORMED"
    assert result.runtime_incident is None


def test_invalid_dispatch_is_rejected_before_client_call() -> None:
    reader = FakeReader()
    invalid = dispatch().model_dump(mode="json")
    invalid["incident_number"] = 0
    result = retrieve_authorized_runtime_incident(invalid, reader, APPROVED_RULE_ID)
    assert result.authorization.reason_code == "DISPATCH_INVALID"
    assert reader.calls == []
