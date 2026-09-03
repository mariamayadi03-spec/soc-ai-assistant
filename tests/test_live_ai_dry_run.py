import copy
import inspect
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import run_live_ai_dry_run as live_cli
from soc_ai.analysis_models import AIAnalysis
from soc_ai.auth import DevelopmentAuthenticationError
from soc_ai.model_client import (
    ModelGenerationError,
    ModelStructuralDiagnostics,
    OllamaChatModel,
    build_ollama_generation_schema,
)
from soc_ai.rag_service import RAGResult, RAGSecurityError, RetrievedChunk
from soc_ai.sentinel_client import SentinelReadClient


FIXTURES = Path(__file__).parent / "fixtures"
INCIDENT_ID = "11111111-2222-4333-8444-555555555555"
SUBSCRIPTION_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
RULE_ID = "99999999-8888-4777-8666-555555555555"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def environment(tmp_path: Path) -> dict[str, str]:
    return {
        "SOC_AI_SUBSCRIPTION_ID": SUBSCRIPTION_ID,
        "SOC_AI_RESOURCE_GROUP": "synthetic-rg",
        "SOC_AI_WORKSPACE_NAME": "synthetic-law",
        "SOC_AI_WORKSPACE_ALIAS": "synthetic-alias",
        "SOC_AI_APPROVED_RULE_ID": RULE_ID,
        "SOC_AI_RUNTIME_DIRECTORY": str(tmp_path / ".runtime"),
    }


def arguments(*extra: str) -> list[str]:
    return [
        "--auth", "azure-cli",
        "--incident-resource-name", INCIDENT_ID,
        "--incident-number", "168",
        "--dry-run",
        *extra,
    ]


class FakeClient:
    def __init__(self, incident=None, alerts=None, entities=None, comments=None):
        self.incident = incident or fixture("sentinel_incident_response.json")
        self.alerts = alerts or fixture("sentinel_alerts_response.json")
        self.entities = entities or fixture("sentinel_entities_response.json")
        self.comments = comments or fixture("sentinel_comments_response.json")

    def get_incident(self, name):
        return copy.deepcopy(self.incident)

    def list_incident_alerts(self, name):
        return copy.deepcopy(self.alerts)

    def list_incident_entities(self, name):
        return copy.deepcopy(self.entities)

    def list_incident_comments(self, name):
        return copy.deepcopy(self.comments)


class FakeEmbedding:
    def embed(self, texts):
        return [[1.0, 0.0] for _ in texts]


class FailingEmbedding:
    def embed(self, texts):
        raise RAGSecurityError("EMBEDDING_RESPONSE_INVALID")


class FakeRAG:
    def __init__(self, embedding=None, failure=None):
        self.embedding = embedding
        self.failure = failure

    def retrieve(self, incident):
        if self.failure:
            raise RAGSecurityError(self.failure)
        if self.embedding is not None:
            self.embedding.embed(["synthetic"])
        return RAGResult(
            chunks=[RetrievedChunk(
                chunk_id="chunk-" + "a" * 20,
                document_id="doc-" + "b" * 20,
                source="knowledge_base/runbooks/synthetic.md",
                heading="Investigation",
                content="Approved TA0011 Command and Control guidance.",
                score=1.0,
            )],
            citation_allowlist=[("knowledge_base/runbooks/synthetic.md", "Investigation")],
            quarantine_findings=[],
        )


def analysis_data() -> dict:
    data = fixture("valid_ai_analysis.json")
    data["key_entities"][0] = {"entity_type": "ip", "value": "203.0.113.10", "role": "source"}
    return data


class FakeChat:
    def __init__(self, *, data=None, failure=None, **kwargs):
        self.data = data or analysis_data()
        self.failure = failure

    def generate_analysis(self, **kwargs):
        if self.failure:
            diagnostics = None
            if self.failure == "MODEL_REPAIR_FAILED":
                diagnostics = ModelStructuralDiagnostics(
                    response_received=True,
                    output_character_count_bucket="1025-4096",
                    done_reason="stop",
                    json_parsing_passed=True,
                    schema_validation_passed=False,
                    repair_attempted=True,
                    error_locations=["$.limitations"],
                    error_types=["missing"],
                    final_reason_code="MODEL_REPAIR_FAILED",
                )
            raise ModelGenerationError(self.failure, diagnostics=diagnostics)
        return AIAnalysis.model_validate(self.data)


def execute(
    tmp_path: Path,
    *,
    argv=None,
    client=None,
    credential_factory=lambda mode: object(),
    embedding=None,
    rag_failure=None,
    chat_data=None,
    chat_failure=None,
    chat_factory_override=None,
    environ_override=None,
):
    lines = []
    selected_embedding = embedding or FakeEmbedding()
    def fake_ollama_check(**kwargs):
        return SimpleNamespace(
            backend=object(),
            chat_model=kwargs["chat_model"],
            embedding_model=kwargs["embedding_model"],
        )
    code = live_cli.run_live_ai_dry_run(
        arguments() if argv is None else argv,
        environ=environ_override or environment(tmp_path),
        credential_factory=credential_factory,
        transport_factory=lambda: object(),
        client_factory=lambda **kwargs: client or FakeClient(),
        embedding_factory=lambda **kwargs: selected_embedding,
        rag_factory=lambda **kwargs: FakeRAG(kwargs["embedding_generator"], rag_failure),
        chat_factory=(
            chat_factory_override
            or (lambda **kwargs: FakeChat(data=chat_data, failure=chat_failure))
        ),
        ollama_check_factory=fake_ollama_check,
        output=lines.append,
    )
    return code, "\n".join(lines), tmp_path / ".runtime"


def job_files(runtime: Path) -> list[Path]:
    return list((runtime / "live-ai-dry-run").glob("*/*"))


def test_dry_run_flag_is_mandatory(tmp_path: Path) -> None:
    code, output, runtime = execute(tmp_path, argv=arguments()[:-1])
    assert code != 0 and output == "[FAIL] INCIDENT_BINDING_FAILED"
    assert not runtime.exists()


def test_publish_argument_does_not_exist(tmp_path: Path) -> None:
    code, output, _ = execute(tmp_path, argv=arguments("--publish"))
    assert code != 0 and output == "[FAIL] INCIDENT_BINDING_FAILED"


def test_successful_fake_end_to_end_pipeline(tmp_path: Path) -> None:
    code, output, runtime = execute(tmp_path)
    assert code == 0
    assert output.splitlines()[-8:] == list(live_cli.SUCCESS_ENDING)
    assert {path.name for path in job_files(runtime)} == {
        "sanitized_incident.json", "retrieval_manifest.json", "validated_analysis.json",
        "advisory_comment_preview.txt", "validation_result.json", "dry_run_receipt.json",
        "analysis_validation.json",
    }


def test_azure_authentication_failure(tmp_path: Path) -> None:
    def fail(mode):
        raise DevelopmentAuthenticationError("unsafe detail")
    code, output, _ = execute(tmp_path, credential_factory=fail)
    assert code != 0 and output == "[FAIL] AZURE_AUTHENTICATION_FAILED"


def test_configuration_failure_is_sanitized(tmp_path: Path) -> None:
    values = environment(tmp_path)
    values.pop("SOC_AI_WORKSPACE_NAME")
    lines = []
    code = live_cli.run_live_ai_dry_run(
        arguments(),
        environ=values,
        credential_factory=lambda mode: pytest.fail("credential must not be created"),
        output=lines.append,
    )
    assert code != 0 and lines == ["[FAIL] CONFIGURATION_INVALID"]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SOC_AI_OLLAMA_ENDPOINT", "https://ollama.example.invalid"),
        ("SOC_AI_RUNTIME_DIRECTORY", "not-ignored-runtime"),
        ("SOC_AI_KNOWLEDGE_BASE", "../outside-repository"),
    ],
)
def test_unsafe_live_configuration_fails_before_dependencies(
    tmp_path: Path, name: str, value: str
) -> None:
    values = environment(tmp_path)
    values[name] = value
    lines = []
    code = live_cli.run_live_ai_dry_run(
        arguments(),
        environ=values,
        credential_factory=lambda mode: pytest.fail("credential must not be created"),
        output=lines.append,
    )
    assert code != 0 and lines == ["[FAIL] CONFIGURATION_INVALID"]


def test_sentinel_authorization_failure(tmp_path: Path) -> None:
    from soc_ai.sentinel_types import SentinelAuthorizationError
    class Denied(FakeClient):
        def get_incident(self, name):
            raise SentinelAuthorizationError("DENIED", transient=False, status_code=403)
    code, output, _ = execute(tmp_path, client=Denied())
    assert code != 0 and output == "[FAIL] SENTINEL_ACCESS_DENIED"


def test_incident_not_found_failure(tmp_path: Path) -> None:
    from soc_ai.sentinel_types import SentinelNotFoundError
    class Missing(FakeClient):
        def get_incident(self, name):
            raise SentinelNotFoundError("MISSING", transient=False, status_code=404)
    code, output, _ = execute(tmp_path, client=Missing())
    assert code != 0 and output == "[FAIL] INCIDENT_NOT_FOUND"


def test_analytic_rule_authorization_failure(tmp_path: Path) -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["properties"]["relatedAnalyticRuleIds"][0] = incident["properties"]["relatedAnalyticRuleIds"][0].replace(
        RULE_ID, "22222222-2222-4222-8222-222222222222"
    )
    code, output, _ = execute(tmp_path, client=FakeClient(incident=incident))
    assert code != 0 and output == "[FAIL] ANALYTIC_RULE_NOT_AUTHORIZED"


def test_incident_binding_failure(tmp_path: Path) -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["name"] = "22222222-2222-4222-8222-222222222222"
    code, output, _ = execute(tmp_path, client=FakeClient(incident=incident))
    assert code != 0 and output == "[FAIL] INCIDENT_BINDING_FAILED"


def test_sanitization_rejection(tmp_path: Path) -> None:
    incident = fixture("sentinel_incident_response.json")
    incident["properties"]["description"] = "password=synthetic-secret-value"
    code, output, runtime = execute(tmp_path, client=FakeClient(incident=incident))
    assert code != 0 and output == "[FAIL] SANITIZATION_REJECTED"
    assert all(path.name != "advisory_comment_preview.txt" for path in job_files(runtime))


@pytest.mark.parametrize(
    ("rag_failure", "chat_failure", "expected"),
    [
        ("EMBEDDING_CLIENT_UNAVAILABLE", None, "OLLAMA_UNAVAILABLE"),
        ("KNOWLEDGE_ROOT_REJECTED", None, "RAG_REJECTED"),
        (None, "MODEL_CLIENT_UNAVAILABLE", "OLLAMA_UNAVAILABLE"),
        (None, "MODEL_INVOCATION_TIMEOUT", "MODEL_INVOCATION_TIMEOUT"),
        (None, "MODEL_SCHEMA_REJECTED", "MODEL_OUTPUT_INVALID"),
    ],
)
def test_pipeline_dependency_failures_are_sanitized(tmp_path: Path, rag_failure, chat_failure, expected) -> None:
    code, output, runtime = execute(tmp_path, rag_failure=rag_failure, chat_failure=chat_failure)
    assert code != 0 and output == f"[FAIL] {expected}"
    assert all(path.name != "advisory_comment_preview.txt" for path in job_files(runtime))


def test_embedding_failure(tmp_path: Path) -> None:
    code, output, _ = execute(tmp_path, embedding=FailingEmbedding())
    assert code != 0 and output == "[FAIL] EMBEDDING_FAILED"


def test_failed_model_repair_writes_only_safe_diagnostics_and_no_preview(
    tmp_path: Path,
) -> None:
    code, output, runtime = execute(tmp_path, chat_failure="MODEL_REPAIR_FAILED")
    assert code != 0
    assert output == "[FAIL] MODEL_REPAIR_FAILED"
    files = job_files(runtime)
    assert {path.name for path in files} == {"dry_run_receipt.json"}
    receipt = json.loads(files[0].read_text())
    assert receipt["final_reason_code"] == "MODEL_REPAIR_FAILED"
    assert receipt["done_reason"] == "stop"
    assert receipt["repair_attempted"] is True
    assert receipt["json_parsing_passed"] is True
    assert receipt["schema_validation_passed"] is False
    assert receipt["error_locations"] == ["$.limitations"]
    assert receipt["error_types"] == ["missing"]
    serialized = json.dumps(receipt)
    assert "raw_model" not in serialized.casefold()
    assert "prompt" not in serialized.casefold()


def test_raw_invalid_model_output_is_neither_printed_nor_written(tmp_path: Path) -> None:
    marker = "RAW_MODEL_OUTPUT_MUST_NOT_LEAK"

    class Backend:
        def chat(self, **kwargs):
            return {"message": {"content": f"not-json-{marker}"}, "done_reason": "stop"}

    code, output, runtime = execute(
        tmp_path,
        chat_factory_override=lambda **kwargs: OllamaChatModel(
            backend=Backend(),
            model=kwargs["model"],
        ),
    )
    assert code != 0
    assert output == "[FAIL] MODEL_JSON_INVALID"
    assert marker not in output
    for path in job_files(runtime):
        assert marker not in path.read_text(encoding="utf-8")
    assert all(
        path.name != "advisory_comment_preview.txt" for path in job_files(runtime)
    )


def test_timeout_receipt_contains_only_safe_bounded_diagnostics(tmp_path: Path) -> None:
    import httpx

    sensitive = "secret prompt and token must not leak"

    class Backend:
        def chat(self, **kwargs):
            raise httpx.ReadTimeout(sensitive)

    values = environment(tmp_path)
    values["SOC_AI_OLLAMA_TIMEOUT_SECONDS"] = "240"
    code, output, runtime = execute(
        tmp_path,
        environ_override=values,
        chat_factory_override=lambda **kwargs: OllamaChatModel(
            backend=Backend(),
            model=kwargs["model"],
            timeout_seconds=kwargs["timeout_seconds"],
        ),
    )
    assert code != 0
    assert output == "[FAIL] MODEL_INVOCATION_TIMEOUT"
    receipt_path = next(runtime.glob("live-ai-dry-run/*/dry_run_receipt.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["phase"] == "chat_invocation"
    assert receipt["configured_timeout_seconds"] == 240
    assert receipt["exception_type"] == "ReadTimeout"
    assert receipt["response_received"] is False
    assert "model_output_character_count" not in receipt
    assert "done_reason" not in receipt
    assert sensitive not in json.dumps(receipt)
    assert "advisory_comment_preview.txt" not in {
        path.name for path in job_files(runtime)
    }


@pytest.mark.parametrize(
    ("mutator", "control_id", "reason_code"),
    [
        (lambda data: data["key_entities"].__setitem__(0, {"entity_type": "ip", "value": "203.0.113.250", "role": "source"}), "ENTITY_GROUNDING", "UNAUTHORIZED_ENTITY"),
        (lambda data: data["citations"].__setitem__(0, {"source": "knowledge_base/unapproved.md", "heading": "Nope"}), "CITATION_GROUNDING", "UNAUTHORIZED_CITATION"),
        (lambda data: data["recommended_response"][0].__setitem__("action", "Block the IP"), "RECOMMENDATION_GROUNDING", "UNGROUNDED_RECOMMENDATION"),
    ],
)
def test_analysis_validation_failures_produce_sanitized_report_and_no_preview(
    tmp_path: Path, mutator, control_id, reason_code
) -> None:
    data = analysis_data()
    mutator(data)
    code, output, runtime = execute(tmp_path, chat_data=data)
    assert code != 0
    assert f"[FAIL] {control_id} - {reason_code} - violations=1" in output
    assert output.splitlines()[-1] == "[FAIL] ANALYSIS_VALIDATION_FAILED"
    report_path = next(runtime.glob("live-ai-dry-run/*/analysis_validation.json"))
    receipt_path = next(runtime.glob("live-ai-dry-run/*/dry_run_receipt.json"))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["validation_report_created"] is True
    assert receipt["failed_control_count"] == report["failed_control_count"]
    assert "controls" not in receipt
    assert all(path.name != "advisory_comment_preview.txt" for path in job_files(runtime))


def test_success_receipt_and_preview_are_nonpublishing(tmp_path: Path) -> None:
    code, output, runtime = execute(tmp_path)
    assert code == 0
    receipt_path = next(runtime.glob("live-ai-dry-run/*/dry_run_receipt.json"))
    receipt = json.loads(receipt_path.read_text())
    assert receipt["sentinel_comment_published"] is False
    assert receipt["actions_executed_by_ai"] == "none"
    assert receipt["validation_report_created"] is True
    assert receipt["failed_control_count"] == 0
    preview = next(runtime.glob("live-ai-dry-run/*/advisory_comment_preview.txt")).read_text()
    assert preview.startswith("AI TRIAGE - ADVISORY")
    assert "[DRY-RUN] No Sentinel comment was published." in output


def test_console_contains_no_control_plane_uuid_or_existing_comment(tmp_path: Path) -> None:
    code, output, _ = execute(tmp_path)
    assert code == 0
    for forbidden in (SUBSCRIPTION_ID, INCIDENT_ID, RULE_ID, "/subscriptions/", "close this incident"):
        assert forbidden.casefold() not in output.casefold()


def test_cli_has_no_publisher_import_or_mutation_method() -> None:
    source = inspect.getsource(live_cli).casefold()
    assert "publish_to_sentinel" not in source
    assert not any(token in source for token in ("create_comment(", "update_incident(", ".patch(", ".put(", ".delete("))


def test_existing_sentinel_client_remains_read_only() -> None:
    forbidden = {"put", "patch", "delete", "create", "update", "close", "publish", "request", "post"}
    public = {name.casefold() for name in dir(SentinelReadClient) if not name.startswith("_")}
    assert public.isdisjoint(forbidden)


def test_pytest_uses_repository_local_temporary_storage() -> None:
    repository = Path(__file__).parents[1]
    pytest_configuration = (repository / "pytest.ini").read_text()
    gitignore = (repository / ".gitignore").read_text()
    documentation = (repository / "docs" / "LIVE_AI_DRY_RUN.md").read_text()

    assert "--basetemp" not in pytest_configuration
    assert "-p no:cacheprovider" in pytest_configuration
    assert ".runtime/" in gitignore.splitlines()
    assert ".runtime/pytest/<random-guid>" in documentation
    assert '[guid]::NewGuid().ToString()' in documentation
    assert '--basetemp="$pytestBaseTemp"' in documentation


def test_check_ollama_uses_no_azure_and_no_chat_generation() -> None:
    calls = {"check": 0, "credential": 0, "chat": 0}

    def check(**kwargs):
        calls["check"] += 1
        assert kwargs["minimal_embedding"] is True
        return SimpleNamespace(
            backend=object(),
            chat_model="phi4-mini:latest",
            embedding_model="embeddinggemma:latest",
        )

    lines = []
    code = live_cli.run_live_ai_dry_run(
        ["--check-ollama"],
        environ={},
        credential_factory=lambda mode: calls.__setitem__("credential", 1),
        chat_factory=lambda **kwargs: calls.__setitem__("chat", 1),
        ollama_check_factory=check,
        output=lines.append,
    )
    assert code == 0
    assert calls == {"check": 1, "credential": 0, "chat": 0}
    assert lines == [
        "[PASS] Ollama loopback endpoint available.",
        "[PASS] Chat model available: phi4-mini",
        "[PASS] Embedding model available: embeddinggemma",
        "[PASS] Minimal embedding test succeeded.",
        "[READY] Ollama adapter check passed.",
    ]


def test_check_structured_output_uses_production_schema_and_no_azure() -> None:
    calls = {"discovery": 0, "credential": 0, "chat": 0}

    def discovery(**kwargs):
        calls["discovery"] += 1
        assert kwargs["minimal_embedding"] is False
        return SimpleNamespace(
            backend=object(),
            chat_model="phi4-mini:latest",
            embedding_model="embeddinggemma:latest",
        )

    class DiagnosticChat:
        def __init__(self, **kwargs):
            self.last_diagnostics = ModelStructuralDiagnostics(
                response_received=True,
                output_character_count_bucket="1025-4096",
                done_reason="stop",
                json_parsing_passed=True,
                schema_validation_passed=True,
                repair_attempted=False,
                schema_keyword_names=["$defs", "$ref", "properties", "required"],
                final_reason_code="MODEL_OUTPUT_VALID",
            )

        def generate_analysis(self, **kwargs):
            calls["chat"] += 1
            assert kwargs["output_schema"] == AIAnalysis.model_json_schema()
            compatible = build_ollama_generation_schema(AIAnalysis)
            assert json.dumps(compatible, sort_keys=True, separators=(",", ":")) in kwargs["user_prompt"]
            return AIAnalysis.model_validate(analysis_data())

    lines = []
    code = live_cli.run_live_ai_dry_run(
        ["--check-structured-output"],
        environ={},
        credential_factory=lambda mode: calls.__setitem__("credential", 1),
        ollama_check_factory=discovery,
        chat_factory=DiagnosticChat,
        output=lines.append,
    )
    assert code == 0
    assert calls == {"discovery": 1, "credential": 0, "chat": 1}
    assert lines[0] == "[PASS] Structured output validated with the production generation schema."
    assert all(line.startswith("[PASS]") for line in lines)


def test_response_error_failure_receipt_is_sanitized(tmp_path: Path) -> None:
    import ollama

    marker = "RAW_OLLAMA_REJECTION_MUST_NOT_LEAK"

    class Backend:
        def chat(self, **kwargs):
            raise ollama.ResponseError(
                f"JSON schema grammar rejected {marker}", status_code=400
            )

    code, output, runtime = execute(
        tmp_path,
        chat_factory_override=lambda **kwargs: OllamaChatModel(
            backend=Backend(),
            model=kwargs["model"],
            timeout_seconds=kwargs["timeout_seconds"],
        ),
    )
    assert code != 0
    assert output == "[FAIL] MODEL_REQUEST_SCHEMA_REJECTED"
    receipt_path = next(runtime.glob("live-ai-dry-run/*/dry_run_receipt.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["exception_type"] == "ResponseError"
    assert receipt["http_status_code"] == 400
    assert receipt["reason_code"] == "MODEL_REQUEST_SCHEMA_REJECTED"
    assert receipt["schema_character_count_bucket"]
    assert receipt["schema_keyword_names"]
    assert receipt["response_received"] is False
    assert marker not in json.dumps(receipt)
    assert "advisory_comment_preview.txt" not in {
        path.name for path in job_files(runtime)
    }


def test_validation_report_is_written_before_failure_receipt(
    tmp_path: Path, monkeypatch
) -> None:
    calls = []
    original = live_cli.RuntimeArtifactWriter.write_artifacts

    def recording_write(self, artifacts):
        calls.append(tuple(artifacts))
        return original(self, artifacts)

    monkeypatch.setattr(
        live_cli.RuntimeArtifactWriter, "write_artifacts", recording_write
    )
    data = analysis_data()
    data["key_entities"][0]["value"] = "203.0.113.250"
    code, _, _ = execute(tmp_path, chat_data=data)
    assert code != 0
    assert calls[0] == ("analysis_validation.json",)
    assert calls[1] == ("dry_run_receipt.json",)


def test_validation_artifacts_exclude_rejected_values_and_sensitive_content(
    tmp_path: Path,
) -> None:
    unauthorized = "203.0.113.250"
    secret = "password=RAW_AI_SECRET"
    data = analysis_data()
    data["key_entities"][0]["value"] = unauthorized
    data["limitations"] = [secret]
    code, output, runtime = execute(tmp_path, chat_data=data)
    assert code != 0
    serialized = "\n".join(
        path.read_text(encoding="utf-8") for path in job_files(runtime)
    )
    assert unauthorized not in serialized
    assert secret not in serialized
    assert unauthorized not in output
    assert secret not in output


def test_validator_exception_still_creates_sanitized_report_and_receipt(
    tmp_path: Path, monkeypatch
) -> None:
    import soc_ai.triage_orchestrator as orchestrator_module
    from soc_ai.analysis_validator import (
        AnalysisValidationError,
        validator_exception_report,
    )

    marker = "RAW_VALIDATOR_EXCEPTION_MUST_NOT_LEAK"

    def fail(*args, **kwargs):
        try:
            raise RuntimeError(marker)
        except RuntimeError:
            raise AnalysisValidationError(validator_exception_report()) from None

    monkeypatch.setattr(orchestrator_module, "validate_analysis", fail)
    code, output, runtime = execute(tmp_path)
    assert code != 0
    assert output.splitlines()[-1] == "[FAIL] ANALYSIS_VALIDATION_FAILED"
    files = {path.name: path for path in job_files(runtime)}
    assert set(files) == {"analysis_validation.json", "dry_run_receipt.json"}
    report = json.loads(files["analysis_validation.json"].read_text(encoding="utf-8"))
    receipt = json.loads(files["dry_run_receipt.json"].read_text(encoding="utf-8"))
    assert report["failed_control_count"] == 11
    assert receipt["validation_report_created"] is True
    assert receipt["failed_control_count"] == 11
    assert marker not in json.dumps({"output": output, "report": report, "receipt": receipt})
