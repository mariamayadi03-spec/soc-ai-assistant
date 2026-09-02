import copy
import inspect
import json
from pathlib import Path

import pytest

import run_live_ai_dry_run as live_cli
from soc_ai.analysis_models import AIAnalysis
from soc_ai.auth import DevelopmentAuthenticationError
from soc_ai.model_client import ModelGenerationError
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
            raise ModelGenerationError(self.failure)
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
):
    lines = []
    selected_embedding = embedding or FakeEmbedding()
    code = live_cli.run_live_ai_dry_run(
        arguments() if argv is None else argv,
        environ=environment(tmp_path),
        credential_factory=credential_factory,
        transport_factory=lambda: object(),
        client_factory=lambda **kwargs: client or FakeClient(),
        embedding_factory=lambda **kwargs: selected_embedding,
        rag_factory=lambda **kwargs: FakeRAG(kwargs["embedding_generator"], rag_failure),
        chat_factory=lambda **kwargs: FakeChat(data=chat_data, failure=chat_failure),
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
        (None, "MODEL_TIMEOUT", "MODEL_TIMEOUT"),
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


@pytest.mark.parametrize(
    "mutator",
    [
        lambda data: data["key_entities"].__setitem__(0, {"entity_type": "ip", "value": "203.0.113.250", "role": "source"}),
        lambda data: data["citations"].__setitem__(0, {"source": "knowledge_base/unapproved.md", "heading": "Nope"}),
        lambda data: data["recommended_response"][0].__setitem__("action", "Block the IP"),
    ],
)
def test_analysis_validation_failures_produce_no_preview(tmp_path: Path, mutator) -> None:
    data = analysis_data()
    mutator(data)
    code, output, runtime = execute(tmp_path, chat_data=data)
    assert code != 0 and output == "[FAIL] ANALYSIS_VALIDATION_FAILED"
    assert all(path.name != "advisory_comment_preview.txt" for path in job_files(runtime))


def test_success_receipt_and_preview_are_nonpublishing(tmp_path: Path) -> None:
    code, output, runtime = execute(tmp_path)
    assert code == 0
    receipt_path = next(runtime.glob("live-ai-dry-run/*/dry_run_receipt.json"))
    receipt = json.loads(receipt_path.read_text())
    assert receipt["sentinel_comment_published"] is False
    assert receipt["actions_executed_by_ai"] == "none"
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
