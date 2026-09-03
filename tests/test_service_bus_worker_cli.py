import json
from pathlib import Path
from types import SimpleNamespace

import run_service_bus_worker
from soc_ai.message_processor import ProcessingState, TriageExecutionResult


AUTOMATION_ENVIRONMENT_VARIABLES = (
    "SOC_AI_APPROVED_RULE_ID",
    "SOC_AI_CHAT_MODEL",
    "SOC_AI_EMBEDDING_MODEL",
    "SOC_AI_ENABLE_LIVE_SERVICE_BUS",
    "SOC_AI_ENABLE_SENTINEL_WRITEBACK",
    "SOC_AI_IDEMPOTENCY_DB_PATH",
    "SOC_AI_KNOWLEDGE_BASE",
    "SOC_AI_LIVE_DRYRUN_IDEMPOTENCY_DB_PATH",
    "SOC_AI_MAX_PROCESSING_ATTEMPTS",
    "SOC_AI_OLLAMA_ENDPOINT",
    "SOC_AI_OLLAMA_TIMEOUT_SECONDS",
    "SOC_AI_OUTPUT_DIRECTORY",
    "SOC_AI_QUEUE_NAME",
    "SOC_AI_RESOURCE_GROUP",
    "SOC_AI_RUNTIME_DIRECTORY",
    "SOC_AI_SENTINEL_COMMENT_MARKER",
    "SOC_AI_SENTINEL_WRITEBACK_MODE",
    "SOC_AI_SERVICE_BUS_AUTH",
    "SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS",
    "SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS",
    "SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES",
    "SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS",
    "SOC_AI_SERVICE_BUS_NAMESPACE",
    "SOC_AI_SERVICE_BUS_QUEUE",
    "SOC_AI_SUBSCRIPTION_ID",
    "SOC_AI_WORKER_RECEIPT_DIRECTORY",
    "SOC_AI_WORKER_POLL_SECONDS",
    "SOC_AI_WORKER_EMPTY_QUEUE_DELAY_SECONDS",
    "SOC_AI_WORKER_RETRY_INITIAL_SECONDS",
    "SOC_AI_WORKER_RETRY_MAX_SECONDS",
    "SOC_AI_WORKSPACE_ALIAS",
    "SOC_AI_WORKSPACE_NAME",
)


def environment(monkeypatch) -> None:
    for variable_name in AUTOMATION_ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(variable_name, raising=False)
    monkeypatch.setenv(
        "SOC_AI_SERVICE_BUS_NAMESPACE", "synthetic.servicebus.windows.net"
    )


def test_phase_2b_refuses_non_dry_run(monkeypatch, capsys) -> None:
    environment(monkeypatch)
    assert run_service_bus_worker.main(["--once", "--test-mode"]) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] DRY_RUN_REQUIRED"


def test_check_config_makes_no_sdk_or_network_call(monkeypatch, capsys) -> None:
    environment(monkeypatch)
    monkeypatch.setattr(
        run_service_bus_worker,
        "receive_and_process_once",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("network boundary called")),
    )
    assert run_service_bus_worker.main(["--check-config"]) == 0
    output = capsys.readouterr().out
    assert output.splitlines() == [
        "[INFO] SENTINEL_WRITEBACK_MODE=disabled",
        "[INFO] SENTINEL_WRITEBACK_ENABLED=false",
        "[INFO] SERVICE_BUS_AUTH_MODE=azure-cli",
        "[INFO] SERVICE_BUS_QUEUE=soc-ai-triage",
        "[PASS] SERVICE_BUS_CONFIGURATION_VALID",
    ]
    assert "synthetic.servicebus.windows.net" not in output
    assert "subscription" not in output.casefold()
    assert "token" not in output.casefold()


def test_check_config_ignores_inherited_publish_environment(
    monkeypatch, capsys
) -> None:
    monkeypatch.setenv("SOC_AI_ENABLE_SENTINEL_WRITEBACK", "true")
    monkeypatch.setenv("SOC_AI_SENTINEL_WRITEBACK_MODE", "publish")
    monkeypatch.setenv("SOC_AI_SENTINEL_COMMENT_MARKER", "INHERITED-V9")
    monkeypatch.setenv("SOC_AI_ENABLE_LIVE_SERVICE_BUS", "true")
    network_calls = []
    monkeypatch.setattr(
        run_service_bus_worker,
        "receive_and_process_once",
        lambda **kwargs: network_calls.append(kwargs),
    )

    environment(monkeypatch)
    assert run_service_bus_worker.main(["--check-config"]) == 0

    output = capsys.readouterr().out
    assert "[INFO] SENTINEL_WRITEBACK_MODE=disabled" in output
    assert "[INFO] SENTINEL_WRITEBACK_ENABLED=false" in output
    assert "INHERITED-V9" not in output
    assert network_calls == []


def test_help_documents_every_public_option(capsys) -> None:
    try:
        run_service_bus_worker.parse_arguments(["--help"])
    except SystemExit as error:
        assert error.code == 0
    output = capsys.readouterr().out
    normalized_output = " ".join(output.split())
    assert "Process Sentinel AI triage messages from Azure Service Bus." in normalized_output
    for expected in (
        "--dry-run",
        "Process and validate without publishing a Sentinel comment.",
        "--once",
        "Receive at most one Service Bus message, then exit.",
        "--continuous",
        "Continuously poll and process one Service Bus message at a time.",
        "--check-config",
        "Validate configuration without receiving a message.",
        "--live-service-bus",
        "Authorize connection to the configured live Service Bus queue.",
        "--publish-comment",
        "Authorize validated Sentinel advisory write-back.",
    ):
        assert expected in normalized_output


def test_test_mode_uses_only_offline_fakes(tmp_path: Path, monkeypatch, capsys) -> None:
    environment(monkeypatch)
    monkeypatch.setenv("SOC_AI_ENABLE_SENTINEL_WRITEBACK", "true")
    monkeypatch.setenv("SOC_AI_SENTINEL_WRITEBACK_MODE", "disabled")
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    fixture_directory = tmp_path / "tests" / "fixtures"
    fixture_directory.mkdir(parents=True)
    source = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
    (fixture_directory / source.name).write_bytes(source.read_bytes())
    monkeypatch.setattr(run_service_bus_worker, "ROOT_DIR", tmp_path)
    monkeypatch.setattr(
        run_service_bus_worker,
        "LiveTriageRunner",
        lambda **kwargs: (_ for _ in ()).throw(
            AssertionError("production publisher path constructed")
        ),
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "load_live_ai_dry_run_config",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Sentinel/Ollama configuration loaded")
        ),
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "load_service_bus_config",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("production Service Bus configuration loaded")
        ),
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "load_sentinel_writeback_config",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("production write-back configuration loaded")
        ),
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "create_service_bus_credential",
        lambda mode: (_ for _ in ()).throw(
            AssertionError("Azure credential constructed")
        ),
    )
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--test-mode"]
    ) == 0
    output = capsys.readouterr().out
    assert "[PASS] SERVICE_BUS_DELIVERY" in output
    receipt = next(
        (tmp_path / ".runtime" / "service-bus-worker" / "receipts").glob(
            "transport_receipt_*.json"
        )
    )
    payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert payload["settlement_succeeded"] is True
    assert payload["writeback_mode"] == "disabled"
    assert payload["writeback_attempted"] is False
    assert payload["sentinel_comment_published"] is False
    assert payload["actions_executed_by_ai"] == "none"


def test_dependency_builder_exposes_programming_errors_to_unit_tests(
    tmp_path, monkeypatch
) -> None:
    class WiringError(RuntimeError):
        pass

    monkeypatch.setattr(
        run_service_bus_worker,
        "IdempotencyStore",
        lambda *args, **kwargs: (_ for _ in ()).throw(WiringError("diagnostic")),
    )
    arguments = run_service_bus_worker._parser().parse_args(
        ["--dry-run", "--once", "--test-mode"]
    )
    worker_config = SimpleNamespace(
        idempotency_db_path=tmp_path / "idempotency.sqlite3",
        max_processing_attempts=3,
        receipt_directory=tmp_path / "receipts",
    )
    writeback = run_service_bus_worker.load_sentinel_writeback_config({})
    try:
        run_service_bus_worker._build_message_processor(
            arguments=arguments,
            source={},
            worker_config=worker_config,
            writeback_config=writeback,
        )
    except WiringError as error:
        assert str(error) == "diagnostic"
    else:
        raise AssertionError("wiring error was unexpectedly hidden")


def test_graceful_keyboard_interrupt(capsys) -> None:
    def interrupted():
        raise KeyboardInterrupt

    assert run_service_bus_worker.run_worker_loop(interrupted, once=False) == 0
    assert capsys.readouterr().out.strip() == "[PASS] SERVICE_BUS_WORKER_STOPPED"


def live_environment() -> dict[str, str]:
    return {
        "SOC_AI_SERVICE_BUS_NAMESPACE": "synthetic.servicebus.windows.net",
        "SOC_AI_ENABLE_LIVE_SERVICE_BUS": "true",
        "SOC_AI_SUBSCRIPTION_ID": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "SOC_AI_RESOURCE_GROUP": "synthetic-rg",
        "SOC_AI_WORKSPACE_NAME": "synthetic-workspace",
        "SOC_AI_WORKSPACE_ALIAS": "synthetic-alias",
        "SOC_AI_APPROVED_RULE_ID": "99999999-8888-4777-8666-555555555555",
    }


def prepare_root(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    (tmp_path / "prompts").mkdir()
    (tmp_path / "prompts" / "soc_system_prompt.txt").write_text(
        "synthetic safe prompt", encoding="utf-8"
    )
    monkeypatch.setattr(run_service_bus_worker, "ROOT_DIR", tmp_path)


def test_live_service_bus_requires_feature_flag(capsys) -> None:
    values = live_environment()
    values.pop("SOC_AI_ENABLE_LIVE_SERVICE_BUS")
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"], environ=values
    ) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] LIVE_SERVICE_BUS_NOT_AUTHORIZED"


def test_live_service_bus_requires_once(capsys) -> None:
    assert run_service_bus_worker.main(
        ["--dry-run", "--live-service-bus"], environ=live_environment()
    ) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] ONCE_REQUIRED"


def test_live_and_test_modes_are_incompatible(capsys) -> None:
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus", "--test-mode"],
        environ=live_environment(),
    ) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] INCOMPATIBLE_EXECUTION_MODES"


def test_live_service_bus_requires_azure_cli_auth(capsys) -> None:
    values = live_environment()
    values["SOC_AI_SERVICE_BUS_AUTH"] = "managed-identity"
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"], environ=values
    ) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] LIVE_SERVICE_BUS_AUTH_INVALID"


def test_dry_run_cannot_be_combined_with_publish_comment(capsys) -> None:
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus", "--publish-comment"],
        environ=live_environment(),
    ) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] INCOMPATIBLE_WRITEBACK_MODE"


def test_publish_comment_requires_matching_environment_authorization(capsys) -> None:
    assert run_service_bus_worker.main(
        ["--once", "--live-service-bus", "--publish-comment"],
        environ=live_environment(),
    ) == 2
    assert capsys.readouterr().out.strip() == (
        "[FAIL] SENTINEL_WRITEBACK_NOT_AUTHORIZED"
    )


def test_continuous_publish_requires_matching_environment_authorization(capsys) -> None:
    assert run_service_bus_worker.main(
        ["--continuous", "--live-service-bus", "--publish-comment"],
        environ=live_environment(),
    ) == 2
    assert capsys.readouterr().out.strip().endswith(
        "[FAIL] SENTINEL_WRITEBACK_NOT_AUTHORIZED"
    )


def test_publish_comment_requires_live_service_bus_flag(capsys) -> None:
    values = live_environment() | {
        "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
        "SOC_AI_SENTINEL_WRITEBACK_MODE": "publish",
    }
    assert run_service_bus_worker.main(
        ["--once", "--publish-comment"], environ=values
    ) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] LIVE_SERVICE_BUS_REQUIRED"


def test_publish_environment_without_cli_flag_fails_closed(capsys) -> None:
    values = live_environment() | {
        "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
        "SOC_AI_SENTINEL_WRITEBACK_MODE": "publish",
    }
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"], environ=values
    ) == 2
    assert capsys.readouterr().out.strip() == (
        "[FAIL] SENTINEL_WRITEBACK_NOT_AUTHORIZED"
    )


def test_explicit_publish_mode_composes_authorized_writeback_with_mocks(
    tmp_path, monkeypatch
) -> None:
    prepare_root(tmp_path, monkeypatch)
    modes = []
    processed = []

    class FakePublishingRunner:
        def __init__(self, **kwargs):
            modes.append(kwargs["writeback_config"].mode)

        def __call__(self, message):
            return TriageExecutionResult(
                ready=True,
                all_security_gates_passed=True,
                reason_code="COMMENT_PUBLISHED",
                analysis_hash="b" * 64,
                comment_hash="c" * 64,
                writeback_mode="publish",
                writeback_attempted=True,
                sentinel_comment_published=True,
                comment_verification_passed=True,
                publication_reason_code="COMMENT_PUBLISHED",
            )

    def receive(**kwargs):
        fixture = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
        processed.append(kwargs["processor"](fixture.read_bytes()))
        return SimpleNamespace(settlement_succeeded=True)

    values = live_environment() | {
        "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
        "SOC_AI_SENTINEL_WRITEBACK_MODE": "publish",
    }
    monkeypatch.setattr(run_service_bus_worker, "LiveTriageRunner", FakePublishingRunner)
    monkeypatch.setattr(run_service_bus_worker, "receive_and_process_once", receive)
    assert run_service_bus_worker.main(
        ["--once", "--live-service-bus", "--publish-comment"], environ=values
    ) == 0
    assert modes == ["publish"]
    assert processed[0].reason_code == "COMMENT_PUBLISHED"
    assert processed[0].sentinel_comment_published is True
    assert processed[0].actions_executed_by_ai == "none"


def test_empty_live_queue_is_ready_and_creates_no_processing_receipt(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    prepare_root(tmp_path, monkeypatch)
    monkeypatch.setattr(run_service_bus_worker, "LiveTriageRunner", lambda **kwargs: object())
    calls = []

    def empty_receive(**kwargs):
        calls.append(kwargs)
        return None

    monkeypatch.setattr(run_service_bus_worker, "receive_and_process_once", empty_receive)
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"],
        environ=live_environment(),
    ) == 0
    output = capsys.readouterr().out
    assert "[INFO] IDEMPOTENCY_STORE_SOURCE=default" in output
    assert "[INFO] IDEMPOTENCY_DATABASE_EXISTS_AT_START=false" in output
    assert "[INFO] WORKER_RECEIPT_DIRECTORY_SOURCE=default" in output
    assert output.rstrip().endswith("[READY] NO_MESSAGE_AVAILABLE")
    assert len(calls) == 1
    assert not list((tmp_path / ".runtime").rglob("*receipt*.json"))


def test_real_dependency_composition_processes_one_message_with_no_publication(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    prepare_root(tmp_path, monkeypatch)
    constructed = []
    raw_secret = "raw-queue-body-must-not-log"

    class FakeLiveRunner:
        def __init__(self, **kwargs):
            constructed.append(kwargs)

        def __call__(self, message):
            return TriageExecutionResult(
                ready=True,
                all_security_gates_passed=True,
                reason_code="PASSED",
                analysis_hash="b" * 64,
                comment_hash="c" * 64,
            )

    received = []

    def receive(**kwargs):
        fixture = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
        processing = kwargs["processor"](fixture.read_bytes())
        received.append(processing)
        return SimpleNamespace(settlement_succeeded=True)

    monkeypatch.setattr(run_service_bus_worker, "LiveTriageRunner", FakeLiveRunner)
    monkeypatch.setattr(run_service_bus_worker, "receive_and_process_once", receive)
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"],
        environ=live_environment(),
    ) == 0
    assert len(constructed) == 1
    assert len(received) == 1
    assert received[0].processing_state is ProcessingState.SUCCEEDED
    assert received[0].sentinel_comment_published is False
    assert received[0].actions_executed_by_ai == "none"
    output = capsys.readouterr().out
    assert raw_secret not in output
    assert "advisory" not in output.casefold()


def test_dry_run_mode_never_publishes_when_writeback_is_enabled(
    tmp_path: Path, monkeypatch
) -> None:
    prepare_root(tmp_path, monkeypatch)
    observed = []

    class FakeDryRunRunner:
        def __init__(self, **kwargs):
            observed.append(kwargs["writeback_config"])

        def __call__(self, message):
            return TriageExecutionResult(
                ready=True,
                all_security_gates_passed=True,
                reason_code="PASSED",
                analysis_hash="b" * 64,
                comment_hash="c" * 64,
                writeback_mode="dry-run",
                writeback_attempted=False,
                sentinel_comment_published=False,
            )

    processed = []

    def receive(**kwargs):
        fixture = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
        processed.append(kwargs["processor"](fixture.read_bytes()))
        return SimpleNamespace(settlement_succeeded=True)

    values = live_environment() | {
        "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
        "SOC_AI_SENTINEL_WRITEBACK_MODE": "dry-run",
    }
    monkeypatch.setattr(run_service_bus_worker, "LiveTriageRunner", FakeDryRunRunner)
    monkeypatch.setattr(run_service_bus_worker, "receive_and_process_once", receive)

    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"], environ=values
    ) == 0
    assert len(observed) == 1
    assert observed[0].mode == "dry-run"
    assert processed[0].writeback_attempted is False
    assert processed[0].sentinel_comment_published is False
    assert processed[0].actions_executed_by_ai == "none"


def test_continuous_dry_run_preflights_once_and_reuses_dependencies(
    tmp_path: Path, monkeypatch
) -> None:
    prepare_root(tmp_path, monkeypatch)
    credentials = []
    ollama_checks = []
    build_calls = []
    receive_calls = []
    delays = []

    class Credential:
        def __init__(self):
            self.closed = False
            self.scope_calls = []

        def get_token(self, *scopes):
            self.scope_calls.append(scopes)
            return object()

        def close(self):
            self.closed = True

    def credential_factory(mode):
        credential = Credential()
        credentials.append((mode, credential))
        return credential

    def ollama_check(**kwargs):
        ollama_checks.append(kwargs)
        return object()

    def build_processor(**kwargs):
        build_calls.append(kwargs)
        return object()

    def receive(**kwargs):
        receive_calls.append(kwargs)
        return None

    values = live_environment() | {
        "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
        "SOC_AI_SENTINEL_WRITEBACK_MODE": "dry-run",
        "SOC_AI_IDEMPOTENCY_DB_PATH": (
            ".runtime/worker/automation/idempotency.sqlite3"
        ),
        "SOC_AI_WORKER_RECEIPT_DIRECTORY": ".runtime/worker/automation/receipts",
        "SOC_AI_WORKER_POLL_SECONDS": "7",
    }
    monkeypatch.setattr(run_service_bus_worker, "_build_message_processor", build_processor)

    arguments = run_service_bus_worker.parse_arguments(
        ["--continuous", "--dry-run", "--live-service-bus"]
    )
    assert run_service_bus_worker.run_production_mode(
        arguments,
        values,
        receive_cycle_factory=receive,
        sleep=delays.append,
        max_cycles=2,
        credential_factory=credential_factory,
        ollama_check_factory=ollama_check,
    ) == 0

    assert len(credentials) == 1
    assert credentials[0][0] == "azure-cli"
    assert credentials[0][1].closed is True
    assert credentials[0][1].scope_calls == [
        ("https://management.azure.com/.default",),
        ("https://servicebus.azure.net/.default",),
    ]
    assert len(ollama_checks) == 1
    assert ollama_checks[0]["minimal_embedding"] is True
    assert len(build_calls) == 1
    assert build_calls[0]["writeback_config"].mode == "dry-run"
    assert len(receive_calls) == 2
    assert receive_calls[0]["processor"] is receive_calls[1]["processor"]
    assert receive_calls[0]["config"].max_wait_seconds == 7
    assert delays == [5, 5]


def test_continuous_publication_cli_composes_only_when_fully_authorized(
    tmp_path: Path, monkeypatch
) -> None:
    prepare_root(tmp_path, monkeypatch)
    modes = []
    monkeypatch.setattr(
        run_service_bus_worker,
        "_preflight_azure_authentication",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "_preflight_ollama",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "_build_message_processor",
        lambda **kwargs: modes.append(kwargs["writeback_config"].mode) or object(),
    )
    monkeypatch.setattr(
        run_service_bus_worker,
        "run_continuous_worker",
        lambda *args, **kwargs: 0,
    )
    values = live_environment() | {
        "SOC_AI_ENABLE_SENTINEL_WRITEBACK": "true",
        "SOC_AI_SENTINEL_WRITEBACK_MODE": "publish",
        "SOC_AI_IDEMPOTENCY_DB_PATH": (
            ".runtime/worker/automation/idempotency.sqlite3"
        ),
        "SOC_AI_WORKER_RECEIPT_DIRECTORY": ".runtime/worker/automation/receipts",
    }

    assert run_service_bus_worker.main(
        ["--continuous", "--live-service-bus", "--publish-comment"],
        environ=values,
    ) == 0
    assert modes == ["publish"]


def test_live_dryrun_default_and_future_production_idempotency_paths_are_separate() -> None:
    source = {}
    normal = run_service_bus_worker._worker_environment(source, live_service_bus=False)
    live = run_service_bus_worker._worker_environment(source, live_service_bus=True)
    assert "SOC_AI_IDEMPOTENCY_DB_PATH" not in normal
    assert live["SOC_AI_IDEMPOTENCY_DB_PATH"] == (
        ".runtime/worker/live-dryrun/idempotency.sqlite3"
    )
    assert live["SOC_AI_WORKER_RECEIPT_DIRECTORY"] == (
        ".runtime/worker/live-dryrun/receipts"
    )


def test_environment_idempotency_path_overrides_live_default() -> None:
    source = {
        "SOC_AI_IDEMPOTENCY_DB_PATH": ".runtime/selected/fresh.sqlite3",
        "SOC_AI_LIVE_DRYRUN_IDEMPOTENCY_DB_PATH": ".runtime/old/idempotency.sqlite3",
        "SOC_AI_WORKER_RECEIPT_DIRECTORY": ".runtime/selected/receipts",
    }
    selected = run_service_bus_worker._worker_environment(
        source, live_service_bus=True
    )
    assert selected["SOC_AI_IDEMPOTENCY_DB_PATH"] == ".runtime/selected/fresh.sqlite3"
    assert selected["SOC_AI_WORKER_RECEIPT_DIRECTORY"] == (
        ".runtime/selected/receipts"
    )


def test_live_worker_receipt_is_written_to_correlation_directory(
    tmp_path: Path, monkeypatch
) -> None:
    prepare_root(tmp_path, monkeypatch)
    captured = {}

    class FakeLiveRunner:
        def __init__(self, **kwargs):
            pass

        def __call__(self, message):
            return TriageExecutionResult(
                ready=True,
                all_security_gates_passed=True,
                reason_code="PASSED",
                analysis_hash="b" * 64,
                comment_hash="c" * 64,
            )

    def receive(**kwargs):
        fixture = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
        captured["result"] = kwargs["processor"](fixture.read_bytes())
        return SimpleNamespace(settlement_succeeded=True)

    monkeypatch.setattr(run_service_bus_worker, "LiveTriageRunner", FakeLiveRunner)
    monkeypatch.setattr(run_service_bus_worker, "receive_and_process_once", receive)
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"],
        environ=live_environment(),
    ) == 0
    result = captured["result"]
    receipt_path = (
        tmp_path
        / ".runtime"
        / "worker"
        / "live-dryrun"
        / "receipts"
        / str(result.correlation_id)
        / "worker_receipt.json"
    )
    payload = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert payload["incident_number"] == result.incident_number
    assert payload["processing_state"] == "SUCCEEDED"
    assert payload["reason_code"] == "PASSED"
    assert payload["attempt_number"] == 1
    assert payload["analysis_hash"] == "b" * 64
    assert payload["comment_hash"] == "c" * 64
    assert payload["sentinel_comment_published"] is False
    assert payload["actions_executed_by_ai"] == "none"


def test_environment_selected_databases_have_independent_message_idempotency(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    prepare_root(tmp_path, monkeypatch)
    results = []

    class FakeLiveRunner:
        calls = 0

        def __init__(self, **kwargs):
            pass

        def __call__(self, message):
            self.__class__.calls += 1
            return TriageExecutionResult(
                ready=True,
                all_security_gates_passed=True,
                reason_code="PASSED",
                analysis_hash="b" * 64,
                comment_hash="c" * 64,
            )

    def receive(**kwargs):
        fixture = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
        result = kwargs["processor"](fixture.read_bytes())
        results.append(result)
        return SimpleNamespace(settlement_succeeded=True)

    monkeypatch.setattr(run_service_bus_worker, "LiveTriageRunner", FakeLiveRunner)
    monkeypatch.setattr(run_service_bus_worker, "receive_and_process_once", receive)
    first_environment = live_environment() | {
        "SOC_AI_IDEMPOTENCY_DB_PATH": ".runtime/selected/first.sqlite3",
        "SOC_AI_WORKER_RECEIPT_DIRECTORY": ".runtime/selected/first-receipts",
    }
    second_environment = live_environment() | {
        "SOC_AI_IDEMPOTENCY_DB_PATH": ".runtime/selected/second.sqlite3",
        "SOC_AI_WORKER_RECEIPT_DIRECTORY": ".runtime/selected/second-receipts",
    }

    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"],
        environ=first_environment,
    ) == 0
    assert results[-1].reason_code == "PASSED"
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"],
        environ=first_environment,
    ) == 0
    assert results[-1].reason_code == "ALREADY_PROCESSED"
    assert run_service_bus_worker.main(
        ["--dry-run", "--once", "--live-service-bus"],
        environ=second_environment,
    ) == 0
    assert results[-1].reason_code == "PASSED"
    assert FakeLiveRunner.calls == 2
    assert all(result.sentinel_comment_published is False for result in results)
    assert (tmp_path / ".runtime" / "selected" / "first.sqlite3").exists()
    assert (tmp_path / ".runtime" / "selected" / "second.sqlite3").exists()
    correlation = str(results[0].correlation_id)
    assert (
        tmp_path
        / ".runtime"
        / "selected"
        / "first-receipts"
        / correlation
        / "worker_receipt.json"
    ).exists()
    assert not (
        tmp_path / ".runtime" / "worker" / "live-dryrun" / "idempotency.sqlite3"
    ).exists()
    output = capsys.readouterr().out
    assert output.count("[INFO] IDEMPOTENCY_STORE_SOURCE=environment") == 3
    assert "[INFO] IDEMPOTENCY_DATABASE_EXISTS_AT_START=false" in output
    assert "[INFO] IDEMPOTENCY_DATABASE_EXISTS_AT_START=true" in output
    assert output.count("[INFO] WORKER_RECEIPT_DIRECTORY_SOURCE=environment") == 3
    fingerprints = [
        line.rsplit("=", 1)[-1]
        for line in output.splitlines()
        if "IDEMPOTENCY_DATABASE_FINGERPRINT=" in line
    ]
    assert len(fingerprints) == 3
    assert all(len(value) == 12 and value == value.lower() for value in fingerprints)
    assert fingerprints[0] == fingerprints[1]
    assert fingerprints[0] != fingerprints[2]
    assert ".runtime/selected" not in output
    assert "synthetic.servicebus.windows.net" not in output
