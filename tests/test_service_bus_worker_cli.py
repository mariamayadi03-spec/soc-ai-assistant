import json
from pathlib import Path
from types import SimpleNamespace

import run_service_bus_worker
from soc_ai.message_processor import ProcessingState, TriageExecutionResult


def environment(monkeypatch) -> None:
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
    assert run_service_bus_worker.main(["--dry-run", "--check-config"]) == 0
    assert capsys.readouterr().out.strip() == "[PASS] SERVICE_BUS_CONFIGURATION_VALID"


def test_test_mode_uses_only_offline_fakes(tmp_path: Path, monkeypatch, capsys) -> None:
    environment(monkeypatch)
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    fixture_directory = tmp_path / "tests" / "fixtures"
    fixture_directory.mkdir(parents=True)
    source = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"
    (fixture_directory / source.name).write_bytes(source.read_bytes())
    monkeypatch.setattr(run_service_bus_worker, "ROOT_DIR", tmp_path)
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
    text = receipt.read_text(encoding="utf-8")
    assert '"settlement_succeeded": true' in text
    assert '"sentinel_comment_published": false' in text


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
