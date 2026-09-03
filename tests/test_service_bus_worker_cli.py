from pathlib import Path

import run_service_bus_worker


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
