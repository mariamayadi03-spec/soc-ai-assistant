from pathlib import Path

import run_message_processor


FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_dispatch_message.json"


def test_cli_requires_dry_run(capsys) -> None:
    assert run_message_processor.main(["--message-file", str(FIXTURE)]) == 2
    assert capsys.readouterr().out.strip() == "[FAIL] DRY_RUN_REQUIRED"


def test_cli_reset_requires_explicit_test_mode(capsys) -> None:
    result = run_message_processor.main(
        ["--message-file", str(FIXTURE), "--dry-run", "--reset-test-state"]
    )
    assert result == 2
    assert capsys.readouterr().out.strip() == "[FAIL] RESET_REQUIRES_TEST_MODE"


def test_cli_without_wired_triage_dependency_fails_before_local_state(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    result = run_message_processor.main(
        ["--message-file", str(FIXTURE), "--dry-run"]
    )
    assert result == 2
    assert capsys.readouterr().out.strip() == (
        "[FAIL] LIVE_TRIAGE_DEPENDENCY_NOT_CONFIGURED"
    )
    assert not (tmp_path / ".runtime").exists()


def test_cli_test_mode_is_local_and_nonpublishing(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    (tmp_path / ".gitignore").write_text(".runtime/\n", encoding="utf-8")
    monkeypatch.setattr(
        run_message_processor,
        "load_worker_config",
        lambda: type(
            "Config",
            (),
            {
                "idempotency_db_path": tmp_path / ".runtime" / "worker.sqlite3",
                "max_processing_attempts": 3,
            },
        )(),
    )
    result = run_message_processor.main(
        [
            "--message-file",
            str(FIXTURE),
            "--dry-run",
            "--test-mode",
            "--reset-test-state",
        ]
    )
    assert result == 0
    assert capsys.readouterr().out.strip() == "[PASS] SUCCEEDED - PASSED"
    receipt = next((tmp_path / ".runtime").rglob("worker_receipt.json"))
    text = receipt.read_text(encoding="utf-8")
    assert '"sentinel_comment_published": false' in text
    assert '"actions_executed_by_ai": "none"' in text
