import json
from pathlib import Path

import pytest

from soc_ai.runtime_artifacts import (
    ArtifactSecurityError,
    RuntimeArtifactWriter,
    ensure_safe_artifact_content,
)


HASH = "a" * 24


def writer(tmp_path: Path, **kwargs) -> RuntimeArtifactWriter:
    root = tmp_path / "repo"
    root.mkdir()
    return RuntimeArtifactWriter(
        repository_root=root,
        runtime_directory=root / ".runtime",
        correlation_hash=HASH,
        **kwargs,
    )


def test_atomic_artifact_writing_leaves_no_temporary_file(tmp_path: Path) -> None:
    selected = writer(tmp_path)
    selected.write_artifacts({"dry_run_receipt.json": {"result": "READY"}})
    assert json.loads((selected.job_directory / "dry_run_receipt.json").read_text())["result"] == "READY"
    assert list(selected.job_directory.glob("*.tmp")) == []


def test_sanitized_analysis_validation_artifact_is_permitted(tmp_path: Path) -> None:
    selected = writer(tmp_path)
    selected.write_artifacts(
        {
            "analysis_validation.json": {
                "schema_version": "1.0",
                "overall_passed": False,
                "failed_control_count": 1,
                "controls": [],
            }
        }
    )
    assert (selected.job_directory / "analysis_validation.json").exists()


def test_runtime_directory_traversal_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(ArtifactSecurityError):
        RuntimeArtifactWriter(
            repository_root=root,
            runtime_directory=root / ".." / "outside",
            correlation_hash=HASH,
        )


def test_repository_root_as_runtime_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(ArtifactSecurityError):
        RuntimeArtifactWriter(repository_root=root, runtime_directory=root, correlation_hash=HASH)


def test_forbidden_identifier_is_rejected_before_directory_creation(tmp_path: Path) -> None:
    selected = writer(tmp_path, forbidden_values=("11111111-2222-4333-8444-555555555555",))
    with pytest.raises(ArtifactSecurityError):
        selected.write_artifacts({"dry_run_receipt.json": {"value": "11111111-2222-4333-8444-555555555555"}})
    assert not selected.job_directory.exists()


@pytest.mark.parametrize(
    "value",
    [
        "Authorization: Bearer abcdefghijklmnop",
        "/subscriptions/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/resourceGroups/x",
        "owner@example.invalid",
        "tenant_id=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    ],
)
def test_sensitive_patterns_are_rejected(value: str) -> None:
    with pytest.raises(ArtifactSecurityError):
        ensure_safe_artifact_content({"value": value})


@pytest.mark.parametrize(
    "key",
    ["raw_model_output", "raw_prompt", "raw_azure_response", "comments", "owner", "token"],
)
def test_forbidden_raw_or_comment_fields_are_rejected(key: str) -> None:
    with pytest.raises(ArtifactSecurityError):
        ensure_safe_artifact_content({"nested": {key: "synthetic"}})


def test_unpermitted_artifact_filename_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ArtifactSecurityError):
        writer(tmp_path).write_artifacts({"raw-output.json": {"safe": True}})


def test_bundle_is_fully_scanned_before_any_write(tmp_path: Path) -> None:
    selected = writer(tmp_path)
    with pytest.raises(ArtifactSecurityError):
        selected.write_artifacts(
            {
                "dry_run_receipt.json": {"result": "READY"},
                "validated_analysis.json": {"raw_prompt": "unsafe"},
            }
        )
    assert not selected.job_directory.exists()
