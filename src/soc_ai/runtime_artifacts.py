"""Sanitized, atomic artifact persistence for live AI dry runs."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


PERMITTED_ARTIFACTS = frozenset(
    {
        "sanitized_incident.json",
        "retrieval_manifest.json",
        "validated_analysis.json",
        "advisory_comment_preview.txt",
        "validation_result.json",
        "analysis_validation.json",
        "dry_run_receipt.json",
    }
)

_SENSITIVE_PATTERNS = (
    re.compile(r"/subscriptions/[^\s\"'<>]+", re.IGNORECASE),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    re.compile(r"\b(?:password|secret|token|api[_ -]?key|authorization)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"\b(?:subscription|tenant)[ _-]?id\s*[:=]", re.IGNORECASE),
    re.compile(r"https?://(?:portal\.azure\.com|security\.microsoft\.com)/\S+", re.IGNORECASE),
)
_FORBIDDEN_KEYS = {
    "raw_azure_response",
    "raw_model_output",
    "raw_prompt",
    "prompt",
    "comments",
    "owner",
    "authorization",
    "access_token",
    "token",
    "tenant_id",
    "subscription_id",
    "incident_resource_name",
    "analytic_rule_resource_name",
}


class ArtifactSecurityError(RuntimeError):
    """Raised without echoing rejected content or operational identifiers."""

    def __init__(self, reason_code: str = "ARTIFACT_REDACTION_FAILED") -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def ensure_safe_artifact_content(
    value: Any,
    *,
    forbidden_values: Sequence[str] = (),
) -> None:
    """Recursively reject forbidden fields, identifiers, and secret patterns."""

    def inspect(item: Any) -> None:
        if isinstance(item, Mapping):
            for key, child in item.items():
                if str(key).casefold() in _FORBIDDEN_KEYS:
                    raise ArtifactSecurityError()
                inspect(key)
                inspect(child)
        elif isinstance(item, (list, tuple, set)):
            for child in item:
                inspect(child)

    inspect(value)
    try:
        serialized = (
            value
            if isinstance(value, str)
            else json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        )
    except (TypeError, ValueError):
        raise ArtifactSecurityError() from None
    normalized = serialized.casefold()
    if any(item and item.casefold() in normalized for item in forbidden_values):
        raise ArtifactSecurityError()
    if any(pattern.search(serialized) for pattern in _SENSITIVE_PATTERNS):
        raise ArtifactSecurityError()


class RuntimeArtifactWriter:
    """Write the fixed live-dry-run artifact set beneath one safe job folder."""

    def __init__(
        self,
        *,
        repository_root: Path,
        runtime_directory: Path,
        correlation_hash: str,
        forbidden_values: Sequence[str] = (),
    ) -> None:
        if not re.fullmatch(r"[0-9a-f]{16,64}", correlation_hash):
            raise ArtifactSecurityError()
        try:
            root = repository_root.resolve(strict=True)
            runtime = runtime_directory.resolve()
            relative = runtime.relative_to(root)
        except (OSError, ValueError):
            raise ArtifactSecurityError() from None
        if not relative.parts or any(part in {".git", ".venv"} for part in relative.parts):
            raise ArtifactSecurityError()
        self._job_directory = runtime / "live-ai-dry-run" / correlation_hash
        self._forbidden_values = tuple(forbidden_values)

    @property
    def job_directory(self) -> Path:
        return self._job_directory

    @staticmethod
    def _serialize(name: str, value: Any) -> bytes:
        if name.endswith(".json"):
            return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
        if not isinstance(value, str):
            raise ArtifactSecurityError()
        return (value.rstrip() + "\n").encode("utf-8")

    def write_artifacts(self, artifacts: Mapping[str, Any]) -> None:
        """Validate the complete bundle before performing any filesystem write."""

        if not artifacts or not set(artifacts).issubset(PERMITTED_ARTIFACTS):
            raise ArtifactSecurityError()
        serialized: dict[str, bytes] = {}
        for name, value in artifacts.items():
            ensure_safe_artifact_content(
                value,
                forbidden_values=self._forbidden_values,
            )
            serialized[name] = self._serialize(name, value)

        self._job_directory.mkdir(parents=True, exist_ok=True)
        created_targets: list[Path] = []
        for name, content in serialized.items():
            target = self._job_directory / name
            target_preexisted = target.exists()
            temporary_name: str | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=self._job_directory,
                    prefix=f".{name}.",
                    suffix=".tmp",
                    delete=False,
                ) as handle:
                    temporary_name = handle.name
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary_name, target)
                if not target_preexisted:
                    created_targets.append(target)
            except OSError:
                if temporary_name is not None:
                    try:
                        Path(temporary_name).unlink(missing_ok=True)
                    except OSError:
                        pass
                for created in created_targets:
                    try:
                        created.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise ArtifactSecurityError("ARTIFACT_WRITE_FAILED") from None
