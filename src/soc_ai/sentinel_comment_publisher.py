"""Validated, duplicate-protected Microsoft Sentinel advisory write-back."""

from __future__ import annotations

import hashlib
import html
import json
import re
import unicodedata
from collections.abc import Mapping
from typing import Any, Literal, Protocol
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel, ConfigDict

from .analysis_validator import CONTROL_IDS
from .config import SentinelWritebackConfig
from .models import DispatchMessage
from .sentinel_client import SentinelReadClient
from .sentinel_types import (
    AuthorizedIncidentResult,
    SentinelAuthenticationError,
    SentinelAuthorizationError,
    SentinelReadError,
)
from .triage_orchestrator import TriageResult


PublicationReason = Literal[
    "COMMENT_PUBLISHED",
    "COMMENT_ALREADY_EXISTS",
    "COMMENT_PUBLICATION_RETRYABLE_FAILURE",
    "COMMENT_PUBLICATION_TERMINAL_FAILURE",
    "COMMENT_VERIFICATION_FAILED",
    "WRITEBACK_DISABLED",
    "WRITEBACK_DRY_RUN",
]


class PublicationResult(BaseModel):
    """Sanitized publication outcome; comment content is intentionally absent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reason_code: PublicationReason
    writeback_mode: Literal["disabled", "dry-run", "publish"]
    writeback_attempted: bool = False
    sentinel_comment_published: bool = False
    comment_duplicate_detected: bool = False
    comment_verification_passed: bool = False
    retryable: bool = False


class SentinelCommentAPI(Protocol):
    def list_incident_comments(self, incident_resource_name: UUID | str) -> dict[str, Any]: ...

    def put_incident_comment(
        self, incident_resource_name: UUID | str, comment_id: UUID | str, message: str
    ) -> dict[str, Any]: ...

    def get_incident_comment(
        self, incident_resource_name: UUID | str, comment_id: UUID | str
    ) -> dict[str, Any]: ...


class SentinelCommentWriteClient(SentinelReadClient):
    """Narrow client exposing only incident-comment list, PUT, and GET operations."""

    def put_incident_comment(
        self, incident_resource_name: UUID | str, comment_id: UUID | str, message: str
    ) -> dict[str, Any]:
        validated_comment_id = self._validate_uuid(comment_id, "COMMENT_ID_INVALID")
        if not isinstance(message, str) or not message or len(message) > 20_000:
            raise ValueError("COMMENT_INVALID")
        body = json.dumps(
            {"properties": {"message": message}}, ensure_ascii=True
        ).encode("utf-8")
        url = self._incident_endpoint_url(
            incident_resource_name, f"/comments/{validated_comment_id}"
        )
        return self._send_json("PUT", url, request_body=body)

    def get_incident_comment(
        self, incident_resource_name: UUID | str, comment_id: UUID | str
    ) -> dict[str, Any]:
        validated_comment_id = self._validate_uuid(comment_id, "COMMENT_ID_INVALID")
        return self._send_json(
            "GET",
            self._incident_endpoint_url(
                incident_resource_name, f"/comments/{validated_comment_id}"
            ),
        )


def normalize_comment_content(value: str) -> str:
    """Normalize only presentation differences for duplicate verification."""

    comment = html.unescape(str(value))
    comment = comment.replace("\\r", " ").replace("\\n", " ").replace("\\t", " ")
    comment = re.sub(r"<br\s*/?>", " ", comment, flags=re.IGNORECASE)
    comment = re.sub(
        r"</?(p|div|li|ul|ol|h[1-6])\b[^>]*>", " ", comment, flags=re.IGNORECASE
    )
    comment = re.sub(r"<[^>]+>", " ", comment)
    comment = unicodedata.normalize("NFKC", comment)
    comment = "".join(
        character
        for character in comment
        if unicodedata.category(character) not in {"Cc", "Cf"}
    )
    return " ".join(comment.casefold().split())


def _normalized_hash(value: str) -> str:
    return hashlib.sha256(normalize_comment_content(value).encode("utf-8")).hexdigest()


def derive_publication_key(
    marker: str,
    incident_resource_name: UUID | str,
    dispatch_idempotency_key: str,
) -> str:
    """Derive the stable identity of one versioned advisory publication."""

    incident_name = str(UUID(str(incident_resource_name)))
    if not re.fullmatch(r"[0-9a-f]{64}", dispatch_idempotency_key):
        raise ValueError("IDEMPOTENCY_KEY_INVALID")
    identity = json.dumps(
        {
            "dispatch_idempotency_key": dispatch_idempotency_key,
            "incident_resource_name": incident_name,
            "marker": marker,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def publication_identity_marker(marker: str, publication_key: str) -> str:
    """Render a machine-readable marker without incident or model content."""

    if not re.fullmatch(r"[0-9a-f]{64}", publication_key):
        raise ValueError("PUBLICATION_KEY_INVALID")
    return f"[SOC-AI-PUBLICATION: {marker}-{publication_key}]"


def _is_legacy_v2_advisory(normalized_comment: str, marker: str) -> bool:
    """Recognize the exact pre-publication-key V2 trace on the scoped incident."""

    if marker.casefold() != "soc-ai-triage-v2":
        return False
    return bool(
        re.search(
            r"\[soc-ai-trace:\s*advisory-v2-[0-9a-f]{16}\]",
            normalized_comment,
        )
    )


def _comment_message(value: Any) -> str | None:
    if not isinstance(value, Mapping):
        return None
    properties = value.get("properties")
    if not isinstance(properties, Mapping):
        return None
    message = properties.get("message")
    return message if isinstance(message, str) else None


def _validated_publication_comment(
    dispatch: DispatchMessage,
    authorized: AuthorizedIncidentResult,
    triage: TriageResult,
    marker: str,
) -> tuple[str, str, str, str]:
    runtime = authorized.runtime_incident
    sanitization = authorized.sanitization_result
    validation = triage.validation_result
    report = validation.validation_report
    if (
        not authorized.authorization.authorized
        or authorized.authorization.matched_rule_name is None
        or runtime is None
        or runtime.incident_resource_name != dispatch.incident_resource_name
        or runtime.incident_number != dispatch.incident_number
        or UUID(authorized.authorization.matched_rule_name)
        not in runtime.analytic_rule_resource_names
        or sanitization is None
        or not sanitization.safe_to_process
        or sanitization.sanitized_incident is None
        or triage.outcome != "ready"
        or not validation.valid_for_advisory
        or validation.analysis_hash is None
        or triage.rendered_comment is None
        or triage.comment_hash is None
        or report is None
        or not report.overall_passed
        or tuple(control.control_id for control in report.controls) != CONTROL_IDS
        or any(not control.passed for control in report.controls)
    ):
        raise ValueError("PUBLICATION_PRECONDITION_FAILED")
    rendered_hash = hashlib.sha256(triage.rendered_comment.encode("utf-8")).hexdigest()
    if rendered_hash != triage.comment_hash:
        raise ValueError("COMMENT_HASH_MISMATCH")
    publication_key = derive_publication_key(
        marker,
        dispatch.incident_resource_name,
        dispatch.idempotency_key,
    )
    trace = (
        f"{publication_identity_marker(marker, publication_key)}\n"
        f"Correlation ID: {dispatch.correlation_id}\n"
        f"Analysis SHA-256: {validation.analysis_hash}\n"
        f"Comment SHA-256: {triage.comment_hash}\n"
    )
    publication_comment = triage.rendered_comment.rstrip() + "\n\n" + trace
    if len(publication_comment) > 20_000:
        raise ValueError("COMMENT_SIZE_REJECTED")
    return (
        publication_comment,
        validation.analysis_hash,
        triage.comment_hash,
        publication_key,
    )


class SentinelCommentPublisher:
    """Apply write-back policy only after authoritative deterministic validation."""

    def __init__(
        self, *, config: SentinelWritebackConfig, client: SentinelCommentAPI | None = None
    ) -> None:
        self._config = config
        self._client = client

    def publish(
        self,
        *,
        dispatch: DispatchMessage,
        authorized: AuthorizedIncidentResult,
        triage: TriageResult,
    ) -> PublicationResult:
        if self._config.mode == "disabled":
            return PublicationResult(
                reason_code="WRITEBACK_DISABLED", writeback_mode="disabled"
            )
        try:
            publication_comment, analysis_hash, comment_hash, publication_key = (
                _validated_publication_comment(
                    dispatch,
                    authorized,
                    triage,
                    self._config.comment_marker,
                )
            )
        except Exception:
            return PublicationResult(
                reason_code="COMMENT_PUBLICATION_TERMINAL_FAILURE",
                writeback_mode=self._config.mode,
            )
        if self._config.mode == "dry-run":
            return PublicationResult(
                reason_code="WRITEBACK_DRY_RUN",
                writeback_mode="dry-run",
                comment_verification_passed=True,
            )
        if self._client is None:
            return PublicationResult(
                reason_code="COMMENT_PUBLICATION_TERMINAL_FAILURE",
                writeback_mode="publish",
            )

        incident_name = dispatch.incident_resource_name
        comment_id = uuid5(NAMESPACE_URL, f"sentinel-advisory:{publication_key}")
        try:
            comments_payload = self._client.list_incident_comments(incident_name)
            comments = comments_payload.get("value", [])
            if not isinstance(comments, list):
                raise ValueError("COMMENTS_INVALID")
            expected_normalized_hash = _normalized_hash(publication_comment)
            expected_identity = normalize_comment_content(
                publication_identity_marker(
                    self._config.comment_marker,
                    publication_key,
                )
            )
            for item in comments:
                existing = _comment_message(item)
                if existing is None:
                    continue
                normalized_existing = normalize_comment_content(existing)
                same_publication = expected_identity in normalized_existing
                legacy_v2 = _is_legacy_v2_advisory(
                    normalized_existing,
                    self._config.comment_marker,
                )
                if same_publication or legacy_v2:
                    return PublicationResult(
                        reason_code="COMMENT_ALREADY_EXISTS",
                        writeback_mode="publish",
                        comment_duplicate_detected=True,
                        comment_verification_passed=True,
                    )
        except SentinelReadError as error:
            return _publication_failure(error, attempted=False)
        except Exception:
            return PublicationResult(
                reason_code="COMMENT_PUBLICATION_TERMINAL_FAILURE",
                writeback_mode="publish",
            )

        try:
            self._client.put_incident_comment(
                incident_name, comment_id, publication_comment
            )
        except SentinelReadError as error:
            return _publication_failure(error, attempted=True)
        except Exception:
            return PublicationResult(
                reason_code="COMMENT_PUBLICATION_TERMINAL_FAILURE",
                writeback_mode="publish",
                writeback_attempted=True,
            )

        try:
            verification = self._client.get_incident_comment(incident_name, comment_id)
            verified_message = _comment_message(verification)
            if (
                verified_message is None
                or _normalized_hash(verified_message) != expected_normalized_hash
            ):
                return PublicationResult(
                    reason_code="COMMENT_VERIFICATION_FAILED",
                    writeback_mode="publish",
                    writeback_attempted=True,
                    retryable=True,
                )
        except Exception:
            return PublicationResult(
                reason_code="COMMENT_VERIFICATION_FAILED",
                writeback_mode="publish",
                writeback_attempted=True,
                retryable=True,
            )
        return PublicationResult(
            reason_code="COMMENT_PUBLISHED",
            writeback_mode="publish",
            writeback_attempted=True,
            sentinel_comment_published=True,
            comment_verification_passed=True,
        )


def _publication_failure(error: SentinelReadError, *, attempted: bool) -> PublicationResult:
    terminal = isinstance(
        error, (SentinelAuthenticationError, SentinelAuthorizationError)
    ) or not error.transient
    return PublicationResult(
        reason_code=(
            "COMMENT_PUBLICATION_TERMINAL_FAILURE"
            if terminal
            else "COMMENT_PUBLICATION_RETRYABLE_FAILURE"
        ),
        writeback_mode="publish",
        writeback_attempted=attempted,
        retryable=not terminal,
    )
