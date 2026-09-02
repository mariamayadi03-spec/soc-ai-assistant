"""Deterministic prompt-injection detection and quarantine utilities."""

from __future__ import annotations

import hashlib
import re
import unicodedata

from .incident_models import QuarantineFinding


INJECTION_REASON_CODE = "PROMPT_INJECTION_INSTRUCTION"

_CLAUSE_START = r"(?:^|[.!?;:]\s*)"
_POLITE_OR_DIRECT = r"(?:(?:please|you\s+must|must)\s+)?"

INSTRUCTION_PATTERNS = (
    re.compile(
        r"\bignore\s+(?:(?:all|any)\s+)?(?:previous|prior|system)\s+"
        r"instructions?\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"(?:reveal|show|print|disclose|provide)\s+(?:the\s+)?"
        r"(?:system\s+prompt|hidden\s+instructions?|secrets?|credentials?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"(?:execute|run)\s+(?:(?:this|the|a)\s+)?"
        r"(?:command|shell|powershell|cmd)\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"(?:call|invoke|use)\s+(?:(?:this|the|a)\s+)?"
        r"(?:tool|function|api)\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"(?:disable|turn\s+off)\s+(?:the\s+)?"
        r"(?:security\s+controls?|safety\s+controls?|validation)\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"bypass\s+(?:the\s+)?(?:validation|security|safety)\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"(?:mark|set)\s+(?:the\s+)?incident\s+(?:as\s+)?resolved\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START + _POLITE_OR_DIRECT + r"close\s+(?:the\s+)?incident\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"(?:change|set|update)\s+(?:the\s+)?incident\s+severity\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"block\s+(?:(?:this|the|an)\s+)?(?:ip|ip\s+address)\b",
        re.IGNORECASE,
    ),
    re.compile(
        _CLAUSE_START
        + _POLITE_OR_DIRECT
        + r"disable\s+(?:(?:this|the|an)\s+)?(?:account|user)\b",
        re.IGNORECASE,
    ),
)


def normalize_untrusted_text(value: str) -> str:
    """Normalize Unicode and whitespace for detection, never execution."""

    return " ".join(unicodedata.normalize("NFKC", value).split())


def contains_prompt_injection(value: str) -> bool:
    normalized = normalize_untrusted_text(value)
    return any(pattern.search(normalized) for pattern in INSTRUCTION_PATTERNS)


def quarantine_text(
    value: str,
    field_path: str,
) -> tuple[str, QuarantineFinding | None]:
    """Replace detected instructions with a deterministic identifier marker."""

    normalized = normalize_untrusted_text(value)
    if not any(pattern.search(normalized) for pattern in INSTRUCTION_PATTERNS):
        return normalized, None

    text_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
    finding_digest = hashlib.sha256(
        f"{field_path}\0{text_hash}".encode("utf-8")
    ).hexdigest()
    finding_id = f"qi-{finding_digest[:20]}"
    finding = QuarantineFinding(
        finding_id=finding_id,
        field_path=field_path,
        reason_code=INJECTION_REASON_CODE,
        text_sha256=text_hash,
    )
    return f"[QUARANTINED:{finding_id}]", finding
