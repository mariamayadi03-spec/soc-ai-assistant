"""Core contracts and configuration for automated SOC AI triage."""

from .models import DispatchMessage, calculate_idempotency_key
from .incident_models import RuntimeIncident, SanitizedAIIncident
from .sanitizer import SanitizationResult, sanitize_runtime_incident
from .sentinel_adapter import retrieve_authorized_runtime_incident
from .sentinel_client import SentinelReadClient
from .sentinel_types import AuthorizedIncidentResult

__all__ = [
    "DispatchMessage",
    "RuntimeIncident",
    "SanitizationResult",
    "SanitizedAIIncident",
    "SentinelReadClient",
    "AuthorizedIncidentResult",
    "calculate_idempotency_key",
    "sanitize_runtime_incident",
    "retrieve_authorized_runtime_incident",
]
