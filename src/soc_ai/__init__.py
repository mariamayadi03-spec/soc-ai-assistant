"""Core contracts and configuration for automated SOC AI triage."""

from .models import DispatchMessage, calculate_idempotency_key

__all__ = ["DispatchMessage", "calculate_idempotency_key"]
