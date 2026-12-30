"""Agent SOC telemetry contract."""

from .canonical import CanonicalisationError, canonical, content_hash
from .events import MAX_BATCH_EVENTS, MAX_EVENT_BYTES, MAX_TEXT, SCHEMA_VERSION, ClientEvent, GatewayDecision
from .redaction import Redactor

__all__ = [
    "MAX_BATCH_EVENTS",
    "MAX_EVENT_BYTES",
    "MAX_TEXT",
    "SCHEMA_VERSION",
    "CanonicalisationError",
    "ClientEvent",
    "GatewayDecision",
    "Redactor",
    "canonical",
    "content_hash",
]
