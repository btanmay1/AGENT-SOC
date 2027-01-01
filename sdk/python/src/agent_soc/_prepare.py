"""Redact, shorten and validate one event. Runs in the background thread."""

from typing import Any

from agent_soc_contract import (
    MAX_EVENT_BYTES,
    MAX_TEXT,
    CanonicalisationError,
    ClientEvent,
    Redactor,
    canonical,
)
from pydantic import ValidationError

from ._snapshot import MAX_STRING

_LIMITS = {"task": 2000, "call_id": 200, "tool_name": 200, "resource": 2048, "provider": 100}
_LIMITS |= {"request_model": 200, "response_model": 200}
_TRUNCATED = "_agent_soc_truncated"


class InvalidEventError(Exception):
    """Carries field names only."""


def prepare(raw: dict[str, Any], redactor: Redactor, capture_content: bool) -> bytes:
    """Returns the JSON to send. Redaction comes before shortening: a shortened secret would not match."""
    payload = raw["payload"]
    texts = {name: _text(payload[name], redactor) for name in ("content", "output") if payload.get(name)}
    payload, _ = redactor.value({k: v for k, v in payload.items() if k not in texts})
    payload |= texts
    for name, limit in _LIMITS.items():
        if isinstance(payload.get(name), str):
            payload[name] = payload[name][:limit]
    if source := payload.get("source"):
        source["uri"] = source["uri"][:2048] if source.get("uri") else None
    if error := payload.get("error"):
        payload["error"] = {"type": error["type"][:200], "message": error["message"][:2000]}
    if not capture_content:
        _remove_content(payload)

    for cap in (None, 8192, 1024, 128, 0):
        if cap is not None:
            _shrink(payload, cap)
        try:
            event = ClientEvent.model_validate({**raw, "payload": payload})
            body = canonical(event)
        except ValidationError as error:
            names = {".".join(str(p) for p in e["loc"] if p in ClientEvent.model_fields) for e in error.errors()}
            raise InvalidEventError(", ".join(sorted(names))) from None
        except CanonicalisationError as error:
            raise InvalidEventError(str(error)) from None
        if len(body) <= MAX_EVENT_BYTES:
            return body
    raise InvalidEventError("event is too large")


def _text(part: dict[str, Any], redactor: Redactor) -> dict[str, Any]:
    raw: str = part["value"]
    value, count = redactor.text(raw)
    if len(raw) >= MAX_STRING:
        # The capture was cut, perhaps through a secret, so the end cannot be trusted.
        value = value[:-16_384]
        part = {**part, "truncated": True}
    return {
        "value": value[:MAX_TEXT],
        "truncated": part.get("truncated", False) or len(value) > MAX_TEXT,
        "redactions": count,
    }


def _remove_content(payload: dict[str, Any]) -> None:
    for name in ("content", "output"):
        if payload.get(name):
            payload[name] = {"value": "", "truncated": True, "redactions": payload[name]["redactions"]}
    if "arguments" in payload:
        payload["arguments"] = {}
    if payload.get("error"):
        payload["error"]["message"] = ""


def _shrink(payload: dict[str, Any], cap: int) -> None:
    for name in ("content", "output"):
        if payload.get(name) and len(payload[name]["value"]) > cap:
            payload[name] = {**payload[name], "value": payload[name]["value"][:cap], "truncated": True}
    if "arguments" in payload:
        arguments = _cut(payload["arguments"], cap) if cap else {}
        payload["arguments"] = {**arguments, _TRUNCATED: True}


def _cut(value: Any, cap: int) -> Any:
    if isinstance(value, str):
        return value[:cap]
    if isinstance(value, list):
        return [_cut(v, cap) for v in value]
    if isinstance(value, dict):
        return {k[:200]: _cut(v, cap) for k, v in value.items()}
    return value
