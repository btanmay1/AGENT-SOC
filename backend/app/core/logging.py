"""JSON logs. Event content, request bodies and exception messages are never logged."""

import json
import logging
import sys
import traceback
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id: ContextVar[str | None] = ContextVar("request_id", default=None)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        if current := request_id.get():
            out["request_id"] = current
        out.update(getattr(record, "fields", {}))
        if record.exc_info and record.exc_info[1]:
            out["error"] = describe(record.exc_info[1])
        return json.dumps(out, default=str)


def describe(error: BaseException) -> dict[str, Any]:
    """Type, SQLSTATE and stack, but not the message: database errors quote row values."""
    frames = traceback.extract_tb(error.__traceback__)[-8:]
    out: dict[str, Any] = {
        "type": type(error).__name__,
        "stack": [f"{f.filename}:{f.lineno} {f.name}" for f in frames],
    }
    if state := getattr(getattr(error, "orig", error), "sqlstate", None):
        out["sqlstate"] = state
    return out


def configure(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = name != "uvicorn.access"  # access lines include query strings
