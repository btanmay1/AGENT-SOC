"""Turn whatever an agent passes to a tool into plain JSON values, quickly and without surprises.

Runs in the agent's thread, so it is bounded, and it calls no methods of unknown objects: a
`__repr__` can be slow, have side effects, or print a secret.
"""

import dataclasses
import math
from collections.abc import Mapping, Set
from datetime import date, datetime, time
from decimal import Decimal
from enum import Enum
from pathlib import PurePath
from typing import Any
from uuid import UUID

from pydantic import BaseModel

MAX_STRING = 131_072
MAX_NODES = 10_000
MAX_DEPTH = 20
_MAX_SAFE_INTEGER = 2**53 - 1


class _Budget:
    def __init__(self) -> None:
        self.nodes = MAX_NODES


def text(value: str) -> str:
    # Lone surrogates cannot be sent as UTF-8.
    return value[:MAX_STRING].encode("utf-8", "replace").decode("utf-8")


def snapshot(value: Any, _budget: _Budget | None = None, _depth: int = 0) -> Any:
    budget = _budget or _Budget()
    budget.nodes -= 1
    if budget.nodes < 0 or _depth > MAX_DEPTH:
        return "<omitted: too large>"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, Enum):
        return snapshot(value.value, budget, _depth + 1)
    if isinstance(value, str):
        return text(str(value))
    if isinstance(value, int):
        return int(value) if abs(value) <= _MAX_SAFE_INTEGER else _big(value)
    if isinstance(value, float):
        return float(value) if math.isfinite(value) else str(float(value))
    if isinstance(value, bytes | bytearray | memoryview):
        return f"<{len(value)} bytes>"
    if isinstance(value, datetime | date | time):
        return value.isoformat()
    if isinstance(value, UUID | Decimal | PurePath):
        return text(str(value))
    if isinstance(value, BaseModel):
        value = {name: getattr(value, name) for name in type(value).model_fields}
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = {f.name: getattr(value, f.name, None) for f in dataclasses.fields(value)}
    if isinstance(value, Mapping):
        out = {}
        for key, item in value.items():
            if budget.nodes <= 0:
                out["<omitted>"] = True
                break
            out[_key(key)] = snapshot(item, budget, _depth + 1)
        return out
    if isinstance(value, list | tuple | Set):
        items = []
        for item in value:
            if budget.nodes <= 0:
                items.append("<omitted>")
                break
            items.append(snapshot(item, budget, _depth + 1))
        return items
    return f"<{type(value).__name__}>"


def _big(value: int) -> str:
    # Python refuses to print extremely long integers.
    return str(value) if value.bit_length() < 4096 else f"<integer of {value.bit_length()} bits>"


def _key(key: Any) -> str:
    plain = snapshot(key)
    return plain if isinstance(plain, str) else str(plain)[:200]
