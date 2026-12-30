"""Canonical serialisation. Everything that is hashed goes through here."""

import hashlib
from typing import Any

import rfc8785
from pydantic import BaseModel


class CanonicalisationError(ValueError):
    """The value cannot be represented in RFC 8785, for example an integer beyond 2^53 - 1."""


def canonical(value: BaseModel | dict[str, Any]) -> bytes:
    """RFC 8785 (JCS) bytes."""
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, UnicodeError, RecursionError) as error:
        raise CanonicalisationError(type(error).__name__) from None


def content_hash(value: BaseModel | dict[str, Any]) -> bytes:
    return hashlib.sha256(canonical(value)).digest()
