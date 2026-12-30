"""Password hashing, random tokens and agent keys."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

KEY_PREFIX = "asoc"


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, stored: str | None) -> bool:
    """Takes the same time whether or not the account exists."""
    try:
        return _hasher.verify(stored or _DUMMY_HASH, password) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


def token_hash(token: str) -> bytes:
    """For random tokens of 256 bits, where a slow hash adds nothing."""
    return hashlib.sha256(token.encode()).digest()


def csrf_token(session_token: str) -> str:
    """Derived from the session, so it needs no storage and cannot be used with another one."""
    return hmac.new(session_token.encode(), b"csrf", hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class NewAgentKey:
    prefix: str
    secret: str  # shown once

    @property
    def hash(self) -> bytes:
        return token_hash(self.secret)


def new_agent_key() -> NewAgentKey:
    prefix = secrets.token_hex(6)
    return NewAgentKey(prefix, f"{KEY_PREFIX}_{prefix}_{secrets.token_urlsafe(32)}")


def agent_key_prefix(key: str) -> str | None:
    parts = key.split("_", 2)
    if len(parts) != 3 or parts[0] != KEY_PREFIX or len(parts[1]) != 12 or not key.isascii():
        return None
    return parts[1]
