"""Secret redaction, by field name and by recognisable pattern.

Replacements look like ``[REDACTED:<kind>:<fingerprint>]``. The fingerprint is a keyed HMAC, so the
same secret can be recognised in two events, but cannot be guessed offline. Without a key (as in
the SDK, which has none) it is left out.

Patterns cannot find a secret that has no recognisable form. See the known limitations.
"""

import hashlib
import hmac
import re
from collections.abc import Callable, Iterable
from typing import Any

from .canonical import canonical

_SECRET_NAMES = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "authorization",
    "cookie",
    "credential",
    "credentials",
)

# Validated by the contract to hold only identifiers or fixed values, so never secret.
_STRUCTURAL_FIELDS = frozenset({"event_type", "input_event_ids", "before_hash", "after_hash"})

_ALREADY_REDACTED = re.compile(r"\[REDACTED:[a-z_]{1,20}(?::[0-9a-f]{12})?\]")


def _luhn(text: str) -> bool:
    digits = [int(c) for c in text if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


# Kind names must not look like an assignment ("..._token:"), or redacting twice would match them.
# Every repetition is bounded or cannot backtrack across itself: the text is attacker-controlled.
_PATTERNS: tuple[tuple[str, re.Pattern[str], Callable[[str], bool] | None], ...] = (
    (
        "pem",
        re.compile(
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        None,
    ),
    ("jwt", re.compile(r"\beyJ[\w-]{10,8192}\.[\w-]{10,16384}\.[\w-]{10,2048}"), None),
    ("agent_soc_key", re.compile(r"\basoc_[a-z0-9]{12}_[\w-]{43}"), None),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), None),
    ("github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_\w{22,255})"), None),
    ("provider_key", re.compile(r"\b(?:sk|pk|rk)[-_][\w-]{16,255}"), None),
    ("google_key", re.compile(r"\bAIza[\w-]{35}"), None),
    ("slack", re.compile(r"\bxox[a-z]-[\w-]{10,255}"), None),
    ("url_credentials", re.compile(r"(?<=://)[^\s/:@]{0,255}:[^\s/@]{1,255}(?=@)"), None),
    ("bearer", re.compile(r"(?i)\b(?:bearer|basic) [\w.~+/=-]{16,4096}"), None),
    (
        "assignment",
        re.compile(
            r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"
            r"[\"']?[ \t]{0,4}[=:][ \t]{0,4}(?!\[REDACTED:)"
            r"(?:\"[^\"\n]{1,512}\"|'[^'\n]{1,512}'|[^\s\"',;&]{4,512})"
        ),
        None,
    ),
    ("card", re.compile(r"(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w-])"), _luhn),
)


class Redactor:
    def __init__(self, key: bytes | None = None, extra_names: Iterable[str] = ()) -> None:
        self._key = key
        self._names = tuple(_SECRET_NAMES) + tuple(self._normalise(n) for n in extra_names)

    @staticmethod
    def _normalise(name: str) -> str:
        return "".join(c for c in name.lower() if c.isalnum())

    def _is_secret_name(self, name: str) -> bool:
        return self._normalise(name).endswith(self._names)

    def _mark(self, kind: str, secret: bytes) -> str:
        if self._key is None:
            return f"[REDACTED:{kind}]"
        fingerprint = hmac.new(self._key, secret, hashlib.sha256).hexdigest()[:12]
        return f"[REDACTED:{kind}:{fingerprint}]"

    def text(self, value: str) -> tuple[str, int]:
        count = 0
        for kind, pattern, accept in _PATTERNS:

            def replace(match: re.Match[str], kind: str = kind, accept: Callable[[str], bool] | None = accept) -> str:
                nonlocal count
                found = match.group(0)
                if accept is not None and not accept(found):
                    return found
                count += 1
                return self._mark(kind, found.encode("utf-8", "surrogatepass"))

            value = pattern.sub(replace, value)
        return value, count

    def value(self, value: Any) -> tuple[Any, int]:
        """Redact any JSON value. Returns the new value and the number of replacements."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            items = [self.value(item) for item in value]
            return [item for item, _ in items], sum(n for _, n in items)
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            total = 0
            for name, item in value.items():
                if name in _STRUCTURAL_FIELDS:
                    out[name] = item
                    continue
                safe_name, in_name = self.text(name)
                if self._is_secret_name(name) and not self._harmless(item):
                    out[safe_name], count = self._mark("field", canonical({"v": item})), 1
                else:
                    out[safe_name], count = self.value(item)
                total += in_name + count
            return out, total
        return value, 0

    @staticmethod
    def _harmless(item: Any) -> bool:
        if item is None or isinstance(item, bool) or item in ("", [], {}):
            return True
        return isinstance(item, str) and _ALREADY_REDACTED.fullmatch(item) is not None
