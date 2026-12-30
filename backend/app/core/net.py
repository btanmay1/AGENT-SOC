"""Destination parsing, shared by ingestion and (from Phase 3) detection."""

from urllib.parse import urlsplit


def host_of(url: object) -> str | None:
    """Lower-case ASCII host, or None. Callers must treat None as an unknown, external host."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or parts.username or parts.password:
            return None
        return (parts.hostname or "").rstrip(".").encode("idna").decode().lower() or None
    except ValueError:  # includes UnicodeError from idna
        return None
