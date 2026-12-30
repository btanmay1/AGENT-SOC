"""Settings, read from ASOC_* environment variables. Nothing secret has a default."""

import hashlib
import hmac
from uuid import UUID

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ASOC_", extra="ignore")

    database_url: SecretStr
    redis_url: SecretStr
    secret_key: SecretStr = Field(min_length=32)

    cors_origins: list[str] = Field(default_factory=list)
    cookie_secure: bool = True
    log_level: str = "INFO"

    session_hours: int = Field(default=12, ge=1, le=168)
    session_idle_minutes: int = Field(default=120, ge=5, le=1440)

    max_body_bytes: int = Field(default=5 * 1024 * 1024, ge=1024)
    max_pending_events: int = Field(default=50_000, ge=1)
    events_per_minute: int = Field(default=6_000, ge=1)

    sweep_interval_seconds: float = Field(default=10, gt=0)
    sweep_after_seconds: float = Field(default=30, ge=0)
    max_processing_attempts: int = Field(default=5, ge=1)

    def redaction_key(self, org_id: UUID) -> bytes:
        """Per-tenant key for redaction fingerprints, derived so that it is never stored."""
        master = self.secret_key.get_secret_value().encode()
        return hmac.new(master, b"redaction:" + org_id.bytes, hashlib.sha256).digest()
