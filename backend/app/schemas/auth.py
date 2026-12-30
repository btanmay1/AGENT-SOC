from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, SecretStr

from .common import Request

Role = Literal["owner", "admin", "analyst", "approver", "viewer"]


class LoginRequest(Request):
    email: str = Field(min_length=3, max_length=320)
    password: SecretStr = Field(max_length=1024)
    organisation: str | None = Field(default=None, max_length=63, description="Slug; needed with several")


class SessionInfo(BaseModel):
    user_id: UUID
    organisation_id: UUID
    role: Role
    expires_at: datetime
    csrf_token: str


class OrganisationSettings(Request):
    """Stored in organisations.settings."""

    payload_capture: Literal["full_redacted", "metadata_only", "none"] = "full_redacted"
    retention_days: int = Field(default=30, ge=1, le=3650)
