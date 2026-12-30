import json
from datetime import datetime
from typing import Any, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, JsonValue, field_validator, model_validator

from .common import Name, Request, Response, SafeStr

RiskProfile = Literal["low", "medium", "high"]


class AgentCreate(Request):
    name: Name
    agent_type: Name
    framework: Name
    owner_user_id: UUID | None = Field(default=None, description="Defaults to the caller")
    risk_profile: RiskProfile = "medium"
    metadata: dict[str, JsonValue] = Field(default_factory=dict)
    is_demo: bool = False

    @field_validator("metadata")
    @classmethod
    def small_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        text = json.dumps(value)
        if len(text) > 8192 or "\\u0000" in text:
            raise ValueError("metadata is limited to 8192 characters, without NUL")
        return value


class AgentUpdate(Request):
    name: Name | None = None
    agent_type: Name | None = None
    framework: Name | None = None
    owner_user_id: UUID | None = None
    risk_profile: RiskProfile | None = None
    status: Literal["active", "suspended", "retired"] | None = None


class AgentOut(Response):
    id: UUID
    name: str
    agent_type: str
    framework: str
    owner_user_id: UUID
    integration_mode: str
    status: str
    risk_profile: str
    metadata: dict[str, Any] = Field(validation_alias="metadata_")
    is_demo: bool
    last_activity_at: datetime | None
    created_at: datetime
    updated_at: datetime


class KeyCreate(Request):
    # gateway:invoke joins this list when the gateway exists (Phase 6).
    scopes: list[Literal["events:write"]] = Field(default=["events:write"], min_length=1, max_length=1)
    expires_at: AwareDatetime | None = None


class KeyOut(Response):
    id: UUID
    prefix: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None


class KeyCreated(KeyOut):
    key: str = Field(description="Shown once and not stored")


class ToolCreate(Request):
    name: Name
    action_class: Literal["read", "write", "delete", "execute", "transmit", "admin"]
    args_schema: dict[str, JsonValue] = Field(default={"type": "object"})
    resource_arg: Name | None = None
    is_sensitive: bool = False
    is_idempotent: bool = False
    timeout_ms: int = Field(default=10_000, ge=1, le=300_000)

    @field_validator("args_schema")
    @classmethod
    def small_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        text = json.dumps(value)
        if len(text) > 32_768 or "\\u0000" in text:
            raise ValueError("args_schema is limited to 32768 characters, without NUL")
        return value


class ToolOut(Response):
    id: UUID
    name: str
    version: int
    action_class: str
    args_schema: dict[str, Any]
    resource_arg: str | None
    is_sensitive: bool
    is_idempotent: bool
    timeout_ms: int
    created_at: datetime


class PermissionCreate(Request):
    tool_id: UUID
    effect: Literal["allow", "deny", "require_approval"]
    resource_pattern: SafeStr = Field(default="**", min_length=1, max_length=1024)
    valid_from: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.valid_from and self.valid_until and self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        return self


class PermissionOut(Response):
    id: UUID
    agent_id: UUID
    tool_id: UUID
    route: str = Field(description="'direct' tools are monitored only: permissions are not enforced")
    effect: str
    resource_pattern: str
    valid_from: datetime
    valid_until: datetime | None
    granted_by: UUID
    revoked_at: datetime | None
