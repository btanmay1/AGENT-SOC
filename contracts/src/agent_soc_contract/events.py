"""The telemetry event contract. Explained in docs/architecture/TELEMETRY_SCHEMA.md."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

SCHEMA_VERSION: Literal["1.0"] = "1.0"
MAX_TEXT = 32_768  # characters in one text field, after redaction
MAX_EVENT_BYTES = 131_072  # canonical size of one event
MAX_BATCH_EVENTS = 500


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Classification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    UNKNOWN = "unknown"  # never treated as public


class Trust(StrEnum):
    TRUSTED = "trusted"  # operator or authenticated user
    UNTRUSTED = "untrusted"  # web pages, inbound documents, third-party tool output
    UNKNOWN = "unknown"  # treated as untrusted by detection


class Source(Strict):
    """Where a piece of content came from."""

    kind: Literal["user", "system", "file", "web", "email", "database", "tool", "agent"]
    uri: str | None = Field(default=None, max_length=2048)
    trust: Trust = Trust.UNKNOWN


class Text(Strict):
    """Redacted text. `truncated` means detection saw only part of the content."""

    value: str = Field(max_length=MAX_TEXT)
    truncated: bool = False
    redactions: int = Field(default=0, ge=0)


class ErrorInfo(Strict):
    type: str = Field(max_length=200)
    message: str = Field(max_length=2000)


class SessionStart(Strict):
    event_type: Literal["session.start"] = "session.start"
    task: str = Field(max_length=2000)
    allowed_tools: list[str] = Field(default_factory=list, max_length=200)


class SessionEnd(Strict):
    event_type: Literal["session.end"] = "session.end"
    status: Literal["ok", "error", "cancelled"]
    error: ErrorInfo | None = None


class UserRequest(Strict):
    event_type: Literal["user.request"] = "user.request"
    content: Text
    source: Source


class ModelInvocation(Strict):
    event_type: Literal["model.invocation"] = "model.invocation"
    provider: str = Field(max_length=100)
    request_model: str = Field(max_length=200)
    response_model: str | None = Field(default=None, max_length=200)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    input_event_ids: list[UUID] = Field(default_factory=list, max_length=500)
    output: Text | None = None
    status: Literal["ok", "error", "timeout"] = "ok"
    error: ErrorInfo | None = None


class ContentRetrieved(Strict):
    event_type: Literal["content.retrieved"] = "content.retrieved"
    source: Source
    content: Text
    data_classification: Classification = Classification.UNKNOWN


class ToolCall(Strict):
    """Emitted before the tool runs."""

    event_type: Literal["tool.call"] = "tool.call"
    call_id: str = Field(max_length=200)
    tool_name: str = Field(max_length=200)
    arguments: dict[str, JsonValue]
    resource: str | None = Field(default=None, max_length=2048)
    data_classification: Classification = Classification.UNKNOWN


class ToolResult(Strict):
    event_type: Literal["tool.result"] = "tool.result"
    call_id: str = Field(max_length=200)
    tool_name: str = Field(max_length=200)
    status: Literal["ok", "error", "timeout", "denied", "cancelled"]
    output: Text | None = None
    source: Source
    resource: str | None = Field(default=None, max_length=2048)
    data_classification: Classification = Classification.UNKNOWN
    error: ErrorInfo | None = None

    @model_validator(mode="after")
    def error_matches_status(self) -> Self:
        if self.status in ("error", "timeout") and self.error is None:
            raise ValueError("a failed tool.result needs an error")
        return self


class AgentConfigChanged(Strict):
    event_type: Literal["agent.config_changed"] = "agent.config_changed"
    changed_keys: list[str] = Field(min_length=1, max_length=100)
    before_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    after_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class GatewayDecision(Strict):
    """Server-side only. Never accepted from a client."""

    event_type: Literal["gateway.decision"] = "gateway.decision"
    call_id: str
    tool_name: str
    decision_id: UUID
    action_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    outcome: Literal["allowed", "blocked", "pending_approval"]
    reason_codes: list[str] = Field(min_length=1)


ClientPayload = Annotated[
    SessionStart
    | SessionEnd
    | UserRequest
    | ModelInvocation
    | ContentRetrieved
    | ToolCall
    | ToolResult
    | AgentConfigChanged,
    Field(discriminator="event_type"),
]


class Envelope(Strict):
    schema_version: Literal["1.0"] = SCHEMA_VERSION
    event_id: UUID
    session_id: UUID
    execution_id: UUID
    parent_event_id: UUID | None = None
    sequence: int = Field(ge=0, le=2_147_483_647)
    occurred_at: datetime
    duration_ms: int | None = Field(default=None, ge=0, le=2_147_483_647)
    trace_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")

    @field_validator("occurred_at")
    @classmethod
    def to_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("occurred_at needs a timezone")
        try:
            return value.astimezone(UTC)
        except OverflowError:
            raise ValueError("occurred_at is out of range") from None


class ClientEvent(Envelope):
    """What the SDK sends to POST /v1/events."""

    payload: ClientPayload

    @model_validator(mode="after")
    def not_own_parent(self) -> Self:
        if self.parent_event_id == self.event_id:
            raise ValueError("an event cannot be its own parent")
        return self
