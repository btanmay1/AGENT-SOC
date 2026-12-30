from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

from .common import Response


class EventResult(BaseModel):
    index: int
    event_id: UUID | None = None
    status: Literal["stored", "duplicate", "rejected"]
    error: str | None = None
    fields: list[str] | None = None


class IngestResponse(BaseModel):
    stored: int
    duplicates: int
    rejected: int
    results: list[EventResult]


class EventOut(Response):
    id: UUID
    ingest_seq: int
    agent_id: UUID
    session_id: UUID
    execution_id: UUID
    parent_event_id: UUID | None
    sequence: int
    event_type: str
    reporter: str
    occurred_at: datetime
    received_at: datetime
    tool_name: str | None
    resource: str | None
    destination_host: str | None
    data_classification: str
    source_trust: str
    status: str | None
    duration_ms: int | None
    enforcement_outcome: str
    redaction_count: int
    processing_status: str


class EventDetail(EventOut):
    event: dict[str, Any] | None  # None when not captured or already deleted by retention


class DeadLetterOut(Response):
    id: UUID
    agent_id: UUID | None
    stage: str
    event_id: UUID | None
    error_code: str
    error_detail: str
    created_at: datetime


class AuditEventOut(Response):
    id: UUID
    seq: int
    actor_type: str
    actor_id: UUID | None
    action: str
    target_type: str
    target_id: UUID | None
    details: dict[str, Any]
    occurred_at: datetime


class IntegrityOut(Response):
    intact: bool
    checked: int
    head_seq: int
    problem: str | None
    problem_seq: int | None
