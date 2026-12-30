from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import BigInteger, ForeignKey, ForeignKeyConstraint, Identity, Index, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, Created, Id


class AgentSession(Base):
    __tablename__ = "agent_sessions"
    __table_args__ = (
        UniqueConstraint("org_id", "agent_id", "id"),
        ForeignKeyConstraint(["org_id", "agent_id"], ["agents.org_id", "agents.id"]),
    )

    org_id: Mapped[UUID] = mapped_column(primary_key=True)
    id: Mapped[UUID] = mapped_column(primary_key=True)
    agent_id: Mapped[UUID]
    task_scope: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'"))
    started_at: Mapped[datetime]
    ended_at: Mapped[datetime | None]
    last_event_at: Mapped[datetime]


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("org_id", "ingest_seq"),
        ForeignKeyConstraint(
            ["org_id", "agent_id", "session_id"],
            ["agent_sessions.org_id", "agent_sessions.agent_id", "agent_sessions.id"],
        ),
        Index("security_events_session", "org_id", "session_id", "ingest_seq"),
        Index("security_events_recent", "org_id", text("received_at DESC")),
        Index("security_events_agent", "org_id", "agent_id", text("received_at DESC")),
        Index(
            "security_events_pending",
            "org_id",
            "received_at",
            postgresql_where=text("processing_status = 'pending'"),
        ),
    )

    org_id: Mapped[UUID] = mapped_column(primary_key=True)
    id: Mapped[UUID] = mapped_column(primary_key=True)
    ingest_seq: Mapped[int] = mapped_column(BigInteger, Identity(always=True))
    agent_id: Mapped[UUID]
    session_id: Mapped[UUID]
    execution_id: Mapped[UUID]
    parent_event_id: Mapped[UUID | None]
    sequence: Mapped[int]
    event_type: Mapped[str]
    schema_version: Mapped[str]
    reporter: Mapped[str]
    occurred_at: Mapped[datetime]
    received_at: Mapped[Created]
    tool_name: Mapped[str | None]
    resource: Mapped[str | None]
    destination_host: Mapped[str | None]
    data_classification: Mapped[str] = mapped_column(server_default="unknown")
    source_trust: Mapped[str] = mapped_column(server_default="unknown")
    status: Mapped[str | None]
    duration_ms: Mapped[int | None]
    enforcement_outcome: Mapped[str] = mapped_column(server_default="not_enforced")
    content_hash: Mapped[bytes]
    redaction_count: Mapped[int] = mapped_column(server_default=text("0"))
    processing_status: Mapped[str] = mapped_column(server_default="pending")
    processing_attempts: Mapped[int] = mapped_column(server_default=text("0"))
    processed_at: Mapped[datetime | None]


class EventPayload(Base):
    __tablename__ = "event_payloads"
    __table_args__ = (
        ForeignKeyConstraint(["org_id", "event_id"], ["security_events.org_id", "security_events.id"]),
        Index("event_payloads_purge", "purge_after"),
    )

    org_id: Mapped[UUID] = mapped_column(primary_key=True)
    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    event: Mapped[dict[str, Any]]
    purge_after: Mapped[datetime]


class DeadLetter(Base):
    __tablename__ = "dead_letters"

    id: Mapped[Id]
    org_id: Mapped[UUID] = mapped_column(ForeignKey("organisations.id"))
    agent_id: Mapped[UUID | None]
    stage: Mapped[str]
    event_id: Mapped[UUID | None]
    error_code: Mapped[str]
    error_detail: Mapped[str]
    created_at: Mapped[Created]
    resolved_at: Mapped[datetime | None]
