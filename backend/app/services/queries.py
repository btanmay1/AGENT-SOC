"""Read-only queries for events, dead letters and audit records."""

from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import select

from app.audit import chain
from app.core.db import Database
from app.core.errors import NotFound
from app.models import AuditEvent, DeadLetter, EventPayload, SecurityEvent

from .auth import UserPrincipal


class QueryService:
    def __init__(self, db: Database) -> None:
        self._db = db

    def events(
        self,
        who: UserPrincipal,
        *,
        agent_id: UUID | None,
        session_id: UUID | None,
        event_type: str | None,
        after: int,
        limit: int,
    ) -> Sequence[SecurityEvent]:
        """In ingest order, starting after the cursor."""
        query = select(SecurityEvent).where(SecurityEvent.ingest_seq > after)
        if agent_id:
            query = query.where(SecurityEvent.agent_id == agent_id)
        if session_id:
            query = query.where(SecurityEvent.session_id == session_id)
        if event_type:
            query = query.where(SecurityEvent.event_type == event_type)
        with self._db.tenant_tx(who.org_id) as db:
            return db.scalars(query.order_by(SecurityEvent.ingest_seq).limit(limit)).all()

    def event(self, who: UserPrincipal, event_id: UUID) -> tuple[SecurityEvent, dict[str, object] | None]:
        with self._db.tenant_tx(who.org_id) as db:
            row = db.scalars(select(SecurityEvent).where(SecurityEvent.id == event_id)).one_or_none()
            if row is None:
                raise NotFound("no such event")
            content = db.scalar(select(EventPayload.event).where(EventPayload.event_id == event_id))
            return row, content

    def dead_letters(self, who: UserPrincipal, limit: int) -> Sequence[DeadLetter]:
        with self._db.tenant_tx(who.org_id) as db:
            return db.scalars(
                select(DeadLetter)
                .where(DeadLetter.resolved_at.is_(None))
                .order_by(DeadLetter.created_at.desc())
                .limit(limit)
            ).all()

    def audit_events(self, who: UserPrincipal, after: int, limit: int) -> Sequence[AuditEvent]:
        with self._db.tenant_tx(who.org_id) as db:
            return db.scalars(
                select(AuditEvent).where(AuditEvent.seq > after).order_by(AuditEvent.seq).limit(limit)
            ).all()

    def verify_audit(self, who: UserPrincipal) -> chain.IntegrityReport:
        with self._db.tenant_tx(who.org_id) as db:
            return chain.verify(db, who.org_id)
