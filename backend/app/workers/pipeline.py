"""Processes stored events, one transaction each.

Phase 1 has a single step, an integrity check of the stored event. Detection becomes a further step
in Phase 3. Until then "processed" means "stored correctly", not "found harmless".
"""

import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from uuid import UUID

from agent_soc_contract import content_hash
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.audit import chain
from app.core.db import Database
from app.models import DeadLetter, EventPayload, SecurityEvent

log = logging.getLogger(__name__)

Step = Callable[[Session, SecurityEvent], None]


class IntegrityError(Exception):
    pass


def check_integrity(db: Session, event: SecurityEvent) -> None:
    stored = db.scalar(select(EventPayload.event).where(EventPayload.event_id == event.id))
    if stored is not None and content_hash(stored) != event.content_hash:
        raise IntegrityError("stored event does not match its hash")


DEFAULT_STEPS: tuple[Step, ...] = (check_integrity,)


class Pipeline:
    def __init__(self, db: Database, max_attempts: int, steps: Sequence[Step] = DEFAULT_STEPS) -> None:
        self._db = db
        self._max_attempts = max_attempts
        self._steps = steps

    def process(self, org_id: UUID, event_id: UUID) -> str:
        """Returns the event's status afterwards: processed, pending (will be retried) or failed."""
        try:
            return self._db.retrying(lambda: self._run(org_id, event_id))
        except Exception as error:
            log.error("event processing failed", exc_info=error, extra={"fields": {"event_id": event_id}})
            return self._record_failure(org_id, event_id, type(error).__name__)

    def _run(self, org_id: UUID, event_id: UUID) -> str:
        with self._db.tenant_tx(org_id) as db:
            event = _lock(db, event_id)
            if event is None:
                return "missing"
            if event.processing_status != "pending":
                return event.processing_status
            for step in self._steps:
                step(db, event)
            _update(db, event_id, processing_status="processed", processed_at=datetime.now(UTC))
            return "processed"

    def _record_failure(self, org_id: UUID, event_id: UUID, error_code: str) -> str:
        with self._db.tenant_tx(org_id) as db:
            event = _lock(db, event_id)
            if event is None or event.processing_status != "pending":
                return "missing" if event is None else event.processing_status
            attempts = event.processing_attempts + 1
            if attempts < self._max_attempts:
                _update(db, event_id, processing_attempts=attempts)
                return "pending"
            _update(
                db,
                event_id,
                processing_attempts=attempts,
                processing_status="failed",
                processed_at=datetime.now(UTC),
            )
            db.add(
                DeadLetter(
                    org_id=org_id,
                    agent_id=event.agent_id,
                    stage="processing",
                    event_id=event_id,
                    error_code=error_code,
                    error_detail="",
                )
            )
            db.flush()
            chain.append(db, org_id, chain.SYSTEM, "event.processing_failed", "event", event_id, error=error_code)
            return "failed"


def _lock(db: Session, event_id: UUID) -> SecurityEvent | None:
    """Load an event while holding its session's lock, so a session is processed one event at a time."""
    query = select(SecurityEvent).where(SecurityEvent.id == event_id)
    event = db.scalars(query).one_or_none()
    if event is None:
        return None
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
        {"k": f"session:{event.org_id}:{event.session_id}"},
    )
    # Read again: another worker may have finished it while this one waited.
    return db.scalars(query.execution_options(populate_existing=True)).one()


def _update(db: Session, event_id: UUID, **values: object) -> None:
    db.execute(
        update(SecurityEvent)
        .where(SecurityEvent.id == event_id)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
