"""Tamper-evident audit chain, one per organisation.

H_n = SHA256(H_(n-1) || JCS(event_n)), with H_0 = SHA256("agent-soc/audit/v1" || org_id).

Tamper-evident, not tamper-proof: someone who can rewrite the whole database, including the chain
head, can build a consistent false chain. Signed checkpoints outside the database (Phase 8) are
what reveals that.
"""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from agent_soc_contract import canonical
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import AuditChainHead, AuditEvent


@dataclass(frozen=True)
class Actor:
    type: str  # user | agent | system
    id: UUID | None = None


SYSTEM = Actor("system")


@dataclass(frozen=True)
class IntegrityReport:
    intact: bool
    checked: int
    head_seq: int
    problem: str | None = None
    problem_seq: int | None = None


def genesis(org_id: UUID) -> bytes:
    return hashlib.sha256(b"agent-soc/audit/v1" + str(org_id).encode()).digest()


def link(previous: bytes, event: AuditEvent) -> bytes:
    record: dict[str, Any] = {
        "id": str(event.id),
        "org_id": str(event.org_id),
        "seq": event.seq,
        "actor_type": event.actor_type,
        "actor_id": str(event.actor_id) if event.actor_id else None,
        "action": event.action,
        "target_type": event.target_type,
        "target_id": str(event.target_id) if event.target_id else None,
        "details": event.details,
        "occurred_at": event.occurred_at.astimezone(UTC).isoformat(timespec="microseconds"),
    }
    return hashlib.sha256(previous + canonical(record)).digest()


def append(
    db: Session,
    org_id: UUID,
    actor: Actor,
    action: str,
    target_type: str,
    target_id: UUID | None = None,
    **details: Any,
) -> AuditEvent:
    """Append in the caller's transaction. `details` holds IDs and settings, never event content.

    This locks the organisation's chain until commit, so call it last.
    """
    db.execute(insert(AuditChainHead).values(org_id=org_id, seq=0, hash=genesis(org_id)).on_conflict_do_nothing())
    head = db.scalars(
        select(AuditChainHead)
        .where(AuditChainHead.org_id == org_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()
    event = AuditEvent(
        id=uuid4(),
        org_id=org_id,
        seq=head.seq + 1,
        actor_type=actor.type,
        actor_id=actor.id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        occurred_at=datetime.now(UTC),
        prev_hash=head.hash,
    )
    event.hash = link(head.hash, event)
    db.add(event)
    head.seq, head.hash = event.seq, event.hash
    db.flush()
    return event


def verify(db: Session, org_id: UUID) -> IntegrityReport:
    """Recompute the chain up to the current head."""
    head = db.scalars(select(AuditChainHead).where(AuditChainHead.org_id == org_id)).one_or_none()
    if head is None:
        orphan = db.scalar(select(AuditEvent.seq).where(AuditEvent.org_id == org_id).limit(1))
        if orphan is not None:
            return IntegrityReport(False, 0, 0, "missing_head", orphan)
        return IntegrityReport(True, 0, 0)
    head_seq, head_hash = head.seq, head.hash
    # Rows after the head read above belong to appends that committed since, and are left out.
    query = (
        select(AuditEvent)
        .where(AuditEvent.org_id == org_id, AuditEvent.seq <= head_seq)
        .order_by(AuditEvent.seq)
        .execution_options(yield_per=1000)
    )
    previous, expected = genesis(org_id), 1

    def broken(problem: str, seq: int) -> IntegrityReport:
        return IntegrityReport(False, expected - 1, head_seq, problem, seq)

    with db.scalars(query) as rows:
        for row in rows:
            if row.seq != expected:
                return broken("missing_event", expected)
            if row.prev_hash != previous:
                return broken("broken_link", row.seq)
            if link(previous, row) != row.hash:
                return broken("modified_event", row.seq)
            previous, expected = row.hash, expected + 1
    if expected - 1 != head_seq:
        return broken("missing_event", expected)
    if previous != head_hash:
        return broken("head_mismatch", head_seq)
    return IntegrityReport(True, head_seq, head_seq)
