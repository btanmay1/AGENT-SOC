from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import BigInteger, ForeignKey, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, Id


class AuditChainHead(Base):
    __tablename__ = "audit_chain_heads"

    org_id: Mapped[UUID] = mapped_column(ForeignKey("organisations.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger)
    hash: Mapped[bytes]


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (UniqueConstraint("org_id", "seq"), UniqueConstraint("org_id", "prev_hash"))

    id: Mapped[Id]
    org_id: Mapped[UUID] = mapped_column(ForeignKey("organisations.id"))
    seq: Mapped[int] = mapped_column(BigInteger)
    actor_type: Mapped[str]
    actor_id: Mapped[UUID | None]
    action: Mapped[str]
    target_type: Mapped[str]
    target_id: Mapped[UUID | None]
    details: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'"))
    occurred_at: Mapped[datetime]
    prev_hash: Mapped[bytes]
    hash: Mapped[bytes]
