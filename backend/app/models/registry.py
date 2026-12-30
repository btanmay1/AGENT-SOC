from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import ForeignKey, ForeignKeyConstraint, Index, UniqueConstraint, false, func, text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, Created, Id


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("org_id", "id"),
        UniqueConstraint("org_id", "name"),
        ForeignKeyConstraint(["org_id", "owner_user_id"], ["memberships.org_id", "memberships.user_id"]),
    )

    id: Mapped[Id]
    org_id: Mapped[UUID] = mapped_column(ForeignKey("organisations.id"))
    name: Mapped[str]
    agent_type: Mapped[str]
    framework: Mapped[str]
    owner_user_id: Mapped[UUID]
    integration_mode: Mapped[str] = mapped_column(server_default="monitoring_only")
    status: Mapped[str] = mapped_column(server_default="active")
    risk_profile: Mapped[str] = mapped_column(server_default="medium")
    # "metadata" is reserved by SQLAlchemy.
    metadata_: Mapped[dict[str, Any]] = mapped_column("metadata", server_default=text("'{}'"))
    is_demo: Mapped[bool] = mapped_column(server_default=false())
    last_activity_at: Mapped[datetime | None]
    created_at: Mapped[Created]
    updated_at: Mapped[Created]


class AgentApiKey(Base):
    __tablename__ = "agent_api_keys"
    __table_args__ = (
        UniqueConstraint("org_id", "id"),
        ForeignKeyConstraint(["org_id", "agent_id"], ["agents.org_id", "agents.id"]),
    )

    id: Mapped[Id]
    org_id: Mapped[UUID]
    agent_id: Mapped[UUID]
    prefix: Mapped[str] = mapped_column(unique=True)
    key_hash: Mapped[bytes]
    scopes: Mapped[list[str]]
    created_at: Mapped[Created]
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


class Tool(Base):
    __tablename__ = "tools"
    __table_args__ = (UniqueConstraint("org_id", "id"), UniqueConstraint("org_id", "name", "version"))

    id: Mapped[Id]
    org_id: Mapped[UUID] = mapped_column(ForeignKey("organisations.id"))
    name: Mapped[str]
    version: Mapped[int] = mapped_column(server_default=text("1"))
    action_class: Mapped[str]
    args_schema: Mapped[dict[str, Any]]
    resource_arg: Mapped[str | None]
    adapter: Mapped[str | None]
    is_sensitive: Mapped[bool] = mapped_column(server_default=false())
    is_idempotent: Mapped[bool] = mapped_column(server_default=false())
    timeout_ms: Mapped[int] = mapped_column(server_default=text("10000"))
    created_at: Mapped[Created]


class AgentPermission(Base):
    __tablename__ = "agent_permissions"
    __table_args__ = (
        UniqueConstraint("org_id", "id"),
        ForeignKeyConstraint(["org_id", "agent_id"], ["agents.org_id", "agents.id"]),
        ForeignKeyConstraint(["org_id", "tool_id"], ["tools.org_id", "tools.id"]),
        ForeignKeyConstraint(["org_id", "granted_by"], ["memberships.org_id", "memberships.user_id"]),
        Index(
            "agent_permissions_lookup",
            "org_id",
            "agent_id",
            "tool_id",
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[Id]
    org_id: Mapped[UUID]
    agent_id: Mapped[UUID]
    tool_id: Mapped[UUID]
    route: Mapped[str]
    effect: Mapped[str]
    resource_pattern: Mapped[str] = mapped_column(server_default="**")
    valid_from: Mapped[datetime] = mapped_column(server_default=func.now())
    valid_until: Mapped[datetime | None]
    granted_by: Mapped[UUID]
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[Created]
