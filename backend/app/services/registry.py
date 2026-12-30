"""Agents, their keys, tools and permissions. Every change writes an audit event."""

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import chain
from app.core import security
from app.core.db import Database
from app.core.errors import Conflict, Invalid, NotFound
from app.models import Agent, AgentApiKey, AgentPermission, Membership, Organisation, Tool
from app.schemas.auth import OrganisationSettings
from app.schemas.registry import AgentCreate, AgentUpdate, KeyCreate, PermissionCreate, ToolCreate

from .auth import UserPrincipal

MAX_LIVE_KEYS = 2


class RegistryService:
    def __init__(self, db: Database) -> None:
        self._db = db

    # -- agents
    def create_agent(self, who: UserPrincipal, data: AgentCreate) -> Agent:
        values = data.model_dump(exclude={"metadata", "owner_user_id"})
        owner = data.owner_user_id or who.user_id
        with self._db.tenant_tx(who.org_id) as db:
            self._require_member(db, owner)
            agent = Agent(org_id=who.org_id, owner_user_id=owner, metadata_=data.metadata, **values)
            db.add(agent)
            self._flush_unique(db, "an agent with this name exists")
            db.refresh(agent)
            chain.append(
                db,
                who.org_id,
                who.actor,
                "agent.registered",
                "agent",
                agent.id,
                name=agent.name,
                owner_user_id=str(owner),
                risk_profile=agent.risk_profile,
            )
            return agent

    def list_agents(self, who: UserPrincipal) -> Sequence[Agent]:
        with self._db.tenant_tx(who.org_id) as db:
            return db.scalars(select(Agent).order_by(Agent.name)).all()

    def get_agent(self, who: UserPrincipal, agent_id: UUID) -> Agent:
        with self._db.tenant_tx(who.org_id) as db:
            return self._agent(db, agent_id)

    def update_agent(self, who: UserPrincipal, agent_id: UUID, data: AgentUpdate) -> Agent:
        wanted = data.model_dump(exclude_none=True)
        with self._db.tenant_tx(who.org_id) as db:
            agent = self._agent(db, agent_id, lock=True)
            if "owner_user_id" in wanted:
                self._require_member(db, wanted["owner_user_id"])
            if agent.status == "retired" and wanted.get("status", "retired") != "retired":
                raise Conflict("a retired agent cannot be reactivated")
            changes = {}
            for name, value in wanted.items():
                if (old := getattr(agent, name)) != value:
                    changes[name] = {"from": str(old), "to": str(value)}
                    setattr(agent, name, value)
            if changes:
                agent.updated_at = datetime.now(UTC)
                self._flush_unique(db, "an agent with this name exists")
                chain.append(db, who.org_id, who.actor, "agent.updated", "agent", agent.id, changes=changes)
            return agent

    # -- keys
    def create_key(self, who: UserPrincipal, agent_id: UUID, data: KeyCreate) -> tuple[AgentApiKey, str]:
        now = datetime.now(UTC)
        if data.expires_at and data.expires_at <= now:
            raise Invalid("expires_at must be in the future")
        new = security.new_agent_key()
        with self._db.tenant_tx(who.org_id) as db:
            agent = self._agent(db, agent_id, lock=True)  # the lock makes the count below reliable
            if agent.status == "retired":
                raise Conflict("a retired agent cannot get keys")
            live = db.scalar(
                select(func.count())
                .select_from(AgentApiKey)
                .where(
                    AgentApiKey.agent_id == agent_id,
                    AgentApiKey.revoked_at.is_(None),
                    or_(AgentApiKey.expires_at.is_(None), AgentApiKey.expires_at > now),
                )
            )
            if (live or 0) >= MAX_LIVE_KEYS:
                raise Conflict(f"an agent can have {MAX_LIVE_KEYS} live keys; revoke one first")
            key = AgentApiKey(
                org_id=who.org_id,
                agent_id=agent_id,
                prefix=new.prefix,
                key_hash=new.hash,
                scopes=list(data.scopes),
                expires_at=data.expires_at,
            )
            db.add(key)
            db.flush()
            db.refresh(key)
            chain.append(
                db,
                who.org_id,
                who.actor,
                "agent_key.created",
                "agent_key",
                key.id,
                agent_id=str(agent_id),
                prefix=key.prefix,
            )
            return key, new.secret

    def list_keys(self, who: UserPrincipal, agent_id: UUID) -> Sequence[AgentApiKey]:
        with self._db.tenant_tx(who.org_id) as db:
            self._agent(db, agent_id)
            return db.scalars(
                select(AgentApiKey).where(AgentApiKey.agent_id == agent_id).order_by(AgentApiKey.created_at.desc())
            ).all()

    def revoke_key(self, who: UserPrincipal, agent_id: UUID, key_id: UUID) -> None:
        with self._db.tenant_tx(who.org_id) as db:
            key = db.scalars(
                select(AgentApiKey)
                .where(AgentApiKey.id == key_id, AgentApiKey.agent_id == agent_id)
                .with_for_update()
            ).one_or_none()
            if key is None:
                raise NotFound("no such key")
            if key.revoked_at is None:
                key.revoked_at = datetime.now(UTC)
                db.flush()
                chain.append(
                    db,
                    who.org_id,
                    who.actor,
                    "agent_key.revoked",
                    "agent_key",
                    key.id,
                    agent_id=str(agent_id),
                    prefix=key.prefix,
                )

    # -- tools
    def create_tool(self, who: UserPrincipal, data: ToolCreate) -> Tool:
        """Tools never change: the same name again makes a new version, which needs new grants."""
        with self._db.tenant_tx(who.org_id) as db:
            db.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
                {"k": f"tool:{who.org_id}:{data.name}"},
            )
            latest = db.scalar(select(func.max(Tool.version)).where(Tool.name == data.name))
            tool = Tool(org_id=who.org_id, version=(latest or 0) + 1, **data.model_dump())
            db.add(tool)
            db.flush()
            db.refresh(tool)
            chain.append(
                db,
                who.org_id,
                who.actor,
                "tool.registered",
                "tool",
                tool.id,
                name=tool.name,
                version=tool.version,
                action_class=tool.action_class,
            )
            return tool

    def list_tools(self, who: UserPrincipal) -> Sequence[Tool]:
        with self._db.tenant_tx(who.org_id) as db:
            return db.scalars(select(Tool).order_by(Tool.name, Tool.version.desc())).all()

    # -- permissions
    def grant(self, who: UserPrincipal, agent_id: UUID, data: PermissionCreate) -> AgentPermission:
        start = data.valid_from or datetime.now(UTC)
        if data.valid_until and data.valid_until <= start:
            raise Invalid("valid_until must be after valid_from")
        with self._db.tenant_tx(who.org_id) as db:
            self._agent(db, agent_id)
            if db.get(Tool, data.tool_id) is None:
                raise NotFound("no such tool")
            permission = AgentPermission(
                org_id=who.org_id,
                agent_id=agent_id,
                tool_id=data.tool_id,
                effect=data.effect,
                route="direct",  # nothing can go through a gateway until there is one (Phase 6)
                resource_pattern=data.resource_pattern,
                valid_from=start,
                valid_until=data.valid_until,
                granted_by=who.user_id,
            )
            db.add(permission)
            db.flush()
            db.refresh(permission)
            chain.append(
                db,
                who.org_id,
                who.actor,
                "permission.granted",
                "permission",
                permission.id,
                agent_id=str(agent_id),
                tool_id=str(data.tool_id),
                effect=data.effect,
                resource_pattern=data.resource_pattern,
            )
            return permission

    def list_permissions(self, who: UserPrincipal, agent_id: UUID) -> Sequence[AgentPermission]:
        with self._db.tenant_tx(who.org_id) as db:
            self._agent(db, agent_id)
            return db.scalars(
                select(AgentPermission)
                .where(AgentPermission.agent_id == agent_id)
                .order_by(AgentPermission.created_at)
            ).all()

    def revoke_permission(self, who: UserPrincipal, agent_id: UUID, permission_id: UUID) -> None:
        with self._db.tenant_tx(who.org_id) as db:
            permission = db.scalars(
                select(AgentPermission)
                .where(AgentPermission.id == permission_id, AgentPermission.agent_id == agent_id)
                .with_for_update()
            ).one_or_none()
            if permission is None:
                raise NotFound("no such permission")
            if permission.revoked_at is None:
                permission.revoked_at = datetime.now(UTC)
                db.flush()
                chain.append(
                    db,
                    who.org_id,
                    who.actor,
                    "permission.revoked",
                    "permission",
                    permission.id,
                    agent_id=str(agent_id),
                )

    # -- organisation settings
    def get_settings(self, who: UserPrincipal) -> OrganisationSettings:
        with self._db.tenant_tx(who.org_id) as db:
            return OrganisationSettings.model_validate(db.scalars(select(Organisation.settings)).one())

    def put_settings(self, who: UserPrincipal, data: OrganisationSettings) -> OrganisationSettings:
        with self._db.tenant_tx(who.org_id) as db:
            org = db.scalars(select(Organisation).with_for_update()).one()
            org.settings = data.model_dump()
            db.flush()
            chain.append(
                db,
                who.org_id,
                who.actor,
                "organisation.settings_changed",
                "organisation",
                org.id,
                **data.model_dump(),
            )
            return data

    # -- helpers
    @staticmethod
    def _agent(db: Session, agent_id: UUID, *, lock: bool = False) -> Agent:
        query = select(Agent).where(Agent.id == agent_id)
        agent = db.scalars(query.with_for_update() if lock else query).one_or_none()
        if agent is None:
            raise NotFound("no such agent")
        return agent

    @staticmethod
    def _require_member(db: Session, user_id: UUID) -> None:
        if db.scalar(select(Membership.id).where(Membership.user_id == user_id)) is None:
            raise Invalid("owner_user_id is not a member of this organisation")

    @staticmethod
    def _flush_unique(db: Session, message: str) -> None:
        try:
            db.flush()
        except IntegrityError as error:
            if getattr(error.orig, "sqlstate", None) == "23505":
                raise Conflict(message) from None
            raise
