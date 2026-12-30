"""Who is calling, and for which organisation."""

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select, text, update

from app.audit import chain
from app.core import security
from app.core.config import Settings
from app.core.db import Database, set_tenant
from app.core.errors import Conflict, Unauthenticated
from app.models import Membership, Organisation, User, UserSession


@dataclass(frozen=True)
class UserPrincipal:
    user_id: UUID
    org_id: UUID
    role: str
    session_id: UUID
    expires_at: datetime

    @property
    def actor(self) -> chain.Actor:
        return chain.Actor("user", self.user_id)


@dataclass(frozen=True)
class AgentPrincipal:
    agent_id: UUID
    org_id: UUID
    key_id: UUID
    scopes: frozenset[str]

    @property
    def actor(self) -> chain.Actor:
        return chain.Actor("agent", self.agent_id)


class AuthService:
    def __init__(self, db: Database, settings: Settings) -> None:
        self._db = db
        self._settings = settings

    def login(self, email: str, password: str, slug: str | None) -> tuple[str, UserPrincipal]:
        failed = Unauthenticated("email or password is wrong")
        with self._db.tx() as db:
            user = db.scalars(select(User).where(func.lower(User.email) == email.lower())).one_or_none()
        ok = security.verify_password(password, user.password_hash if user else None)
        if not ok or user is None or user.disabled_at is not None:
            raise failed

        with self._db.tx() as db:
            db.execute(text("SELECT set_config('app.user_id', :u, true)"), {"u": str(user.id)})
            memberships = db.scalars(select(Membership).where(Membership.user_id == user.id)).all()
            chosen = None
            for membership in memberships:
                set_tenant(db, membership.org_id)
                org = db.scalars(select(Organisation).where(Organisation.id == membership.org_id)).one()
                if slug == org.slug or (slug is None and len(memberships) == 1):
                    chosen = membership
                    break
            if chosen is None:
                if slug is None and memberships:
                    raise Conflict("this account has several organisations; send 'organisation'")
                raise failed

            token = secrets.token_urlsafe(32)
            now = datetime.now(UTC)
            session = UserSession(
                user_id=user.id,
                org_id=chosen.org_id,
                token_hash=security.token_hash(token),
                expires_at=now + timedelta(hours=self._settings.session_hours),
            )
            db.add(session)
            db.flush()
            principal = UserPrincipal(user.id, chosen.org_id, chosen.role, session.id, session.expires_at)
            chain.append(db, chosen.org_id, principal.actor, "user.login", "user", user.id)
        return token, principal

    def user_from_session(self, token: str) -> UserPrincipal:
        now = datetime.now(UTC)
        idle = timedelta(minutes=self._settings.session_idle_minutes)
        with self._db.tx() as db:
            row = db.execute(
                select(UserSession, User)
                .join(User, User.id == UserSession.user_id)
                .where(UserSession.token_hash == security.token_hash(token))
            ).one_or_none()
            if row is None:
                raise Unauthenticated("not signed in")
            session, user = row
            if (
                session.revoked_at is not None
                or user.disabled_at is not None
                or now >= session.expires_at
                or now - session.last_seen_at > idle
            ):
                raise Unauthenticated("session has ended")
            set_tenant(db, session.org_id)
            # Read on every request, so removing a member or a role takes effect at once.
            role = db.scalar(
                select(Membership.role).where(
                    Membership.org_id == session.org_id, Membership.user_id == session.user_id
                )
            )
            if role is None:
                raise Unauthenticated("session has ended")
            if now - session.last_seen_at > timedelta(minutes=1):
                session.last_seen_at = now
            return UserPrincipal(user.id, session.org_id, role, session.id, session.expires_at)

    def logout(self, principal: UserPrincipal) -> None:
        with self._db.tenant_tx(principal.org_id) as db:
            db.execute(
                update(UserSession).where(UserSession.id == principal.session_id).values(revoked_at=datetime.now(UTC))
            )
            chain.append(db, principal.org_id, principal.actor, "user.logout", "user", principal.user_id)

    def agent_from_key(self, key: str) -> AgentPrincipal:
        failed = Unauthenticated("agent key is not valid")
        prefix = security.agent_key_prefix(key)
        if prefix is None:
            raise failed
        with self._db.tx() as db:
            row = db.execute(text("SELECT * FROM lookup_agent_key(:p)"), {"p": prefix}).one_or_none()
        if row is None or not secrets.compare_digest(bytes(row.key_hash), security.token_hash(key)):
            raise failed
        return AgentPrincipal(row.agent_id, row.org_id, row.key_id, frozenset(row.scopes))
