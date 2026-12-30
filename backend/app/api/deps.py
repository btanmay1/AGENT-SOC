"""Authentication and authorisation. Services are built once, in app.main, and injected here."""

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request

from app.core import security
from app.core.config import Settings
from app.core.db import Database
from app.core.errors import Forbidden, Unauthenticated
from app.core.ratelimit import RateLimiter
from app.services.auth import AgentPrincipal, AuthService, UserPrincipal
from app.services.ingestion import IngestionService
from app.services.queries import QueryService
from app.services.registry import RegistryService


@dataclass(frozen=True)
class Services:
    settings: Settings
    db: Database
    limiter: RateLimiter
    auth: AuthService
    registry: RegistryService
    ingestion: IngestionService
    queries: QueryService


def services(request: Request) -> Services:
    found: Services = request.app.state.services
    return found


Svc = Annotated[Services, Depends(services)]


def cookie_name(settings: Settings) -> str:
    # The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain.
    return "__Host-asoc_session" if settings.cookie_secure else "asoc_session"


def current_user(request: Request, svc: Svc) -> UserPrincipal:
    token = request.cookies.get(cookie_name(svc.settings))
    if not token:
        raise Unauthenticated("not signed in")
    who = svc.auth.user_from_session(token)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not secrets.compare_digest(sent.encode(), security.csrf_token(token).encode()):
            raise Forbidden("missing or wrong X-CSRF-Token")
    return who


CurrentUser = Annotated[UserPrincipal, Depends(current_user)]


def require(*roles: str) -> Callable[[UserPrincipal], UserPrincipal]:
    def check(who: CurrentUser) -> UserPrincipal:
        if who.role not in roles:
            raise Forbidden("your role does not allow this")
        return who

    return check


Admin = Annotated[UserPrincipal, Depends(require("owner", "admin"))]
Owner = Annotated[UserPrincipal, Depends(require("owner"))]


def current_agent(request: Request, svc: Svc) -> AgentPrincipal:
    scheme, _, key = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not key:
        raise Unauthenticated("send an agent key as a bearer token")
    who = svc.auth.agent_from_key(key.strip())
    if "events:write" not in who.scopes:
        raise Forbidden("this key cannot write events")
    return who


CurrentAgent = Annotated[AgentPrincipal, Depends(current_agent)]
