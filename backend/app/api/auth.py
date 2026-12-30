from fastapi import APIRouter, Request, Response

from app.core import security
from app.schemas.auth import LoginRequest, OrganisationSettings, SessionInfo
from app.services.auth import UserPrincipal

from .deps import CurrentUser, Owner, Svc, cookie_name

router = APIRouter(prefix="/v1", tags=["session"])


def _info(who: UserPrincipal, token: str) -> SessionInfo:
    return SessionInfo.model_validate(
        {
            "user_id": who.user_id,
            "organisation_id": who.org_id,
            "role": who.role,
            "expires_at": who.expires_at,
            "csrf_token": security.csrf_token(token),
        }
    )


@router.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response, svc: Svc) -> SessionInfo:
    client = request.client.host if request.client else "unknown"
    email = security.token_hash(body.email.lower()).hex()[:32]
    svc.limiter.hit(f"login:client:{client}", limit=100, window=900)
    svc.limiter.hit(f"login:pair:{client}:{email}", limit=10, window=900)
    svc.limiter.hit(f"login:email:{email}", limit=50, window=900)
    token, who = svc.auth.login(body.email, body.password.get_secret_value(), body.organisation)
    response.set_cookie(
        cookie_name(svc.settings),
        token,
        max_age=svc.settings.session_hours * 3600,
        httponly=True,
        secure=svc.settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    return _info(who, token)


@router.post("/auth/logout", status_code=204)
def logout(who: CurrentUser, response: Response, svc: Svc) -> None:
    svc.auth.logout(who)
    response.delete_cookie(
        cookie_name(svc.settings),
        path="/",
        secure=svc.settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )


@router.get("/auth/me")
def me(who: CurrentUser, request: Request, svc: Svc) -> SessionInfo:
    return _info(who, request.cookies[cookie_name(svc.settings)])


@router.get("/settings")
def read_settings(who: CurrentUser, svc: Svc) -> OrganisationSettings:
    return svc.registry.get_settings(who)


@router.put("/settings")
def write_settings(who: Owner, body: OrganisationSettings, svc: Svc) -> OrganisationSettings:
    return svc.registry.put_settings(who, body)
