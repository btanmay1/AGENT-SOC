"""The API. Run with: uvicorn --factory app.main:create_app"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from app.api import auth, events, registry
from app.api.deps import Services
from app.api.middleware import RequestMiddleware
from app.core import logging as logs
from app.core.config import Settings
from app.core.db import Database
from app.core.errors import AppError
from app.core.ratelimit import RateLimiter
from app.core.redis import connect
from app.services.auth import AuthService
from app.services.ingestion import IngestionService
from app.services.queries import QueryService
from app.services.registry import RegistryService

log = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    logs.configure(settings.log_level)
    db = Database(settings.database_url.get_secret_value())
    redis = connect(settings.redis_url.get_secret_value())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        db.dispose()
        redis.close()

    app = FastAPI(title="Agent SOC API", version="0.1.0", lifespan=lifespan)
    app.state.services = Services(
        settings=settings,
        db=db,
        limiter=RateLimiter(redis),
        auth=AuthService(db, settings),
        registry=RegistryService(db),
        ingestion=IngestionService(db, redis, settings),
        queries=QueryService(db),
    )
    app.add_middleware(RequestMiddleware, max_body_bytes=settings.max_body_bytes)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )
    app.include_router(auth.router)
    app.include_router(registry.router)
    app.include_router(events.router)
    _add_error_handlers(app)
    _add_health(app, db, redis)
    _document_event_contract(app)
    return app


def _error(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    body = {"code": code, "message": message, "request_id": logs.request_id.get(), **extra}
    return JSONResponse({"error": body}, status_code=status)


def _add_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def app_error(_: Request, error: AppError) -> JSONResponse:
        response = _error(error.status, error.code, error.message)
        if error.retry_after is not None:
            response.headers["Retry-After"] = str(error.retry_after)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, error: RequestValidationError) -> JSONResponse:
        # FastAPI's default repeats the submitted value, which may be a secret.
        fields = [
            {"field": ".".join(str(p)[:64] for p in e["loc"][:4]), "problem": e["type"]} for e in error.errors()[:20]
        ]
        return _error(422, "invalid", "the request is not valid", fields=fields)

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, error: HTTPException) -> JSONResponse:
        return _error(error.status_code, "http_error", str(error.detail))


def _add_health(app: FastAPI, db: Database, redis: Any) -> None:
    @app.get("/healthz", tags=["health"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["health"])
    def readyz() -> JSONResponse:
        """Ready when PostgreSQL answers. Redis is reported, but is not required."""
        state = {"database": "ok", "redis": "ok"}
        try:
            with db.tx() as session:
                session.execute(text("SELECT 1"))
        except SQLAlchemyError as error:
            log.error("database is not ready", exc_info=error)
            state["database"] = "unavailable"
        try:
            redis.ping()
        except RedisError:
            state["redis"] = "unavailable"
        return JSONResponse(state, status_code=200 if state["database"] == "ok" else 503)


def _document_event_contract(app: FastAPI) -> None:
    """The events endpoint reads its body itself, so its model must be added to OpenAPI by hand."""

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            spec = get_openapi(title=app.title, version=app.version, routes=app.routes)
            model = events.CONTRACT_MODEL.model_json_schema(ref_template="#/components/schemas/{model}")
            schemas = spec["components"]["schemas"]
            schemas.update(model.pop("$defs", {}))
            schemas["ClientEvent"] = model
            app.openapi_schema = spec
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
