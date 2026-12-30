from typing import Annotated, Any
from uuid import UUID

from agent_soc_contract import ClientEvent
from fastapi import APIRouter, Query, Request, Response
from pydantic_core import from_json
from starlette.concurrency import run_in_threadpool

from app.core.errors import AppError
from app.schemas.common import Page
from app.schemas.events import (
    AuditEventOut,
    DeadLetterOut,
    EventDetail,
    EventOut,
    IngestResponse,
    IntegrityOut,
)

from .deps import Admin, CurrentAgent, CurrentUser, Svc

router = APIRouter(prefix="/v1")

Limit = Annotated[int, Query(ge=1, le=500)]
After = Annotated[int, Query(ge=0, le=2**63 - 1)]

_REF = "#/components/schemas/"
_BODY = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "oneOf": [
                        {"$ref": _REF + "ClientEvent"},
                        {
                            "type": "object",
                            "required": ["events"],
                            "additionalProperties": False,
                            "properties": {"events": {"type": "array", "items": {"$ref": _REF + "ClientEvent"}}},
                        },
                    ]
                }
            }
        },
    }
}
CONTRACT_MODEL = ClientEvent  # added to the OpenAPI schema in app.main


@router.post(
    "/events",
    status_code=202,
    tags=["ingestion"],
    openapi_extra=_BODY,
    responses={
        207: {"model": IngestResponse, "description": "Batch with at least one rejected event"},
        409: {"model": IngestResponse, "description": "Single event: its ID or session is in use"},
        422: {"model": IngestResponse, "description": "Single event: invalid"},
    },
)
async def ingest(who: CurrentAgent, request: Request, response: Response, svc: Svc) -> IngestResponse:
    """Send one event, or `{"events": [...]}`. Safe to retry: `event_id` makes it idempotent."""
    body = await request.body()

    def work() -> tuple[bool, IngestResponse]:
        try:
            data: Any = from_json(body, allow_inf_nan=False)
        except ValueError:
            raise AppError("the body is not valid JSON") from None
        batch = isinstance(data, dict) and set(data) == {"events"} and isinstance(data["events"], list)
        events = data["events"] if batch else [data]
        svc.limiter.hit(f"events:{who.agent_id}", svc.settings.events_per_minute, window=60, cost=max(1, len(events)))
        return batch, svc.ingestion.ingest(who, events)

    batch, result = await run_in_threadpool(work)
    if result.rejected:
        conflict = result.results[0].error in ("event_conflict", "session_conflict")
        response.status_code = 207 if batch else 409 if conflict else 422
    return result


@router.get("/events", tags=["events"])
def list_events(
    who: CurrentUser,
    svc: Svc,
    agent_id: UUID | None = None,
    session_id: UUID | None = None,
    event_type: Annotated[str | None, Query(max_length=50, pattern=r"^[a-z_.]+$")] = None,
    after: After = 0,
    limit: Limit = 100,
) -> Page[EventOut]:
    rows = svc.queries.events(
        who, agent_id=agent_id, session_id=session_id, event_type=event_type, after=after, limit=limit
    )
    items = [EventOut.model_validate(r) for r in rows]
    return Page(items=items, next_cursor=items[-1].ingest_seq if len(items) == limit else None)


@router.get("/events/{event_id}", tags=["events"])
def get_event(who: CurrentUser, event_id: UUID, svc: Svc) -> EventDetail:
    row, content = svc.queries.event(who, event_id)
    return EventDetail(**EventOut.model_validate(row).model_dump(), event=content)


@router.get("/dead-letters", tags=["events"])
def list_dead_letters(who: CurrentUser, svc: Svc, limit: Limit = 100) -> list[DeadLetterOut]:
    return [DeadLetterOut.model_validate(d) for d in svc.queries.dead_letters(who, limit)]


@router.get("/audit/events", tags=["audit"])
def list_audit_events(who: Admin, svc: Svc, after: After = 0, limit: Limit = 100) -> Page[AuditEventOut]:
    items = [AuditEventOut.model_validate(e) for e in svc.queries.audit_events(who, after, limit)]
    return Page(items=items, next_cursor=items[-1].seq if len(items) == limit else None)


@router.get("/audit/verify", tags=["audit"])
def verify_audit(who: CurrentUser, svc: Svc) -> IntegrityOut:
    """Recompute the chain. Tamper-evident, not tamper-proof: see the threat model."""
    return IntegrityOut.model_validate(svc.queries.verify_audit(who))
