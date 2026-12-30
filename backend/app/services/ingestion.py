"""Validate, redact, hash and store events. An event is acknowledged only after it is committed."""

import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from agent_soc_contract import (
    MAX_BATCH_EVENTS,
    MAX_EVENT_BYTES,
    CanonicalisationError,
    ClientEvent,
    Redactor,
    canonical,
    content_hash,
)
from agent_soc_contract import events as contract
from pydantic import BaseModel, ValidationError
from redis import Redis
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import chain
from app.core.config import Settings
from app.core.db import Database
from app.core.errors import Invalid, Overloaded, TooLarge
from app.core.net import host_of
from app.core.redis import publish
from app.models import Agent, AgentSession, DeadLetter, EventPayload, Organisation, SecurityEvent
from app.schemas.auth import OrganisationSettings
from app.schemas.events import EventResult, IngestResponse

from .auth import AgentPrincipal

# Only names from the contract may be repeated in an error: anything else came from the caller.
_KNOWN_FIELDS = frozenset(
    name
    for item in vars(contract).values()
    if isinstance(item, type) and issubclass(item, BaseModel)
    for name in item.model_fields
) | {
    "session.start",
    "session.end",
    "user.request",
    "model.invocation",
    "content.retrieved",
    "tool.call",
    "tool.result",
    "agent.config_changed",
}


@dataclass(frozen=True)
class _Prepared:
    index: int
    event: ClientEvent
    document: dict[str, Any]  # redacted, as stored and hashed
    hash: bytes
    redactions: int


class IngestionService:
    def __init__(self, db: Database, redis: Redis, settings: Settings) -> None:
        self._db = db
        self._redis = redis
        self._settings = settings
        self._backlog: dict[UUID, tuple[float, int]] = {}
        self._backlog_lock = threading.Lock()

    def ingest(self, who: AgentPrincipal, raw_events: Sequence[Any]) -> IngestResponse:
        if not raw_events:
            raise Invalid("no events")
        if len(raw_events) > MAX_BATCH_EVENTS:
            raise TooLarge(f"a batch is limited to {MAX_BATCH_EVENTS} events")

        with self._db.tenant_tx(who.org_id) as db:
            settings = OrganisationSettings.model_validate(db.scalars(select(Organisation.settings)).one())
            self._check_backlog(db, who.org_id)

        redactor = Redactor(self._settings.redaction_key(who.org_id))
        prepared: list[_Prepared] = []
        rejected: list[EventResult] = []
        for index, raw in enumerate(raw_events):
            outcome = _prepare(index, raw, redactor, settings.payload_capture)
            if isinstance(outcome, _Prepared):
                prepared.append(outcome)
            else:
                rejected.append(outcome)

        results = self._db.retrying(lambda: self._store(who, settings, prepared, rejected))
        stored = [r.event_id for r in results if r.status == "stored" and r.event_id]
        if stored:
            publish(self._redis, who.org_id, stored)
        return IngestResponse(
            stored=len(stored),
            duplicates=sum(r.status == "duplicate" for r in results),
            rejected=sum(r.status == "rejected" for r in results),
            results=results,
        )

    def _check_backlog(self, db: Session, org_id: UUID) -> None:
        """Backpressure per organisation. The count is cached for a second."""
        limit = self._settings.max_pending_events
        now = time.monotonic()
        with self._backlog_lock:
            checked, pending = self._backlog.get(org_id, (float("-inf"), 0))
        if now - checked > 1:
            some = (
                select(SecurityEvent.id)
                .where(SecurityEvent.org_id == org_id, SecurityEvent.processing_status == "pending")
                .limit(limit)
                .subquery()
            )
            pending = db.scalar(select(func.count()).select_from(some)) or 0
            with self._backlog_lock:
                self._backlog[org_id] = (now, pending)
        if pending >= limit:
            raise Overloaded("too many events are waiting to be processed", retry_after=5)

    def _store(
        self,
        who: AgentPrincipal,
        settings: OrganisationSettings,
        prepared: list[_Prepared],
        rejected: list[EventResult],
    ) -> list[EventResult]:
        now = datetime.now(UTC)
        results = list(rejected)
        conflicts: list[EventResult] = []
        with self._db.tenant_tx(who.org_id) as db:
            for invalid in rejected:
                db.add(_dead_letter(who, "validation", invalid))
            owned = self._open_sessions(db, who, prepared, now)
            for item in prepared:
                result = (
                    self._insert(db, who, settings, item, now)
                    if item.event.session_id in owned
                    else _reject(item.index, "session_conflict", item.event.event_id)
                )
                results.append(result)
                if result.status == "rejected":
                    db.add(_dead_letter(who, "conflict", result))
                    conflicts.append(result)
            if prepared:
                db.execute(update(Agent).where(Agent.id == who.agent_id).values(last_activity_at=now))
            db.flush()
            if conflicts:  # one record per batch: a flood must not lengthen the chain per event
                chain.append(
                    db,
                    who.org_id,
                    who.actor,
                    "events.conflict",
                    "agent",
                    who.agent_id,
                    event_ids=[str(c.event_id) for c in conflicts],
                )
        return sorted(results, key=lambda r: r.index)

    @staticmethod
    def _open_sessions(db: Session, who: AgentPrincipal, prepared: list[_Prepared], now: datetime) -> set[UUID]:
        """Create or touch each session. Returns those that belong to this agent."""
        first: dict[UUID, _Prepared] = {}
        for item in prepared:
            first.setdefault(item.event.session_id, item)
        owned = set()
        for session_id in sorted(first):  # fixed order, so two batches cannot deadlock
            statement = insert(AgentSession).values(
                org_id=who.org_id,
                id=session_id,
                agent_id=who.agent_id,
                started_at=first[session_id].event.occurred_at,
                last_event_at=now,
            )
            row = db.scalar(
                statement.on_conflict_do_update(
                    index_elements=["org_id", "id"],
                    set_={"last_event_at": now},
                    where=AgentSession.agent_id == who.agent_id,
                ).returning(AgentSession.id)
            )
            if row is not None:
                owned.add(session_id)
        return owned

    @staticmethod
    def _insert(
        db: Session, who: AgentPrincipal, settings: OrganisationSettings, item: _Prepared, now: datetime
    ) -> EventResult:
        event, payload = item.event, item.document["payload"]
        source = payload.get("source") or {}
        statement = (
            insert(SecurityEvent)
            .values(
                org_id=who.org_id,
                id=event.event_id,
                agent_id=who.agent_id,
                session_id=event.session_id,
                execution_id=event.execution_id,
                parent_event_id=event.parent_event_id,
                sequence=event.sequence,
                event_type=payload["event_type"],
                schema_version=event.schema_version,
                reporter="sdk",
                occurred_at=event.occurred_at,
                received_at=now,
                tool_name=payload.get("tool_name"),
                resource=payload.get("resource"),
                destination_host=_destination(event),
                data_classification=payload.get("data_classification", "unknown"),
                source_trust=source.get("trust", "unknown"),
                status=payload.get("status"),
                duration_ms=event.duration_ms,
                content_hash=item.hash,
                redaction_count=item.redactions,
            )
            .on_conflict_do_nothing()
            .returning(SecurityEvent.id)
        )
        if db.scalar(statement) is None:
            existing = db.execute(
                select(SecurityEvent.content_hash, SecurityEvent.agent_id).where(SecurityEvent.id == event.event_id)
            ).one()
            if existing.content_hash == item.hash and existing.agent_id == who.agent_id:
                return EventResult(index=item.index, event_id=event.event_id, status="duplicate")
            return _reject(item.index, "event_conflict", event.event_id)

        if settings.payload_capture != "none":
            db.execute(
                insert(EventPayload).values(
                    org_id=who.org_id,
                    event_id=event.event_id,
                    event=item.document,
                    purge_after=now + timedelta(days=settings.retention_days),
                )
            )
        if payload["event_type"] == "session.start":
            # The first declaration stands: an agent cannot widen its own scope later.
            scope = {"task": payload["task"], "allowed_tools": payload["allowed_tools"]}
            db.execute(
                update(AgentSession)
                .where(AgentSession.id == event.session_id, AgentSession.task_scope == {})
                .values(task_scope=scope)
            )
        elif payload["event_type"] == "session.end":
            db.execute(
                update(AgentSession).where(AgentSession.id == event.session_id).values(ended_at=event.occurred_at)
            )
        return EventResult(index=item.index, event_id=event.event_id, status="stored")


def _prepare(index: int, raw: Any, redactor: Redactor, capture: str) -> _Prepared | EventResult:
    try:
        event = ClientEvent.model_validate(raw)
    except ValidationError as error:
        known = _event_id(raw)
        fields = sorted({_field_path(e["loc"]) for e in error.errors(include_url=False, include_input=False)})
        return _reject(index, "invalid_event", known, fields[:20])
    try:
        document: dict[str, Any] = _replace_nul(event.model_dump(mode="json"))
        if len(canonical(document)) > MAX_EVENT_BYTES:
            return _reject(index, "event_too_large", event.event_id)
        document["payload"], count = redactor.value(document["payload"])
        if capture != "full_redacted":
            document["payload"] = _metadata_only(document["payload"])
        return _Prepared(index, event, document, content_hash(document), count)
    except CanonicalisationError:
        return _reject(index, "number_out_of_range", event.event_id)


def _metadata_only(payload: dict[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    for name in ("content", "output"):
        if out.get(name):
            out[name] = {**out[name], "value": "", "truncated": True}
    if "arguments" in out:
        out["arguments"] = {}
    if out.get("error"):
        out["error"] = {**out["error"], "message": ""}
    return out


def _replace_nul(value: Any) -> Any:
    """PostgreSQL cannot store NUL in text. Replace it, so it cannot be used to avoid being logged."""
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd")
    if isinstance(value, list):
        return [_replace_nul(v) for v in value]
    if isinstance(value, dict):
        return {_replace_nul(k): _replace_nul(v) for k, v in value.items()}
    return value


def _destination(event: ClientEvent) -> str | None:
    arguments = getattr(event.payload, "arguments", None) or {}
    host = host_of(arguments.get("url"))
    return host[:253] if host else None


def _field_path(loc: tuple[int | str, ...]) -> str:
    parts = [str(p) if isinstance(p, int) or p in _KNOWN_FIELDS else "<unknown>" for p in loc]
    return ".".join(parts[:6]) or "<event>"


def _event_id(raw: Any) -> UUID | None:
    try:
        return UUID(raw["event_id"])
    except (TypeError, KeyError, ValueError, AttributeError):
        return None


def _reject(index: int, code: str, event_id: UUID | None, fields: list[str] | None = None) -> EventResult:
    return EventResult(index=index, event_id=event_id, status="rejected", error=code, fields=fields)


def _dead_letter(who: AgentPrincipal, stage: str, result: EventResult) -> DeadLetter:
    return DeadLetter(
        org_id=who.org_id,
        agent_id=who.agent_id,
        stage=stage,
        event_id=result.event_id,
        error_code=result.error or "unknown",
        error_detail=", ".join(result.fields or []),
    )
