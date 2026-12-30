"""The worker process: read the stream, and sweep the database for whatever the stream missed."""

import logging
import threading
import time
from uuid import UUID, uuid4

from redis import Redis
from redis.exceptions import RedisError, ResponseError
from sqlalchemy import text

from app.core.config import Settings
from app.core.db import Database
from app.core.redis import GROUP, STREAM

from .pipeline import Pipeline

log = logging.getLogger(__name__)

READ_BLOCK_MS = 1000
SWEEP_BATCH = 500


class Worker:
    def __init__(self, db: Database, redis: Redis, settings: Settings, pipeline: Pipeline | None = None) -> None:
        self._db = db
        self._redis = redis
        self._settings = settings
        self._pipeline = pipeline or Pipeline(db, settings.max_processing_attempts)
        self._name = f"worker-{uuid4().hex[:8]}"

    def run(self, stop: threading.Event) -> None:
        log.info("worker started", extra={"fields": {"consumer": self._name}})
        next_sweep = 0.0
        stream_down = False
        while not stop.is_set():
            try:
                if time.monotonic() >= next_sweep:
                    self.sweep()
                    self.purge()
                    next_sweep = time.monotonic() + self._settings.sweep_interval_seconds
                self.read_once()
                if stream_down:
                    stream_down = False
                    log.info("stream is available again")
            except RedisError as error:
                if not stream_down:  # once per outage, not once per second
                    stream_down = True
                    log.warning("stream unavailable; relying on the sweep", exc_info=error)
                stop.wait(1)
            except Exception as error:  # a worker must outlive a database restart
                log.error("worker error", exc_info=error)
                stop.wait(1)
        log.info("worker stopped")

    def read_once(self, block_ms: int = READ_BLOCK_MS) -> int:
        """Handle one batch from the stream. Entries are always acknowledged: PostgreSQL holds the
        status, so an event that failed is found again by the sweep."""
        try:
            batches = self._redis.xreadgroup(GROUP, self._name, {STREAM: ">"}, count=100, block=block_ms)
        except ResponseError as error:
            if "NOGROUP" not in str(error):
                raise
            self._create_group()
            return 0
        entries = [entry for _, found in _pairs(batches) for entry in found]
        for entry_id, fields in entries:
            try:
                org_id, event_id = UUID(fields["org"]), UUID(fields["event"])
            except (KeyError, ValueError, TypeError):
                log.warning("ignored a malformed stream entry")
            else:
                self._pipeline.process(org_id, event_id)
            self._redis.xack(STREAM, GROUP, entry_id)
        return len(entries)

    def sweep(self) -> int:
        """Process events that are still pending, whether or not Redis is available."""
        age = self._settings.sweep_after_seconds
        with self._db.tx() as db:
            rows = db.execute(
                text("SELECT org_id, event_id FROM pending_events(make_interval(secs => :age), :n)"),
                {"age": age, "n": SWEEP_BATCH},
            ).all()
        for org_id, event_id in rows:
            self._pipeline.process(org_id, event_id)
        if rows:
            log.info("sweep handled pending events", extra={"fields": {"count": len(rows)}})
        return len(rows)

    def purge(self) -> int:
        with self._db.tx() as db:
            count = int(db.scalar(text("SELECT purge_expired_payloads(5000)")) or 0)
        if count:
            log.info("deleted expired event content", extra={"fields": {"count": count}})
        return count

    def _create_group(self) -> None:
        try:
            self._redis.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
        except ResponseError as error:
            if "BUSYGROUP" not in str(error):
                raise


def _pairs(batches: object) -> list[tuple[str, list[tuple[str, dict[str, str]]]]]:
    """redis-py returns a list of pairs, or a mapping under RESP3."""
    if not batches:
        return []
    if isinstance(batches, dict):
        return [(k, v[0] if v and isinstance(v[0], list) else v) for k, v in batches.items()]
    return list(batches)  # type: ignore[call-overload,no-any-return]
