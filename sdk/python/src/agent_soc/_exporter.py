"""A bounded buffer and one background thread that sends it. Nothing here raises into the agent."""

import json
import logging
import os
import random
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

import httpx2

from ._prepare import InvalidEventError

log = logging.getLogger("agent_soc")

MAX_BATCH_BYTES = 4 * 1024 * 1024
MAX_DELAY = 30.0
MAX_RETRY_AFTER = 300.0


@dataclass(frozen=True)
class Stats:
    recorded: int = 0  # accepted into the buffer
    sent: int = 0  # acknowledged by the server, duplicates included
    rejected: int = 0  # refused by the server
    dropped: int = 0  # lost because the buffer was full or closed
    invalid: int = 0  # could not be turned into a valid event
    pending: int = 0  # still in the buffer


class Exporter:
    def __init__(
        self,
        client: Callable[[], httpx2.Client],
        prepare: Callable[[dict[str, Any]], bytes],
        *,
        max_events: int,
        batch_size: int,
        interval: float,
    ) -> None:
        self._make_client = client
        self._prepare = prepare
        self._max = max_events
        self._batch_size = batch_size
        self._interval = interval
        self._client: httpx2.Client | None
        self._reset()
        # Built here, not in the thread: a process that forks while the thread is still importing
        # the HTTP library would leave the child with a half-imported module.
        self._client = client()
        reference = weakref.WeakMethod(self._reset)
        os.register_at_fork(after_in_child=lambda: (method := reference()) and method())

    def _reset(self) -> None:
        """Fresh state. Also used in a forked child: the parent still sends what it had recorded."""
        self._client = None  # connections cannot be shared with the parent
        self._changed = threading.Condition()
        self._queue: deque[dict[str, Any]] = deque()
        self._carried: bytes | None = None  # prepared, but did not fit in the last batch
        self._sending = 0
        self._flushing = 0
        self._closed = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._stats = Stats()
        self._warned: set[str] = set()

    # -- called by the agent
    def add(self, event: dict[str, Any]) -> None:
        with self._changed:
            if self._closed:
                self._count(dropped=1)
                self._warn("closed", "event recorded after close() was dropped")
                return
            if self._pending() >= self._max:
                self._make_room()
            self._queue.append(event)
            self._count(recorded=1)
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="agent-soc", daemon=True)
                self._thread.start()
            if len(self._queue) == 1 or len(self._queue) >= self._batch_size:
                self._changed.notify_all()

    def _make_room(self) -> None:
        """Model calls go first: they are the most frequent, and the least useful as evidence."""
        self._warn("full", "buffer is full; events are being dropped")
        for index, event in enumerate(self._queue):
            if event["payload"]["event_type"] == "model.invocation":
                del self._queue[index]
                break
        else:
            if self._queue:
                self._queue.popleft()
        self._count(dropped=1)

    def flush(self, timeout: float) -> bool:
        """Wait until everything recorded so far is delivered. False if that takes too long."""
        deadline = time.monotonic() + timeout
        with self._changed:
            self._flushing += 1
            self._changed.notify_all()
            try:
                while self._pending():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    self._changed.wait(remaining)
                return True
            finally:
                self._flushing -= 1

    def close(self, timeout: float) -> bool:
        with self._changed:
            if self._closed:
                return self._pending() == 0
            self._closed = True
        done = self.flush(timeout)
        self._stop.set()
        with self._changed:
            self._changed.notify_all()
            thread = self._thread
        if thread is None:
            if self._client is not None:
                self._client.close()
        elif thread is not threading.current_thread():
            thread.join(1)
        if not done:
            log.warning("closed with %d undelivered events", self.stats().pending)
        return done

    def stats(self) -> Stats:
        with self._changed:
            return replace(self._stats, pending=self._pending())

    # -- background thread
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                if self._client is None:
                    self._client = self._make_client()
                if batch := self._next_batch():
                    self._deliver(self._client, batch)
            except Exception as error:
                self._warn("thread", f"unexpected problem while reporting ({type(error).__name__})")
                self._stop.wait(1)
        if self._client is not None:
            self._client.close()

    def _next_batch(self) -> list[bytes]:
        with self._changed:
            while not self._queue and self._carried is None:
                if self._stop.is_set():
                    return []
                self._changed.wait()
            # Give a batch a moment to fill, unless somebody is waiting for it.
            deadline = time.monotonic() + self._interval
            while len(self._queue) < self._batch_size and not (self._flushing or self._stop.is_set()):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._changed.wait(remaining)

        batch: list[bytes] = []
        size = 0
        while len(batch) < self._batch_size:
            body = self._take()
            if body is None:
                break
            if batch and size + len(body) > MAX_BATCH_BYTES:
                with self._changed:
                    self._carried = body
                    self._sending -= 1
                break
            batch.append(body)
            size += len(body)
        return batch

    def _take(self) -> bytes | None:
        """The next event, prepared. Counted as being sent until `_finish` is called."""
        while True:
            with self._changed:
                if self._carried is not None:
                    body, self._carried = self._carried, None
                    self._sending += 1
                    return body
                if not self._queue:
                    return None
                event = self._queue.popleft()
                self._sending += 1
            try:
                return self._prepare(event)
            except InvalidEventError as error:
                self._warn("invalid", f"an event was not valid and was skipped ({error})")
            except Exception as error:
                self._warn("invalid", f"an event could not be prepared ({type(error).__name__})")
            self._finish(1, invalid=1)

    def _deliver(self, client: httpx2.Client, batch: list[bytes]) -> None:
        """Send until the server has answered for every event, or the exporter is stopped."""
        waiting = [batch]
        attempt = 0
        while waiting and not self._stop.is_set():
            current = waiting[0]
            retry_after = 0.0
            try:
                response = client.post(
                    "/v1/events",
                    content=b'{"events":[' + b",".join(current) + b"]}",
                    headers={"content-type": "application/json"},
                )
                status = response.status_code
                if status in (202, 207):
                    self._accepted(response, len(current))
                    waiting.pop(0)
                    attempt = 0
                    continue
                if status == 413 and len(current) > 1:
                    middle = len(current) // 2
                    waiting[:1] = [current[:middle], current[middle:]]
                    continue
                if status in (400, 413, 422):  # the same request can never succeed
                    self._warn(f"status {status}", f"the server refused a batch (HTTP {status})")
                    self._finish(len(current), rejected=len(current))
                    waiting.pop(0)
                    continue
                problem = f"HTTP {status}"
                retry_after = _seconds(response.headers.get("retry-after"))
            except Exception as error:  # mostly httpx2.HTTPError; whatever it is, keep the events
                problem = type(error).__name__
            self._warn(problem, f"cannot deliver events ({problem}); keeping them and retrying")
            delay = min(MAX_DELAY, 0.25 * 2 ** min(attempt, 10)) * random.uniform(0.5, 1)
            attempt += 1
            self._stop.wait(max(delay, retry_after))

    def _accepted(self, response: httpx2.Response, count: int) -> None:
        rejected = 0
        try:
            body = response.json()
            rejected = min(count, int(body["rejected"]))
            if rejected:
                codes = sorted({str(r["error"])[:40] for r in body["results"] if r["status"] == "rejected"})
                self._warn(f"rejected {codes}", f"the server rejected events: {', '.join(codes)}")
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            log.debug("unexpected response body")
        self._finish(count, sent=count - rejected, rejected=rejected)

    # -- shared state
    def _pending(self) -> int:
        return len(self._queue) + self._sending + (self._carried is not None)

    def _count(self, **changes: int) -> None:
        values = {name: getattr(self._stats, name) + n for name, n in changes.items()}
        self._stats = replace(self._stats, **values)

    def _finish(self, events: int, **changes: int) -> None:
        with self._changed:
            self._sending -= events
            self._count(**changes)
            self._changed.notify_all()

    def _warn(self, kind: str, message: str) -> None:
        """Once per kind of problem, so that a long outage does not flood the agent's log."""
        if kind not in self._warned:
            self._warned.add(kind)
            log.warning(message)


def _seconds(value: str | None) -> float:
    try:
        return min(MAX_RETRY_AFTER, max(0.0, float(value or 0)))
    except ValueError:
        return 0.0
