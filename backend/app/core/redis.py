"""Redis carries event IDs and rate counters only. Losing it loses no evidence."""

import logging
from collections.abc import Iterable
from uuid import UUID

from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry

STREAM = "asoc:events"
GROUP = "pipeline"
STREAM_MAX = 100_000

log = logging.getLogger(__name__)


def connect(url: str, *, read_timeout: float = 0.5) -> Redis:
    # Fail fast and do not retry: every caller has a fallback.
    return Redis.from_url(
        url,
        socket_connect_timeout=0.5,
        socket_timeout=read_timeout,
        retry=Retry(NoBackoff(), 0),
        decode_responses=True,
    )


def publish(redis: Redis, org_id: UUID, event_ids: Iterable[UUID]) -> None:
    """Tell workers about committed events. On failure the worker's sweep finds them."""
    try:
        pipe = redis.pipeline(transaction=False)
        for event_id in event_ids:
            pipe.xadd(STREAM, {"org": str(org_id), "event": str(event_id)}, maxlen=STREAM_MAX, approximate=True)
        pipe.execute()
    except RedisError as error:
        log.warning("event hand-off failed; the sweep will pick these up", exc_info=error)
