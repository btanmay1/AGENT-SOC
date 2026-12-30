"""Fixed-window rate limits in Redis, with an in-process fallback while Redis is down."""

import threading
import time

from redis import Redis
from redis.exceptions import RedisError

from .errors import RateLimited


class RateLimiter:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis
        self._local: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int, cost: int = 1) -> None:
        """Count `cost` against `key`; raise RateLimited when the window's limit is passed."""
        now = int(time.time())
        bucket = now // window
        name = f"asoc:rate:{key}:{bucket}"
        try:
            pipe = self._redis.pipeline()
            pipe.incrby(name, cost)
            pipe.expire(name, window * 2)
            used = int(pipe.execute()[0])
        except RedisError:
            used = self._hit_local(key, bucket, cost)
        if used > limit:
            raise RateLimited("too many requests", retry_after=(bucket + 1) * window - now)

    def _hit_local(self, key: str, bucket: int, cost: int) -> int:
        with self._lock:
            if len(self._local) > 10_000:
                self._local.clear()
            seen, used = self._local.get(key, (bucket, 0))
            used = used + cost if seen == bucket else cost
            self._local[key] = (bucket, used)
            return used
