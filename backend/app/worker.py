"""Entry point: python -m app.worker"""

import signal
import threading

from app.core import logging as logs
from app.core.config import Settings
from app.core.db import Database
from app.core.redis import connect
from app.workers.loop import READ_BLOCK_MS, Worker


def main() -> None:
    settings = Settings()
    logs.configure(settings.log_level)
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    db = Database(settings.database_url.get_secret_value())
    redis = connect(settings.redis_url.get_secret_value(), read_timeout=READ_BLOCK_MS / 1000 + 2)
    try:
        Worker(db, redis, settings).run(stop)
    finally:
        db.dispose()
        redis.close()


if __name__ == "__main__":
    main()
