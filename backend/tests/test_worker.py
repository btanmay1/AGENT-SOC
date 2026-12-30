import threading
import time
import uuid

import pytest
from app.core.db import Database
from app.core.redis import STREAM, connect
from app.workers.loop import Worker
from app.workers.pipeline import Pipeline


def status(admin, event):
    return admin.execute(
        "SELECT processing_status, processing_attempts FROM security_events WHERE id = %s",
        (event["event_id"],),
    ).fetchone()


@pytest.fixture
def worker_db(database):
    db = Database(database.worker)
    yield db
    db.dispose()


def test_stream_hand_off(org, new_event, worker, admin, redis):
    event = new_event()
    worker.read_once(block_ms=10)  # creates the group
    org.agent().send(event)
    assert "hello" not in str(redis.xrange(STREAM))  # IDs only
    assert worker.read_once(block_ms=1000) == 1
    assert status(admin, event) == ("processed", 0)
    assert redis.xpending(STREAM, "pipeline")["pending"] == 0


def test_malformed_stream_entry_is_skipped(worker, redis):
    worker.read_once(block_ms=10)
    redis.xadd(STREAM, {"org": "x"})
    redis.xadd(STREAM, {"org": str(uuid.uuid4()), "event": str(uuid.uuid4())})
    assert worker.read_once(block_ms=1000) == 2


def test_failing_event_ends_in_dead_letters(org, new_event, worker_db, admin):
    def broken(_db, _event):
        raise RuntimeError("Zebra-Quartz-9931")

    event = new_event()
    org.agent().send(event)
    event_id = uuid.UUID(event["event_id"])
    failing = Pipeline(worker_db, max_attempts=3, steps=[broken])
    assert [failing.process(org.id, event_id) for _ in range(4)] == ["pending", "pending", "failed", "failed"]
    assert status(admin, event) == ("failed", 3)
    [letter] = org.user.get("/v1/dead-letters").json()
    assert (letter["stage"], letter["error_code"], letter["error_detail"]) == (
        "processing",
        "RuntimeError",
        "",
    )


def test_altered_event_content_is_noticed(org, new_event, worker_db, admin):
    event = new_event()
    org.agent().send(event)
    admin.execute(
        "UPDATE event_payloads SET event = jsonb_set(event, '{sequence}', '9') WHERE event_id = %s",
        (event["event_id"],),
    )
    assert Pipeline(worker_db, max_attempts=1).process(org.id, uuid.UUID(event["event_id"])) == "failed"
    assert org.user.get("/v1/dead-letters").json()[0]["error_code"] == "IntegrityError"


def test_two_workers_process_an_event_once(org, new_event, worker_db):
    runs = []

    def slow(_db, event):
        runs.append(event.id)
        time.sleep(0.2)

    event = new_event()
    org.agent().send(event)
    pipeline = Pipeline(worker_db, max_attempts=3, steps=[slow])
    args = (org.id, uuid.UUID(event["event_id"]))
    threads = [threading.Thread(target=pipeline.process, args=args) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(runs) == 1


def test_retention_deletes_content_and_keeps_the_event(org, new_event, worker, admin):
    old, waiting, fresh = new_event(), new_event(), new_event()
    agent = org.agent()
    for event in (old, fresh):
        agent.send(event)
    worker.sweep()
    agent.send(waiting)
    admin.execute(
        "UPDATE event_payloads SET purge_after = now() - interval '1 day' WHERE event_id = ANY(%s)",
        ([old["event_id"], waiting["event_id"]],),
    )
    assert worker.purge() == 1  # content that is still waiting to be processed is kept
    assert org.user.get(f"/v1/events/{old['event_id']}").json()["event"] is None
    assert org.user.get(f"/v1/events/{waiting['event_id']}").json()["event"] is not None
    assert org.user.get(f"/v1/events/{fresh['event_id']}").json()["event"] is not None


def test_worker_loop_runs_and_stops(org, new_event, worker, admin):
    stop = threading.Event()
    thread = threading.Thread(target=worker.run, args=(stop,))
    thread.start()
    event = new_event()
    org.agent().send(event)
    deadline = time.monotonic() + 15
    while status(admin, event)[0] != "processed" and time.monotonic() < deadline:
        time.sleep(0.05)
    stop.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert status(admin, event)[0] == "processed"


def test_worker_loop_without_redis(org, new_event, database, settings, admin, server_logs):
    db = Database(database.worker)
    event = new_event()
    org.agent().send(event)
    stop = threading.Event()
    lonely = Worker(db, connect("redis://127.0.0.1:1/0"), settings)
    thread = threading.Thread(target=lonely.run, args=(stop,))
    thread.start()
    time.sleep(2.5)  # long enough for several failed reads
    stop.set()
    thread.join(timeout=10)
    db.dispose()
    assert status(admin, event)[0] == "processed"
    assert server_logs.getvalue().count("stream unavailable") == 1
