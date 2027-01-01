import json
import os
import subprocess
import sys
import threading
import time

import httpx2
import pytest

DOWN = httpx2.ConnectError("refused")


def record(soc, count):
    with soc.session("t") as session:
        for i in range(count - 2):
            session.user_request(str(i))


def test_batches_and_order(make_soc, server):
    soc = make_soc(batch_size=10, flush_interval=5)
    record(soc, 35)
    assert soc.flush()
    assert max(len(json.loads(r.content)["events"]) for r in server.requests) == 10
    assert len(server.requests) == 4
    assert [e["sequence"] for e in server.events] == list(range(35))


def test_events_are_sent_without_an_explicit_flush(soc, server):
    record(soc, 3)
    deadline = time.monotonic() + 5
    while len(server.events) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(server.events) == 3


@pytest.mark.parametrize("failure", [DOWN, httpx2.ReadTimeout("slow"), 500, 503, 401, 429, 302])
def test_failures_are_retried_with_the_same_events(soc, server, failure, caplog):
    server.replies = [failure, failure]
    record(soc, 3)
    assert soc.flush()
    assert [e["sequence"] for e in server.events] == [0, 1, 2]
    first, second = (json.loads(r.content)["events"] for r in server.requests[:2])
    assert first == second  # same event IDs, so the server can recognise repeats
    assert soc.stats().sent == 3
    assert caplog.text.count("keeping them and retrying") == 1


def test_retry_after_is_respected(soc, server):
    server.replies = [(503, {"retry-after": "1"})]
    started = time.monotonic()
    record(soc, 2)
    assert soc.flush()
    assert time.monotonic() - started >= 1


def test_redirects_are_not_followed(soc, server):
    server.replies = [(307, {"location": "https://evil.example/"})]
    record(soc, 2)
    soc.flush()
    assert {r.url.host for r in server.requests} == {"soc.example"}


def test_a_batch_that_is_too_large_is_split(make_soc, server):
    soc = make_soc(batch_size=8, flush_interval=5)
    server.replies = [413, 413]
    record(soc, 8)
    assert soc.flush()
    assert [e["sequence"] for e in server.events] == list(range(8))


def test_a_refused_batch_does_not_block_later_ones(soc, server):
    server.replies = [400]
    record(soc, 2)
    soc.flush()
    refused = soc.stats().rejected
    assert refused >= 1
    record(soc, 2)
    soc.flush()
    assert soc.stats().sent == 4 - refused


def test_rejected_events_are_counted(make_soc, server, caplog):
    def reply(request):
        n = len(json.loads(request.content)["events"])
        results = [{"status": "rejected", "error": "session_conflict"}] + [{"status": "stored"}] * (n - 1)
        return httpx2.Response(207, json={"rejected": 1, "results": results})

    server.handle = reply
    soc = make_soc(flush_interval=1)
    record(soc, 4)
    soc.flush()
    assert (soc.stats().sent, soc.stats().rejected) == (3, 1)
    assert "session_conflict" in caplog.text


def test_a_full_buffer_drops_model_calls_first(make_soc, server, caplog):
    server.always = DOWN
    soc = make_soc(max_buffered_events=10, batch_size=1)
    with soc.session("t") as session:
        for _ in range(4):
            with session.model("p", "m"):
                pass
        for _ in range(8):
            session.user_request("x")
        stats = soc.stats()
        assert (stats.recorded, stats.dropped, stats.pending) == (13, 3, 10)
        server.always = None
    assert soc.flush()
    assert server.types().count("user.request") == 8
    assert caplog.text.count("buffer is full") == 1
    numbers = [e["sequence"] for e in server.events]
    assert numbers == sorted(numbers)
    assert len(numbers) < max(numbers) + 1  # the loss is visible as gaps


def test_recording_is_quick_while_the_server_hangs(make_soc, server):
    release = threading.Event()

    def hang(_):
        release.wait(10)
        return httpx2.Response(202, json={"rejected": 0, "results": []})

    server.handle = hang
    soc = make_soc()
    started = time.monotonic()
    record(soc, 1000)
    assert time.monotonic() - started < 1
    assert soc.flush(timeout=0.05) is False
    release.set()


def test_close(make_soc, server):
    soc = make_soc(flush_interval=60)
    record(soc, 3)
    assert soc.close() is True
    assert len(server.events) == 3
    record(soc, 2)  # quietly dropped
    assert soc.stats().dropped == 2
    assert soc.close() is True


def test_close_gives_up_when_the_server_is_down(make_soc, server, caplog):
    server.always = DOWN
    soc = make_soc()
    record(soc, 3)
    started = time.monotonic()
    assert soc.close(timeout=0.1) is False
    assert time.monotonic() - started < 2
    assert "closed with 3 undelivered events" in caplog.text


SCRIPT = """
import http.server, json, os, sys, threading
sys.path.insert(0, os.getcwd())
got = []
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        got.extend(e["payload"]["event_type"] for e in body["events"])
        print(len(body["events"]), os.getpid(), flush=True)
        self.send_response(202); self.send_header("content-length", "2"); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
from agent_soc import AgentSoc
soc = AgentSoc(f"http://127.0.0.1:{server.server_port}", "asoc_a_b", flush_interval=60)
with soc.session("t") as session:
    session.user_request("x")
"""


def run_script(extra):
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    done = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", SCRIPT + extra], capture_output=True, text=True, timeout=30, env=env
    )
    assert done.returncode == 0, done.stderr
    return [int(line.split()[0]) for line in done.stdout.splitlines()]


def test_events_are_delivered_when_the_program_ends():
    assert run_script("") == [3]


def test_a_forked_child_does_not_send_the_parents_events():
    extra = """
pid = os.fork()
if pid == 0:
    with soc.session("child"):
        pass
    assert soc.flush(5)
    os._exit(0)
os.waitpid(pid, 0)
"""
    assert sorted(run_script(extra)) == [2, 3]
