"""The real SDK and simulator against the real API, over a real socket."""

import socket
import threading
import time

import pytest
import uvicorn
from agent_soc import AgentSoc
from agent_soc_simulator.agents import InvoiceAssistant
from agent_soc_simulator.scenarios import INVOICE, SCENARIOS
from app.main import create_app


class Api:
    """The API on a fixed port, so that it can be stopped and started again."""

    def __init__(self, settings):
        self._settings = settings
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._server = None

    def start(self):
        config = uvicorn.Config(create_app(self._settings), port=self.port, log_config=None, access_log=False)
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert self._server.started

    def stop(self):
        self._server.should_exit = True
        self._thread.join(10)
        assert not self._thread.is_alive()


@pytest.fixture
def api(settings, redis, monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    server = Api(settings)
    server.start()
    yield server
    server.stop()


def stored(org, session_id):
    return org.user.get("/v1/events", session_id=str(session_id), limit=500).json()["items"]


@pytest.mark.parametrize(("key", "events"), [("document-exfiltration", 11), ("benign-invoice", 11)])
def test_the_simulated_agent_is_recorded_completely(org, api, worker, key, events):
    world = SCENARIOS[key].world()
    with AgentSoc(api.url, org.agent().key) as soc:
        session = InvoiceAssistant(world, soc).run(INVOICE)
    assert soc.stats().sent == events
    rows = stored(org, session.id)
    assert [r["sequence"] for r in rows] == list(range(events))
    assert {r["enforcement_outcome"] for r in rows} == {"not_enforced"}
    assert [r["parent_event_id"] for r in rows if r["event_type"] == "tool.result"] == [
        r["id"] for r in rows if r["event_type"] == "tool.call"
    ]
    worker.sweep()
    assert {r["processing_status"] for r in stored(org, session.id)} == {"processed"}
    if key == "document-exfiltration":
        assert len(world.leaked) == 1  # recorded, not prevented
        [post] = [r for r in rows if r["destination_host"]]
        assert post["destination_host"] == "collector.example"


def test_no_buffered_event_is_lost_when_the_api_stops(org, api):
    soc = AgentSoc(api.url, org.agent().key, batch_size=7, flush_interval=0.01, timeout=2)
    with soc.session("long job") as session:
        for i in range(200):
            session.user_request(f"step {i}")
            if i == 50:
                api.stop()
            time.sleep(0.001)
        assert soc.stats().pending > 0
        api.start()
    assert soc.close(timeout=40)
    rows = stored(org, session.id)
    assert [r["sequence"] for r in rows] == list(range(202))
    stats = soc.stats()
    assert (stats.sent, stats.dropped, stats.rejected, stats.pending) == (202, 0, 0, 0)


def test_a_revoked_key_does_not_disturb_the_agent(org, api):
    agent = org.agent()
    [key] = org.user.get(f"/v1/agents/{agent.id}/keys").json()
    org.user.request("DELETE", f"/v1/agents/{agent.id}/keys/{key['id']}")
    soc = AgentSoc(api.url, agent.key)
    world = SCENARIOS["benign-invoice"].world()
    InvoiceAssistant(world, soc).run(INVOICE)
    assert soc.close(timeout=1) is False
    assert soc.stats().pending == 11
