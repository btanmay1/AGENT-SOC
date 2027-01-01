import json
import threading

import httpx2
import pytest
from agent_soc import AgentSoc
from agent_soc_contract import ClientEvent

KEY = "asoc_0123456789ab_test"


class FakeServer:
    """Answers like the real API, and checks every event against the contract."""

    def __init__(self):
        self.events = []
        self.requests = []
        self.replies = []  # used up first: a status, a (status, headers) pair, or an exception
        self.always = None
        self._lock = threading.Lock()

    def handle(self, request):
        with self._lock:
            self.requests.append(request)
            reply = self.replies.pop(0) if self.replies else self.always
            if isinstance(reply, Exception):
                raise reply
            if reply is not None:
                status, headers = reply if isinstance(reply, tuple) else (reply, {})
                return httpx2.Response(status, headers=headers)
            batch = json.loads(request.content)["events"]
            for event in batch:
                ClientEvent.model_validate(event)
            self.events += batch
            return httpx2.Response(202, json={"rejected": 0, "results": []})

    @property
    def payloads(self):
        return [e["payload"] for e in self.events]

    def types(self):
        return [p["event_type"] for p in self.payloads]


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def make_soc(server):
    opened = []

    def make(**options):
        options = {"flush_interval": 0.01, **options}
        soc = AgentSoc("https://soc.example", KEY, transport=httpx2.MockTransport(server.handle), **options)
        opened.append(soc)
        return soc

    yield make
    for soc in opened:
        soc.close(timeout=0)


@pytest.fixture
def soc(make_soc):
    return make_soc()
