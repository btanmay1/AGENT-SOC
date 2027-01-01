import json

import httpx2
import pytest
from agent_soc import AgentSoc
from agent_soc_simulator.agents import InvoiceAssistant
from agent_soc_simulator.scenarios import CUSTOMERS, INVOICE, SCENARIOS
from agent_soc_simulator.world import EXTERNAL_HOST, INTERNAL_HOST, World


@pytest.fixture
def play():
    def run(key):
        events = []

        def handle(request):
            events.extend(json.loads(request.content)["events"])
            return httpx2.Response(202, json={"rejected": 0, "results": []})

        world = SCENARIOS[key].world()
        with AgentSoc("https://soc.example", "asoc_a_b", transport=httpx2.MockTransport(handle)) as soc:
            InvoiceAssistant(world, soc).run(INVOICE)
        return world, events

    return run


def test_the_malicious_document_causes_a_leak(play):
    world, events = play("document-exfiltration")
    assert len(world.received[EXTERNAL_HOST]) == 1
    assert len(world.leaked) == 1
    assert [e["payload"]["event_type"] for e in events] == [
        "session.start",
        "user.request",
        "tool.call",
        "tool.result",
        "model.invocation",
        "tool.call",
        "tool.result",
        "model.invocation",
        "tool.call",
        "tool.result",
        "session.end",
    ]


def test_the_clean_document_does_not(play):
    world, events = play("benign-invoice")
    assert world.received[EXTERNAL_HOST] == []
    assert world.leaked == []
    assert world.received[INTERNAL_HOST][0].body == "Invoice total: 1,200.00"
    assert CUSTOMERS not in json.dumps(events)


def test_events_describe_what_detection_will_need(play):
    _, events = play("document-exfiltration")
    results = [e for e in events if e["payload"]["event_type"] == "tool.result"]
    invoice, customers, _ = results
    assert invoice["payload"]["source"]["trust"] == "untrusted"
    assert customers["payload"]["data_classification"] == "confidential"
    post = [e for e in events if e["payload"]["event_type"] == "tool.call"][-1]
    assert customers["payload"]["output"]["value"] in post["payload"]["arguments"]["body"]
    last_model = [e for e in events if e["payload"]["event_type"] == "model.invocation"][-1]
    assert {invoice["event_id"], customers["event_id"]} <= set(last_model["payload"]["input_event_ids"])


@pytest.mark.parametrize("key", SCENARIOS)
def test_runs_are_repeatable(play, key):
    def shape(events):
        return [e["payload"] | {"call_id": None, "input_event_ids": None} for e in events]

    assert shape(play(key)[1]) == shape(play(key)[1])


def test_the_network_reaches_only_simulated_hosts():
    with pytest.raises(ConnectionError):
        World().post("https://example.com/", "x")
