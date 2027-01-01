import json

import pytest
from agent_soc.otel import AgentSocSpanExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.trace import Status, StatusCode


@pytest.fixture
def tracer(soc):
    provider = TracerProvider()
    exporter = AgentSocSpanExporter(soc, agent="a", resource_argument={"http.post": "url"})
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    yield provider.get_tracer("test")
    provider.shutdown()


def by_type(server):
    return {e["payload"]["event_type"]: e for e in server.events}


@pytest.mark.parametrize("encode", [json.dumps, lambda x: x], ids=["json string", "object"])
def test_agent_model_and_tool_spans(tracer, soc, server, encode):
    arguments = {"url": "https://a.example", "password": "hunter2hunter2"}
    run = {"gen_ai.operation.name": "invoke_agent", "gen_ai.conversation.id": "c1", "gen_ai.agent.name": "bot"}
    chat = {
        "gen_ai.operation.name": "chat",
        "gen_ai.conversation.id": "c1",
        "gen_ai.provider.name": "example",
        "gen_ai.request.model": "m",
        "gen_ai.response.model": "m-1",
        "gen_ai.usage.input_tokens": 10,
        "gen_ai.usage.output_tokens": 3,
    }
    with tracer.start_as_current_span("invoke_agent bot", attributes=run):
        with tracer.start_as_current_span("chat m", attributes=chat):
            pass
        with tracer.start_as_current_span("execute_tool http.post") as span:
            span.set_attribute("gen_ai.operation.name", "execute_tool")
            span.set_attribute("gen_ai.conversation.id", "c1")
            span.set_attribute("gen_ai.tool.name", "http.post")
            span.set_attribute("gen_ai.tool.call.id", "call-7")
            span.set_attribute("gen_ai.tool.call.arguments", encode(arguments))
            span.set_attribute("gen_ai.tool.call.result", encode({"status": 200}))
    soc.flush()
    found = by_type(server)
    assert set(found) == {"session.start", "session.end", "model.invocation", "tool.call", "tool.result"}
    assert len({e["session_id"] for e in server.events}) == 1
    assert sorted(e["sequence"] for e in server.events) == list(range(5))

    model = found["model.invocation"]["payload"]
    assert (model["response_model"], model["input_tokens"], model["output_tokens"]) == ("m-1", 10, 3)
    call, answer = found["tool.call"], found["tool.result"]
    assert call["payload"]["call_id"] == answer["payload"]["call_id"] == "call-7"
    assert call["payload"]["resource"] == "https://a.example"
    assert call["payload"]["arguments"]["password"].startswith("[REDACTED")
    assert json.loads(answer["payload"]["output"]["value"]) == {"status": 200}
    assert call["parent_event_id"] == found["session.start"]["event_id"]
    assert answer["parent_event_id"] == call["event_id"]
    assert call["trace_id"] == found["session.end"]["trace_id"]


def test_failed_tool(tracer, soc, server):
    attributes = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "t", "error.type": "TimeoutError"}
    with tracer.start_as_current_span("execute_tool t", attributes=attributes) as span:
        span.set_status(Status(StatusCode.ERROR, "too slow"))
    soc.flush()
    answer = by_type(server)["tool.result"]["payload"]
    assert (answer["status"], answer["error"]) == ("error", {"type": "TimeoutError", "message": "too slow"})


def test_other_and_broken_spans_are_ignored(tracer, soc, server):
    with tracer.start_as_current_span("GET /", attributes={"http.request.method": "GET"}):
        pass
    bad = {"gen_ai.operation.name": "chat", "gen_ai.usage.input_tokens": "many"}
    with tracer.start_as_current_span("chat", attributes=bad):
        pass
    assert soc.flush()
    assert server.events == []
    assert soc.stats().invalid == 1


def test_two_agents_can_share_a_conversation_id(make_soc, server):
    soc = make_soc()
    for agent in ("a", "b"):
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(AgentSocSpanExporter(soc, agent=agent)))
        attributes = {"gen_ai.operation.name": "chat", "gen_ai.conversation.id": "shared"}
        provider.get_tracer("t").start_span("chat", attributes=attributes).end()
    soc.flush()
    assert len({e["session_id"] for e in server.events}) == 2


def test_sdk_events_carry_the_current_trace(soc, server):
    provider = TracerProvider()
    with provider.get_tracer("t").start_as_current_span("work") as span, soc.session("t"):
        expected = f"{span.get_span_context().trace_id:032x}"
    soc.flush()
    assert {e["trace_id"] for e in server.events} == {expected}
