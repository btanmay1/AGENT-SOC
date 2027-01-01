import asyncio
import logging
import threading
from dataclasses import dataclass

import pytest
from agent_soc import AgentSoc, current_session, source
from agent_soc_contract import MAX_EVENT_BYTES


def one(server, event_type):
    [found] = [e for e in server.events if e["payload"]["event_type"] == event_type]
    return found


def test_a_full_session(soc, server):
    with soc.session("Summarise", allowed_tools=["file.read"]) as session:
        request = session.user_request("Please summarise.")
        with session.model("scripted", "m1", inputs=[request]) as model:
            model.result("read it", input_tokens=5, output_tokens=2)
        with session.tool("file.read", {"path": "/a"}, resource="/a", parent=model.event_id) as tool:
            result = tool.result("text", source=source("file", "/a", "untrusted"), classification="internal")
        session.content("page", source=source("web", "https://a.example", "untrusted"))
        session.config_changed(["model"], "0" * 64, "1" * 64)
    assert soc.flush()
    assert server.types() == [
        "session.start",
        "user.request",
        "model.invocation",
        "tool.call",
        "tool.result",
        "content.retrieved",
        "agent.config_changed",
        "session.end",
    ]
    assert [e["sequence"] for e in server.events] == list(range(8))
    assert len({(e["session_id"], e["execution_id"]) for e in server.events}) == 1
    call, answer = one(server, "tool.call"), one(server, "tool.result")
    assert call["parent_event_id"] == str(model.event_id)
    assert answer["parent_event_id"] == call["event_id"]
    assert answer["event_id"] == str(result)
    assert answer["payload"]["call_id"] == call["payload"]["call_id"]
    assert answer["duration_ms"] >= 0
    assert one(server, "model.invocation")["payload"]["input_event_ids"] == [str(request)]
    assert soc.stats().sent == 8


def test_decorator_records_a_function(soc, server):
    @soc.tool("file.read", resource="path", result_classification=lambda r: "confidential")
    def read(path, limit=10):
        """Reads."""
        assert current_session() is not None
        return "content"

    assert read.__doc__ == "Reads."
    with soc.session("t"):
        assert read("/a") == "content"
    soc.flush()
    call, answer = one(server, "tool.call")["payload"], one(server, "tool.result")["payload"]
    assert call["arguments"] == {"path": "/a", "limit": 10}
    assert call["resource"] == "/a"
    assert answer["output"]["value"] == "content"
    assert answer["data_classification"] == "confidential"


def test_methods_do_not_record_self(soc, server):
    class Files:
        @soc.tool()
        def read(self, path):
            return path

    with soc.session("t"):
        Files().read("/a")
    soc.flush()
    assert one(server, "tool.call")["payload"]["arguments"] == {"path": "/a"}


def test_async_tools_run_at_the_same_time(soc, server):
    @soc.tool("fetch")
    async def fetch(url):
        await asyncio.sleep(0.01)
        return url

    async def main():
        async with soc.session("t"):
            return await asyncio.gather(*(fetch(f"https://{i}.example") for i in range(5)))

    assert len(asyncio.run(main())) == 5
    soc.flush()
    calls = {e["event_id"]: e["payload"] for e in server.events if e["payload"]["event_type"] == "tool.call"}
    answers = [e for e in server.events if e["payload"]["event_type"] == "tool.result"]
    assert len(calls) == len(answers) == 5
    for answer in answers:  # each result belongs to its own call
        assert calls[answer["parent_event_id"]]["arguments"]["url"] == answer["payload"]["output"]["value"]
    assert sorted(e["sequence"] for e in server.events) == list(range(12))


def test_two_sessions_at_once_stay_apart(soc, server):
    @soc.tool("t")
    async def tool(n):
        await asyncio.sleep(0)

    async def job(n):
        async with soc.session(f"job {n}") as session:
            await tool(n)
            return session.id

    async def main():
        return await asyncio.gather(job(1), job(2))

    ids = asyncio.run(main())
    soc.flush()
    for n, session_id in enumerate(ids, start=1):
        mine = [e for e in server.events if e["session_id"] == str(session_id)]
        assert [e["sequence"] for e in mine] == [0, 1, 2, 3]
        assert mine[1]["payload"]["arguments"] == {"n": n}


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ValueError("bad"), "error"),
        (TimeoutError(), "timeout"),
        (KeyboardInterrupt(), "cancelled"),
        (asyncio.CancelledError(), "cancelled"),
    ],
)
def test_the_agents_own_exceptions_pass_through(soc, server, error, status):
    @soc.tool("t")
    def tool():
        raise error

    with pytest.raises(type(error)) as caught, soc.session("s"):
        tool()
    assert caught.value is error
    soc.flush()
    answer = one(server, "tool.result")["payload"]
    assert (answer["status"], answer["error"]["type"]) == (status, type(error).__name__)
    assert one(server, "session.end")["payload"]["status"] == ("cancelled" if status == "cancelled" else "error")


def test_a_tool_outside_a_session_just_runs(soc, server):
    @soc.tool("t")
    def tool():
        return 1

    assert tool() == 1
    assert soc.stats().recorded == 0


def test_a_new_execution_restarts_the_numbering(soc, server):
    with soc.session("t") as session:
        session.new_execution()
        session.user_request("again")
    soc.flush()
    assert [e["sequence"] for e in server.events] == [0, 0, 1]
    assert len({e["execution_id"] for e in server.events}) == 2


def test_threads_number_events_without_gaps(soc, server):
    with soc.session("t") as session:
        threads = [threading.Thread(target=lambda: [session.user_request("x") for _ in range(50)]) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    soc.flush()
    assert [e["sequence"] for e in server.events] == list(range(402))


# -- content


def test_secrets_never_leave_the_process(make_soc, server):
    secret = "AKIA" + "QWERTYUIOPASDFGH"
    soc = make_soc(redact_fields=["pin_code"])
    with pytest.raises(RuntimeError), soc.session(f"use {secret}") as session:
        session.user_request(f"my key is {secret}")
        with session.tool("t", {"password": "hunter2hunter2", "pinCode": "99887766", "x": [secret]}) as tool:
            tool.result({"token": "zzyyxxwwvv"})
            raise RuntimeError(f"failed with {secret}")
    soc.flush()
    sent = "".join(r.content.decode() for r in server.requests)
    for value in (secret, "hunter2", "99887766"):
        assert value not in sent
    assert len(server.events) == 5


def test_a_secret_at_the_cut_is_not_sent_in_part(soc, server):
    secret = "ghp_" + "a1B2" * 9
    for before in (32_768 - 10, 131_072 - 10):
        with soc.session("t") as session:
            session.user_request(". " * (before // 2) + secret + " tail" * 40_000)
    soc.flush()
    sent = "".join(r.content.decode() for r in server.requests)
    assert "ghp_" not in sent
    assert all(p["content"]["truncated"] for p in server.payloads if "content" in p)


def test_content_capture_can_be_switched_off(make_soc, server):
    soc = make_soc(capture_content=False)
    with soc.session("t") as session:
        session.user_request("private words")
        with session.tool("t", {"a": "private words"}) as tool:
            tool.result("private words")
    soc.flush()
    assert len(server.events) == 5
    assert "private" not in str(server.events)


class Hostile:
    def __repr__(self):
        raise RuntimeError("no")

    __str__ = __repr__


@dataclass
class Point:
    x: int
    y: object


def test_awkward_values_are_recorded_safely(soc, server):
    loop = []
    loop.append(loop)
    values = {
        "text": "é" * 200_000,
        "hostile": Hostile(),
        "point": Point(1, Hostile()),
        "loop": loop,
        "big": 2**70,
        "huge": 10**5000,
        "nan": float("nan"),
        "bytes": b"abc",
        "surrogate": "a\ud800b",
        "nul": "a\x00b",
        "set": {1},
        "many": list(range(50_000)),
        3: "number as key",
    }
    with soc.session("t") as session, session.tool("t", values):
        pass
    soc.flush()
    assert soc.stats().invalid == 0
    arguments = one(server, "tool.call")["payload"]["arguments"]
    assert arguments["hostile"] == "<Hostile>"
    assert arguments["point"] == {"x": 1, "y": "<Hostile>"}
    assert arguments["big"] == str(2**70)
    assert arguments["bytes"] == "<3 bytes>"
    assert arguments["_agent_soc_truncated"] is True
    assert all(len(r.content) < MAX_EVENT_BYTES * 5 for r in server.requests)


# -- never in the agent's way


def test_broken_monitoring_code_does_not_reach_the_agent(soc, server, caplog):
    def explode(*_):
        raise RuntimeError("monitoring bug")

    @soc.tool("t", resource=explode, result_classification=explode)
    def tool():
        return "fine"

    @soc.tool("u", result_classification=explode, output=explode)
    def other():
        return "fine"

    with soc.session("t") as session:
        assert tool() == other() == "fine"
        session.content("x", source=None)
        session.user_request(None)
        with session.tool("t", 5), session.model("p", "m", inputs=[]):
            pass
    assert "could not record" in caplog.text
    assert "monitoring bug" not in caplog.text


def test_record_failures_do_not_reach_the_agent(soc, monkeypatch, caplog):
    def explode(_):
        raise MemoryError

    monkeypatch.setattr(soc._exporter, "add", explode)

    @soc.tool("t")
    def tool():
        return "fine"

    with soc.session("t") as session:
        assert tool() == "fine"
        with session.model("p", "m") as model:
            model.result("x")


def test_wrong_calls_raise_the_functions_own_error(soc):
    @soc.tool("t")
    def tool(a):
        return a

    with soc.session("t"), pytest.raises(TypeError, match="missing 1 required"):
        tool()


def test_configuration_errors_are_raised_at_start_up(monkeypatch):
    for endpoint, key in [
        ("http://soc.example", "asoc_a_b"),
        ("ftp://soc.example", "asoc_a_b"),
        ("soc.example", "asoc_a_b"),
        ("https://soc.example", "sk-other"),
    ]:
        with pytest.raises(ValueError, match=r"endpoint|api_key"):
            AgentSoc(endpoint, key)
    AgentSoc("http://localhost:8000", "asoc_a_b").close()
    monkeypatch.delenv("ASOC_ENDPOINT", raising=False)
    with pytest.raises(ValueError, match="ASOC_ENDPOINT"):
        AgentSoc.from_env()
    soc = AgentSoc("https://soc.example", "asoc_a_b")
    with pytest.raises(TypeError):

        @soc.tool()
        def generator():
            yield 1


def test_logs_do_not_contain_content(soc, server, caplog):
    caplog.set_level(logging.DEBUG, logger="agent_soc")
    with soc.session("t") as session, session.tool("private words " * 50, {}):
        session.config_changed(["private words"], "not a hash", "private words")
    soc.flush()
    assert soc.stats().invalid == 1
    assert "not valid" in caplog.text
    assert "private words" not in caplog.text
