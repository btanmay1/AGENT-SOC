import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from pydantic import SecretStr

REDIS_DOWN = {"redis_url": SecretStr("redis://127.0.0.1:1/0")}


def rows(admin, org, columns="*", table="security_events"):
    return admin.execute(f"SELECT {columns} FROM {table} WHERE org_id = %s", (org.id,)).fetchall()


def test_event_is_stored_and_readable(org, new_event):
    agent = org.agent()
    event = new_event()
    response = agent.send(event)
    assert response.status_code == 202
    assert response.json()["stored"] == 1
    stored = org.user.get(f"/v1/events/{event['event_id']}").json()
    assert stored["agent_id"] == agent.id
    assert stored["reporter"] == "sdk"
    assert stored["enforcement_outcome"] == "not_enforced"
    assert stored["destination_host"] == "files.corp.example"
    assert stored["event"]["payload"]["arguments"]["body"] == "hello"
    assert org.user.get(f"/v1/agents/{agent.id}").json()["last_activity_at"] is not None


@pytest.mark.parametrize(
    "forged",
    [
        {"reporter": "gateway"},
        {"org_id": str(uuid.uuid4())},
        {"agent_id": str(uuid.uuid4())},
        {"enforcement_outcome": "blocked"},
        {"received_at": "2026-01-01T00:00:00Z"},
        {
            "payload": {
                "event_type": "gateway.decision",
                "call_id": "c",
                "tool_name": "t",
                "decision_id": str(uuid.uuid4()),
                "action_hash": "0" * 64,
                "outcome": "blocked",
                "reason_codes": ["x"],
            }
        },
    ],
    ids=lambda f: next(iter(f)),
)
def test_forged_server_fields_are_rejected(org, new_event, admin, forged):
    response = org.agent().send(new_event(**forged))
    assert response.status_code == 422
    assert response.json()["results"][0]["error"] == "invalid_event"
    assert rows(admin, org) == []
    assert len(rows(admin, org, table="dead_letters")) == 1


def test_duplicates_are_stored_once(org, new_event, admin):
    agent, event = org.agent(), new_event()
    first, second = agent.send(event), agent.send(event)
    assert (first.json()["stored"], second.json()["duplicates"]) == (1, 1)
    assert second.status_code == 202
    both = agent.send({"events": [e := new_event(), e]}).json()
    assert (both["stored"], both["duplicates"]) == (1, 1)
    assert len(rows(admin, org)) == 2


def test_concurrent_duplicates_are_stored_once(org, new_event, admin):
    agent = org.agent()
    session = str(uuid.uuid4())
    batch = {"events": [new_event(session_id=session, sequence=i) for i in range(20)]}
    backwards = {"events": batch["events"][::-1]}
    with ThreadPoolExecutor(8) as pool:
        responses = list(pool.map(agent.send, [batch, backwards] * 4))
    assert {r.status_code for r in responses} == {202}
    assert sum(r.json()["stored"] for r in responses) == 20
    assert len(rows(admin, org)) == 20


def test_changed_event_with_a_used_id_is_a_recorded_conflict(org, new_event, admin):
    agent, event = org.agent(), new_event()
    agent.send(event)
    changed = agent.send({**event, "sequence": 5})
    assert changed.status_code == 409
    assert org.agent().send({**event, "session_id": str(uuid.uuid4())}).status_code == 409
    assert rows(admin, org, "sequence") == [(0,)]
    letters = org.user.get("/v1/dead-letters").json()
    assert {(d["stage"], d["error_code"]) for d in letters} == {("conflict", "event_conflict")}
    actions = [e["action"] for e in org.user.get("/v1/audit/events").json()["items"]]
    assert actions.count("events.conflict") == 2


def test_agent_cannot_write_into_another_agents_session(org, new_event, admin):
    first, second = org.agent(), org.agent()
    event = new_event()
    first.send(event)
    response = second.send(new_event(session_id=event["session_id"]))
    assert response.status_code == 409
    assert response.json()["results"][0]["error"] == "session_conflict"
    assert len(rows(admin, org)) == 1


def test_mixed_batch_reports_each_event(org, new_event):
    good, bad = new_event(), new_event(sequence=-1)
    response = org.agent().send({"events": [good, bad, "nonsense", new_event()]})
    assert response.status_code == 207
    body = response.json()
    assert [r["status"] for r in body["results"]] == ["stored", "rejected", "rejected", "stored"]
    assert body["results"][1]["fields"] == ["sequence"]


def test_first_session_scope_stands(org, new_event, admin):
    agent, session = org.agent(), str(uuid.uuid4())

    def start(task, tools):
        payload = {"event_type": "session.start", "task": task, "allowed_tools": tools}
        assert agent.send(new_event(payload, session_id=session)).status_code == 202

    start("Summarise", ["file.read"])
    start("Do anything", ["file.read", "http.post"])
    agent.send(new_event({"event_type": "session.end", "status": "ok"}, session_id=session))
    [(scope, ended)] = rows(admin, org, "task_scope, ended_at", "agent_sessions")
    assert scope == {"task": "Summarise", "allowed_tools": ["file.read"]}
    assert ended is not None


def test_awkward_values(org, new_event, admin):
    agent = org.agent()

    def call(arguments, **more):
        payload = {
            "event_type": "tool.call",
            "call_id": "c",
            "tool_name": "t",
            "arguments": arguments,
            **more,
        }
        return agent.send(new_event(payload))

    # NUL cannot be stored, and must not be a way to stay out of the log.
    hidden = call({"a\x00b": "x\x00y"}, resource="/a\x00b")
    assert hidden.status_code == 202
    assert rows(admin, org, "resource") == [("/a\ufffdb",)]
    assert call({"n": 2**60}).json()["results"][0]["error"] == "number_out_of_range"
    assert call({"password": 2**60}).json()["results"][0]["error"] == "number_out_of_range"
    assert call({"a": ["x" * 30_000] * 5}).json()["results"][0]["error"] == "event_too_large"
    assert call({"url": "https://files.corp.example@evil.example/"}).status_code == 202
    assert agent.send(new_event(occurred_at="0001-01-01T00:00:00+05:30")).status_code == 422


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (b"", 400),
        (b"{", 400),
        (b'{"a": NaN}', 400),
        (b'{"a": "\\ud800"}', 400),
        (b"[" * 100_000, 400),
        (b"[]", 422),
        (b"{}", 422),
        (b"null", 422),
        (b'{"events": []}', 422),
        (b'{"events": 1}', 422),
    ],
)
def test_malformed_bodies(org, body, status):
    agent = org.agent()
    response = org.client.post("/v1/events", content=body, headers={"authorization": f"Bearer {agent.key}"})
    assert response.status_code == status


def test_limits(org, make_client, make_org, new_event):
    agent = org.agent()
    assert agent.send({"events": [new_event()] * 501}).status_code == 413

    small = make_org(make_client(max_body_bytes=2000)).agent()
    assert small.send({"events": [new_event()] * 20}).status_code == 413
    chunks = (b" " * 500 for _ in range(10))  # no Content-Length
    response = small._client.post("/v1/events", content=chunks, headers={"authorization": f"Bearer {small.key}"})
    assert response.status_code == 413

    limited = make_org(make_client(events_per_minute=3)).agent()
    assert limited.send({"events": [new_event() for _ in range(3)]}).status_code == 202
    refused = limited.send(new_event())
    assert refused.status_code == 429
    assert 0 < int(refused.headers["retry-after"]) <= 60


def test_backpressure(make_client, make_org, new_event):
    client = make_client(max_pending_events=2)
    agent, other = make_org(client).agent(), make_org(client).agent()
    client.app.state.services.ingestion._backlog.clear()
    assert agent.send({"events": [new_event(), new_event()]}).status_code == 202
    client.app.state.services.ingestion._backlog.clear()  # skip the one-second cache
    refused = agent.send(new_event())
    assert refused.status_code == 503
    assert refused.headers["retry-after"] == "5"
    assert other.send(new_event()).status_code == 202  # one tenant's backlog does not stop another


def test_events_survive_a_redis_outage(make_client, make_org, new_event, worker, admin):
    org = make_org(make_client(**REDIS_DOWN))
    event = new_event()
    assert org.agent().send(event).status_code == 202
    assert org.client.get("/readyz").json() == {"database": "ok", "redis": "unavailable"}
    assert rows(admin, org, "processing_status") == [("pending",)]
    worker.sweep()
    assert rows(admin, org, "processing_status") == [("processed",)]


# -- secrets

PLANTED = {
    "named": "Zebra-Quartz-9931",
    "pattern": "AKIA" + "QWERTYUIOPASDFGH",
    "nested": "sk-" + "planted0123456789abcdef",
    "unknown_field": "ghp_" + "Zz9" * 12,
    "invalid": "Marmalade-Falcon-7712",
}


def test_planted_secrets_are_stored_logged_and_returned_nowhere(org, new_event, admin, worker, server_logs):
    agent = org.agent()
    agent.send(
        new_event(
            {
                "event_type": "tool.call",
                "call_id": PLANTED["pattern"],
                "tool_name": "t " + PLANTED["pattern"],
                "resource": "https://x.example/?key=" + PLANTED["pattern"],
                "arguments": {
                    "password": PLANTED["named"],
                    "deep": [{"text": f"use {PLANTED['nested']} now"}],
                    PLANTED["pattern"]: 1,
                },
            }
        )
    )
    task = f"task {PLANTED['nested']}"
    agent.send(new_event({"event_type": "session.start", "task": task, "allowed_tools": [PLANTED["pattern"]]}))
    responses = [
        agent.send(new_event(**{PLANTED["unknown_field"]: 1})),
        agent.send(new_event(sequence=PLANTED["invalid"])),
        agent.send(new_event({"event_type": PLANTED["invalid"]})),
        org.user.post("/v1/agents", {"name": {"x": PLANTED["invalid"]}}),
        org.client.post("/v1/auth/login", json={"email": "a@b.example", "password": PLANTED["named"]}),
        org.client.get(f"/v1/events/{PLANTED['invalid']}?token={PLANTED['named']}"),
    ]
    assert all(r.status_code >= 400 for r in responses)
    worker.sweep()

    tables = [r[0] for r in admin.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")]
    stored = {t: json.dumps(admin.execute(f"SELECT to_jsonb(x) FROM {t} x").fetchall()) for t in tables}
    assert "[REDACTED:field:" in stored["event_payloads"]
    logs = server_logs.getvalue()
    assert '"logger": "app.request"' in logs
    places = {
        **stored,
        "logs": logs,
        "responses": "".join(r.text for r in responses),
        "events api": org.user.get("/v1/events").text + org.user.get("/v1/dead-letters").text,
    }
    assert "unhandled" not in places["logs"]
    found = [(where, name) for where, text in places.items() for name, s in PLANTED.items() if s in text]
    assert found == []


@pytest.mark.parametrize("mode", ["metadata_only", "none"])
def test_content_is_not_kept_when_capture_is_reduced(org, new_event, admin, worker, mode):
    org.user.request("PUT", "/v1/settings", {"payload_capture": mode, "retention_days": 5})
    agent = org.agent()
    event = new_event()
    agent.send(event)
    agent.send(new_event({"event_type": "user.request", "content": {"value": "hello"}, "source": {"kind": "user"}}))
    kept = rows(admin, org, "event", "event_payloads")
    assert len(kept) == (2 if mode == "metadata_only" else 0)
    assert "hello" not in str(kept)
    assert agent.send(event).json()["duplicates"] == 1
    worker.sweep()
    assert set(rows(admin, org, "processing_status")) == {("processed",)}
    assert "hello" not in org.user.get(f"/v1/events/{event['event_id']}").text


def test_unexpected_error_hides_details(client, monkeypatch, server_logs):
    def fail(*_):
        raise RuntimeError("Zebra-Quartz-9931")

    monkeypatch.setattr(type(client.app.state.services.auth), "login", fail)
    response = client.post("/v1/auth/login", json={"email": "a@b.example", "password": "x"})
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal"
    assert "Zebra" not in response.text + server_logs.getvalue()
    assert "RuntimeError" in server_logs.getvalue()


def test_openapi_describes_the_event_contract(client):
    spec = client.get("/openapi.json").json()
    assert "payload" in spec["components"]["schemas"]["ClientEvent"]["properties"]
    assert "ToolCall" in spec["components"]["schemas"]
