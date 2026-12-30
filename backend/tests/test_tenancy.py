"""Acceptance test 10: one tenant cannot access another tenant's data."""

import uuid

import psycopg
import pytest


@pytest.fixture
def two(make_org, new_event):
    a, b = make_org(), make_org()
    for org in (a, b):
        org.bot = org.agent()
        org.event = new_event()
        assert org.bot.send(org.event).status_code == 202
        org.tool = org.user.post("/v1/tools", {"name": "t", "action_class": "read"}).json()
        org.bot.send({**new_event(), "sequence": -1})  # one dead letter each
    return a, b


def test_api_never_shows_another_tenants_data(two):
    a, b = two
    for path in ("/v1/agents", "/v1/events", "/v1/tools", "/v1/dead-letters", "/v1/audit/events"):
        response = a.user.get(path)
        assert response.status_code == 200
        assert response.json()
        for theirs in (b.id, b.bot.id, b.event["event_id"], b.tool["id"], b.user.info["user_id"]):
            assert str(theirs) not in response.text, path


def test_another_tenants_ids_do_not_exist(two):
    a, b = two
    theirs = f"/v1/agents/{b.bot.id}"
    mine = f"/v1/agents/{a.bot.id}"
    [key] = b.user.get(f"{theirs}/keys").json()
    for method, path, body in [
        ("GET", theirs, None),
        ("PATCH", theirs, {"status": "suspended"}),
        ("POST", f"{theirs}/keys", {}),
        ("GET", f"{theirs}/keys", None),
        ("DELETE", f"{theirs}/keys/{key['id']}", None),
        ("DELETE", f"{mine}/keys/{key['id']}", None),
        ("GET", f"{theirs}/permissions", None),
        ("POST", f"{theirs}/permissions", {"tool_id": a.tool["id"], "effect": "allow"}),
        ("POST", f"{mine}/permissions", {"tool_id": b.tool["id"], "effect": "allow"}),
        ("GET", f"/v1/events/{b.event['event_id']}", None),
    ]:
        assert a.user.request(method, path, body).status_code == 404, (method, path)
    assert a.user.get("/v1/events", agent_id=b.bot.id).json()["items"] == []
    assert a.user.get("/v1/events", session_id=b.event["session_id"]).json()["items"] == []
    assert b.bot.send(b.event).status_code == 202  # their key still works


def test_another_tenants_event_id_reveals_nothing(two):
    a, b = two
    assert a.bot.send(b.event).json()["stored"] == 1
    assert b.user.get(f"/v1/events/{b.event['event_id']}").json()["agent_id"] == b.bot.id


@pytest.fixture
def as_role(database):
    opened = []

    def connect(role):
        c = psycopg.connect(getattr(database, role).replace("+psycopg", ""), autocommit=True)
        opened.append(c)
        return c

    yield connect
    for c in opened:
        c.close()


@pytest.mark.parametrize("role", ["api", "worker"])
def test_database_hides_rows_without_a_tenant(two, admin, as_role, role):
    """Even if application code forgets the tenant completely."""
    connection = as_role(role)
    tables = admin.execute(
        "SELECT table_name FROM information_schema.columns WHERE table_schema = 'public'"
        " AND column_name = 'org_id' AND table_name <> 'user_sessions'"
    ).fetchall()
    assert len(tables) == 11
    for (table,) in tables:
        try:
            assert connection.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), table
        except psycopg.errors.InsufficientPrivilege:
            assert role == "worker" or table.startswith("x"), table


def refused(connection, org, statement, params, error):
    with pytest.raises(error), connection.transaction():
        connection.execute("SELECT set_config('app.org_id', %s, true)", (str(org.id),))
        connection.execute(statement, params)


INSERT = (
    "INSERT INTO security_events (id, org_id, agent_id, session_id, execution_id, sequence, event_type,"
    " schema_version, reporter, occurred_at, enforcement_outcome, content_hash)"
    " VALUES (gen_random_uuid(), %s, %s, %s, gen_random_uuid(), 0, 'x', '1.0', %s, now(), %s, sha256('x'))"
)


def test_database_refuses_cross_tenant_writes(two, as_role):
    a, b = two
    api = as_role("api")
    privilege, foreign_key = psycopg.errors.InsufficientPrivilege, psycopg.errors.ForeignKeyViolation
    session_a, session_b = a.event["session_id"], b.event["session_id"]
    refused(api, a, INSERT, (b.id, b.bot.id, session_b, "sdk", "not_enforced"), privilege)
    refused(api, a, INSERT, (a.id, b.bot.id, session_b, "sdk", "not_enforced"), foreign_key)
    refused(api, a, INSERT, (a.id, a.bot.id, session_a, "gateway", "blocked"), privilege)
    refused(
        api,
        a,
        "INSERT INTO agent_permissions (org_id, agent_id, tool_id, route, effect, granted_by)"
        " VALUES (%s, %s, %s, 'direct', 'allow', %s)",
        (a.id, a.bot.id, b.tool["id"], a.user.info["user_id"]),
        foreign_key,
    )


def test_service_roles_cannot_rewrite_history(two, as_role):
    a, _ = two
    denied = psycopg.errors.InsufficientPrivilege
    for role in ("api", "worker"):
        connection = as_role(role)
        refused(connection, a, "DELETE FROM security_events", (), denied)
        refused(connection, a, "UPDATE security_events SET tool_name = 'x'", (), denied)
        refused(connection, a, "DELETE FROM audit_events", (), denied)
        refused(connection, a, "UPDATE audit_events SET action = 'x'", (), denied)
    worker = as_role("worker")
    refused(worker, a, "SELECT * FROM users", (), denied)
    refused(worker, a, "SELECT * FROM agent_api_keys", (), denied)
    refused(worker, a, "SELECT * FROM lookup_agent_key('x')", (), denied)


def test_unknown_agent_key_prefix(as_role):
    assert as_role("api").execute("SELECT * FROM lookup_agent_key(%s)", (uuid.uuid4().hex,)).fetchall() == []
