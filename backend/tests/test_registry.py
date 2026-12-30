import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest


def test_agent_lifecycle_is_audited(org):
    agent = org.agent(name="Invoice assistant", metadata={"team": "finance"})
    path = f"/v1/agents/{agent.id}"
    created = org.user.get(path).json()
    assert created["metadata"] == {"team": "finance"}
    assert created["integration_mode"] == "monitoring_only"
    assert created["owner_user_id"] == org.user.info["user_id"]
    org.user.request("PATCH", path, {"risk_profile": "high"})
    org.user.request("PATCH", path, {"risk_profile": "high"})  # no change, so no audit event
    org.user.request("PATCH", path, {"status": "retired"})
    assert org.user.request("PATCH", path, {"status": "active"}).status_code == 409
    events = [
        e
        for e in org.user.get("/v1/audit/events").json()["items"]
        if e["target_type"] == "agent" and e["target_id"] == agent.id
    ]
    assert [e["action"] for e in events] == ["agent.registered", "agent.updated", "agent.updated"]
    assert events[1]["details"] == {"changes": {"risk_profile": {"from": "medium", "to": "high"}}}
    assert {e["actor_id"] for e in events} == {org.user.info["user_id"]}


def test_agent_names_are_unique_per_organisation(org, make_org):
    body = {"name": "same", "agent_type": "t", "framework": "f"}
    assert org.user.post("/v1/agents", body).status_code == 201
    assert org.user.post("/v1/agents", body).status_code == 409
    assert make_org().user.post("/v1/agents", body).status_code == 201


@pytest.mark.parametrize(
    "extra", [{"integration_mode": "enforcement"}, {"owner_user_id": str(uuid.uuid4())}, {"name": "a\x00b"}]
)
def test_agent_requests_that_are_refused(org, extra):
    """Enforcement cannot be claimed while there is no gateway."""
    body = {"name": "x", "agent_type": "t", "framework": "f", **extra}
    assert org.user.post("/v1/agents", body).status_code == 422


def test_tools_are_versioned(org):
    first = org.user.post("/v1/tools", {"name": "file.read", "action_class": "read"}).json()
    second = org.user.post("/v1/tools", {"name": "file.read", "action_class": "write"}).json()
    assert (first["version"], second["version"]) == (1, 2)
    assert first["id"] != second["id"]


def test_concurrent_tool_versions_do_not_collide(org):
    def create(_):
        return org.user.post("/v1/tools", {"name": "t", "action_class": "read"}).json()["version"]

    with ThreadPoolExecutor(8) as pool:
        assert sorted(pool.map(create, range(8))) == list(range(1, 9))


def test_concurrent_key_creation_respects_the_limit(org):
    agent = org.agent()  # has one key

    def create(_):
        return org.user.post(f"/v1/agents/{agent.id}/keys").status_code

    with ThreadPoolExecutor(6) as pool:
        assert sorted(pool.map(create, range(6))) == [201, 409, 409, 409, 409, 409]


def test_permissions(org):
    agent = org.agent()
    tool = org.user.post("/v1/tools", {"name": "file.read", "action_class": "read"}).json()
    path = f"/v1/agents/{agent.id}/permissions"
    body = {"tool_id": tool["id"], "effect": "allow", "resource_pattern": "/workspace/**"}
    granted = org.user.post(path, body)
    assert granted.status_code == 201
    assert granted.json()["route"] == "direct"
    assert org.user.request("DELETE", f"{path}/{granted.json()['id']}").status_code == 204
    assert org.user.get(path).json()[0]["revoked_at"] is not None

    assert org.user.post(path, {**body, "tool_id": str(uuid.uuid4())}).status_code == 404
    assert org.user.post(path, {**body, "route": "gateway"}).status_code == 422
    assert org.user.post(path, {**body, "valid_until": "2020-01-01T00:00:00Z"}).status_code == 422


def test_settings_round_trip(org):
    body = {"payload_capture": "metadata_only", "retention_days": 7}
    assert org.user.request("PUT", "/v1/settings", body).status_code == 200
    assert org.user.get("/v1/settings").json() == body
    assert org.user.request("PUT", "/v1/settings", {**body, "retention_days": 0}).status_code == 422
