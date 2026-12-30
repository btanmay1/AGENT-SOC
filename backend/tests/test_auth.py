from datetime import UTC, datetime, timedelta

import pytest
from app import cli

from .conftest import PASSWORD, sqlalchemy_url


def login(client, email, password=PASSWORD, **more):
    response = client.post("/v1/auth/login", json={"email": email, "password": password, **more})
    client.cookies.clear()
    return response


def test_login_me_logout(org):
    assert org.user.info["role"] == "owner"
    assert org.user.get("/v1/auth/me").json() == org.user.info
    assert org.user.post("/v1/auth/logout").status_code == 204
    assert org.user.get("/v1/auth/me").status_code == 401


def test_cookie_is_protected(client, org):
    header = login(client, org.email).headers["set-cookie"]
    assert header.startswith("__Host-asoc_session=")
    for part in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"):
        assert part in header


def test_wrong_password_and_unknown_user_look_the_same(client, org):
    wrong = login(client, org.email, "wrong-password")
    unknown = login(client, "nobody@nowhere.example", "wrong-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"]["message"] == unknown.json()["error"]["message"]


def test_changes_need_the_csrf_token(org):
    body = {"name": "a", "agent_type": "t", "framework": "f"}
    assert org.user.request("POST", "/v1/agents", body, csrf=False).status_code == 403
    assert org.user.request("GET", "/v1/agents", csrf=False).status_code == 200


def test_csrf_token_of_another_session_is_refused(org):
    other = org.member("admin")
    other.info["csrf_token"] = org.user.info["csrf_token"]
    assert other.post("/v1/tools", {"name": "t", "action_class": "read"}).status_code == 403


@pytest.mark.parametrize(
    "change", ["expires_at = now()", "last_seen_at = now() - interval '3 hours'", "revoked_at = now()"]
)
def test_ended_sessions_are_refused(org, admin, change):
    admin.execute(f"UPDATE user_sessions SET {change} WHERE org_id = %s", (org.id,))
    assert org.user.get("/v1/auth/me").status_code == 401


def test_role_and_membership_changes_apply_at_once(org, admin):
    member = org.member("admin")
    user_id = member.info["user_id"]
    tool = {"name": "t", "action_class": "read"}
    assert member.post("/v1/tools", tool).status_code == 201
    admin.execute("UPDATE memberships SET role = 'viewer' WHERE user_id = %s", (user_id,))
    assert member.post("/v1/tools", tool).status_code == 403
    admin.execute("DELETE FROM memberships WHERE user_id = %s", (user_id,))
    assert member.get("/v1/tools").status_code == 401


def test_disabled_user_is_locked_out(org, admin, client):
    admin.execute("UPDATE users SET disabled_at = now() WHERE lower(email) = %s", (org.email,))
    assert org.user.get("/v1/auth/me").status_code == 401
    assert login(client, org.email).status_code == 401


def test_user_with_two_organisations_must_choose(client, make_org, database):
    a, b = make_org(), make_org()
    cli.add_member(sqlalchemy_url(database.owner), b.slug, a.email, "viewer", "ignored-password")
    assert login(client, a.email).status_code == 409
    chosen = login(client, a.email, organisation=b.slug)
    assert chosen.json()["organisation_id"] == str(b.id)
    assert chosen.json()["role"] == "viewer"
    assert login(client, a.email, organisation="somewhere-else").status_code == 401


@pytest.mark.parametrize("down", [False, True], ids=["redis", "redis down"])
def test_login_attempts_are_limited(make_client, down):
    client = make_client(**({"redis_url": _secret("redis://127.0.0.1:1/0")} if down else {}))
    codes = [login(client, "guess@nowhere.example", "x" * 12).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]


def _secret(value):
    from pydantic import SecretStr

    return SecretStr(value)


@pytest.mark.parametrize("role", ["admin", "analyst", "approver", "viewer"])
def test_only_owners_change_settings(org, role):
    body = {"payload_capture": "none", "retention_days": 7}
    member = org.member(role)
    assert member.request("PUT", "/v1/settings", body).status_code == 403
    assert member.get("/v1/settings").json()["retention_days"] == 30


@pytest.mark.parametrize("role", ["analyst", "approver", "viewer"])
def test_only_admins_manage_the_registry(org, role):
    agent = org.agent()
    member = org.member(role)
    assert member.get("/v1/agents").status_code == 200
    for method, path, body in [
        ("POST", "/v1/agents", {"name": "x", "agent_type": "t", "framework": "f"}),
        ("PATCH", f"/v1/agents/{agent.id}", {"status": "suspended"}),
        ("POST", f"/v1/agents/{agent.id}/keys", {}),
        ("GET", f"/v1/agents/{agent.id}/keys", None),
        ("POST", "/v1/tools", {"name": "t", "action_class": "read"}),
        ("GET", "/v1/audit/events", None),
    ]:
        assert member.request(method, path, body).status_code == 403, path


# -- agent keys


def test_agent_key_rotation(org, new_event):
    agent = org.agent()
    second = org.key(agent.id)
    third = org.user.post(f"/v1/agents/{agent.id}/keys")
    assert third.status_code == 409  # two live keys at most
    first = next(k for k in org.user.get(f"/v1/agents/{agent.id}/keys").json() if k["prefix"] in agent.key)
    assert org.user.request("DELETE", f"/v1/agents/{agent.id}/keys/{first['id']}").status_code == 204
    assert agent.send(new_event()).status_code == 401
    assert agent.send(new_event(), key=second["key"]).status_code == 202
    assert org.user.post(f"/v1/agents/{agent.id}/keys").status_code == 201


def test_key_is_shown_once_and_stored_hashed(org, admin):
    agent = org.agent()
    listed = org.user.get(f"/v1/agents/{agent.id}/keys").text
    assert agent.key not in listed
    stored = admin.execute("SELECT * FROM agent_api_keys WHERE agent_id = %s", (agent.id,)).fetchall()
    assert agent.key not in str(stored)


def test_expired_key_is_refused(org, new_event, admin):
    agent = org.agent()
    soon = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    key = org.key(agent.id, expires_at=soon)
    assert agent.send(new_event(), key=key["key"]).status_code == 202
    admin.execute("UPDATE agent_api_keys SET expires_at = now() WHERE id = %s", (key["id"],))
    assert agent.send(new_event(), key=key["key"]).status_code == 401


@pytest.mark.parametrize("status", ["suspended", "retired"])
def test_inactive_agent_is_refused(org, new_event, status):
    agent = org.agent()
    assert org.user.request("PATCH", f"/v1/agents/{agent.id}", {"status": status}).status_code == 200
    assert agent.send(new_event()).status_code == 401


def test_wrong_secret_with_a_valid_prefix(org, new_event):
    agent = org.agent()
    for key in (agent.key[:-1] + ("A" if agent.key[-1] != "A" else "B"), "asoc_x_y", "", "é" * 30, "a_b_c"):
        response = org.client.post(
            "/v1/events", json=new_event(), headers={"authorization": b"Bearer " + key.encode()}
        )
        assert response.status_code == 401


def test_agent_key_has_no_management_access(org):
    agent = org.agent()
    for path in ("/v1/agents", "/v1/events", "/v1/audit/verify", "/v1/settings"):
        response = org.client.get(path, headers={"authorization": f"Bearer {agent.key}"})
        assert response.status_code == 401, path
