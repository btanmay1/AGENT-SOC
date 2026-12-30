"""Tests run against real PostgreSQL and Redis, as the real service roles.

Set ASOC_TEST_PG_URL (superuser) and ASOC_TEST_REDIS_URL to use running servers, as CI does.
Otherwise temporary containers are started.
"""

import io
import logging
import os
import subprocess
import time
import uuid
from types import SimpleNamespace

import psycopg
import pytest
from app import cli
from app.core.config import Settings
from app.core.db import Database
from app.core.logging import JsonFormatter
from app.core.redis import connect
from app.main import create_app
from app.workers.loop import Worker
from fastapi.testclient import TestClient

PASSWORD = "correct-horse-battery"  # test accounts only


def _container(image, port, *args):
    name = f"asoc-test-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1::{port}", *args, image],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    out = subprocess.run(["docker", "port", name, str(port)], check=True, capture_output=True, text=True)
    return name, out.stdout.strip().rsplit(":", 1)[1]


def _stop(name):
    subprocess.run(["docker", "stop", "-t", "1", name], check=False, stdout=subprocess.DEVNULL)


def _wait(probe):
    for _ in range(120):
        try:
            probe()
            return
        except Exception:
            time.sleep(0.25)
    probe()


@pytest.fixture(scope="session")
def pg_server():
    if url := os.environ.get("ASOC_TEST_PG_URL"):
        yield url
        return
    name, port = _container("postgres:17", 5432, "-e", "POSTGRES_PASSWORD=test")
    url = f"postgresql://postgres:test@127.0.0.1:{port}/postgres"
    try:
        _wait(lambda: psycopg.connect(url).close())
        yield url
    finally:
        _stop(name)


@pytest.fixture(scope="session")
def redis_url():
    if url := os.environ.get("ASOC_TEST_REDIS_URL"):
        yield url
        return
    name, port = _container("redis:8", 6379)
    url = f"redis://127.0.0.1:{port}/0"
    try:
        _wait(lambda: connect(url).ping())
        yield url
    finally:
        _stop(name)


def sqlalchemy_url(url):
    return url.replace("postgresql://", "postgresql+psycopg://", 1)


@pytest.fixture(scope="session")
def make_database(pg_server):
    """Creates empty databases, dropped at the end."""
    names = []

    def make():
        name = f"asoc_test_{uuid.uuid4().hex[:8]}"
        with psycopg.connect(pg_server, autocommit=True) as admin:
            admin.execute(f"CREATE DATABASE {name}")
        names.append(name)
        return pg_server.rsplit("/", 1)[0] + "/" + name

    yield make
    with psycopg.connect(pg_server, autocommit=True) as admin:
        for name in names:
            admin.execute(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture(scope="session")
def database(make_database):
    """One migrated database for the run. Tests isolate themselves with new organisations."""
    owner = make_database()
    cli.migrate(sqlalchemy_url(owner))
    cli.set_role_passwords(sqlalchemy_url(owner), {"asoc_api": "test-api", "asoc_worker": "test-worker"})
    host = owner.split("@", 1)[1]
    return SimpleNamespace(
        owner=owner,
        api=f"postgresql+psycopg://asoc_api:test-api@{host}",
        worker=f"postgresql+psycopg://asoc_worker:test-worker@{host}",
    )


@pytest.fixture
def admin(database):
    """Superuser connection, for setup and for playing a privileged attacker."""
    with psycopg.connect(database.owner, autocommit=True) as connection:
        yield connection


@pytest.fixture
def settings(database, redis_url):
    return Settings(database_url=database.api, redis_url=redis_url, secret_key="t" * 32, sweep_after_seconds=0)


@pytest.fixture
def redis(redis_url):
    client = connect(redis_url, read_timeout=5)
    client.flushdb()
    yield client
    client.close()


@pytest.fixture
def make_client(settings, redis):
    opened = []

    def make(**changes):
        app = create_app(settings.model_copy(update=changes))
        client = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
        client.__enter__()
        opened.append(client)
        return client

    yield make
    for client in opened:
        client.__exit__(None, None, None)


@pytest.fixture
def client(make_client):
    return make_client()


@pytest.fixture
def server_logs(client):
    """Everything the server logs, through the real formatter."""
    stream = io.StringIO()
    [handler] = [h for h in logging.getLogger().handlers if isinstance(h.formatter, JsonFormatter)]
    logging.getLogger("httpx2").setLevel(logging.WARNING)  # the test client's own request log
    previous = handler.setStream(stream)
    yield stream
    handler.setStream(previous)


@pytest.fixture
def worker(database, settings, redis):
    db = Database(database.worker)
    yield Worker(db, redis, settings)
    db.dispose()


class Org:
    """An organisation with a signed-in user, and helpers for the common calls."""

    def __init__(self, client, database, role="owner"):
        self.slug = f"org-{uuid.uuid4().hex[:8]}"
        self.email = f"owner@{self.slug}.example"
        self._owner_url = sqlalchemy_url(database.owner)
        cli.create_org(self._owner_url, self.slug, self.slug, self.email, PASSWORD)
        self.client = client
        self.user = User(client, self.email)
        self.id = uuid.UUID(self.user.info["organisation_id"])

    def member(self, role):
        email = f"{role}-{uuid.uuid4().hex[:6]}@{self.slug}.example"
        cli.add_member(self._owner_url, self.slug, email, role, PASSWORD)
        return User(self.client, email)

    def agent(self, **changes):
        body = {"name": f"agent-{uuid.uuid4().hex[:8]}", "agent_type": "assistant", "framework": "none"}
        response = self.user.post("/v1/agents", {**body, **changes})
        assert response.status_code == 201, response.text
        agent = Agent(self.client, response.json()["id"])
        agent.key = self.key(agent.id)["key"]
        return agent

    def key(self, agent_id, **body):
        response = self.user.post(f"/v1/agents/{agent_id}/keys", body)
        assert response.status_code == 201, response.text
        return response.json()


class User:
    def __init__(self, client, email):
        self._client = client
        response = client.post("/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert response.status_code == 200, response.text
        self.info = response.json()
        self.cookies = dict(response.cookies)
        client.cookies.clear()  # one client serves several users

    def request(self, method, path, body=None, csrf=True, **kwargs):
        headers = {"cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())}
        if csrf:
            headers["x-csrf-token"] = self.info["csrf_token"]
        return self._client.request(method, path, json=body, headers=headers, **kwargs)

    def get(self, path, **params):
        return self.request("GET", path, params=params)

    def post(self, path, body=None):
        return self.request("POST", path, body if body is not None else {})


class Agent:
    def __init__(self, client, id):
        self._client = client
        self.id = id
        self.key = None

    def send(self, body, key=None):
        return self._client.post("/v1/events", json=body, headers={"authorization": f"Bearer {key or self.key}"})


@pytest.fixture
def org(client, database):
    return Org(client, database)


@pytest.fixture
def make_org(client, database):
    return lambda c=client: Org(c, database)


@pytest.fixture
def new_event():
    def make(payload=None, **changes):
        return {
            "event_id": str(uuid.uuid4()),
            "session_id": str(uuid.uuid4()),
            "execution_id": str(uuid.uuid4()),
            "sequence": 0,
            "occurred_at": "2026-01-01T00:00:00Z",
            "payload": payload
            or {
                "event_type": "tool.call",
                "call_id": "c1",
                "tool_name": "http.post",
                "arguments": {"url": "https://Files.corp.example/x", "body": "hello"},
            },
            **changes,
        }

    return make
