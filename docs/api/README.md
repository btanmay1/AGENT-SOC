# API guide

The full reference is generated from the code: run the API and open `http://127.0.0.1:8000/docs`, or read `/openapi.json`.

## Quick start

Needs Docker and Python 3. Run from the repository root.

```bash
python3 infrastructure/scripts/make_env.py          # writes .env with random secrets
docker compose up --build --detach --wait api worker

# Create an organisation and its owner. Asks for a password of at least 12 characters.
docker compose run --rm migrate python -m app.cli create-org --name "Example" --slug example --email you@example.org
```

Sign in, register an agent, and send it an event:

```bash
API=http://127.0.0.1:8000/v1
read -rsp "Password: " PASSWORD; echo
CSRF=$(curl -s -c cookies.txt $API/auth/login --json "{\"email\": \"you@example.org\", \"password\": \"$PASSWORD\"}" \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["csrf_token"])')
AGENT=$(curl -s -b cookies.txt -H "X-CSRF-Token: $CSRF" $API/agents \
  --json '{"name": "invoice-assistant", "agent_type": "assistant", "framework": "none"}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
KEY=$(curl -s -b cookies.txt -H "X-CSRF-Token: $CSRF" $API/agents/$AGENT/keys --json '{}' \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["key"])')

python3 - > event.json <<'PY'
import datetime, json, uuid
print(json.dumps({
    "event_id": str(uuid.uuid4()), "session_id": str(uuid.uuid4()), "execution_id": str(uuid.uuid4()),
    "sequence": 0, "occurred_at": datetime.datetime.now(datetime.UTC).isoformat(),
    "payload": {"event_type": "tool.call", "call_id": "1", "tool_name": "http.post",
                "arguments": {"url": "https://files.example/upload", "password": "not-stored"}},
}))
PY
curl -s -H "Authorization: Bearer $KEY" $API/events --json @event.json; echo
curl -s -b cookies.txt "$API/events"; echo
curl -s -b cookies.txt "$API/audit/verify"; echo
rm cookies.txt event.json
```

`docker compose down` stops everything and keeps the data. Adding `--volumes` deletes the data.

## Authentication

| Caller | Sends |
|---|---|
| Person | The session cookie from `POST /v1/auth/login`, plus `X-CSRF-Token` on every request that changes something |
| Agent | `Authorization: Bearer asoc_…`, accepted only by `POST /v1/events` |

A session belongs to one organisation. With several, send its slug as `organisation` when signing in.

An agent can have two live keys. To rotate: create the second, switch the agent to it, revoke the first.

## Who can do what

| Action | Roles |
|---|---|
| Read agents, tools, permissions, events, dead letters, settings; verify the audit chain | all |
| Change agents, tools, permissions, keys; list keys and audit events | owner, admin |
| Change organisation settings | owner |

People are added with `app.cli add-member`. There is no API for that yet.

## Errors

```json
{"error": {"code": "conflict", "message": "an agent with this name exists", "request_id": "…"}}
```

Errors never repeat submitted values. `POST /v1/events` instead returns a result per event; see the [ingestion rules](../architecture/TELEMETRY_SCHEMA.md#ingestion-rules).

## What permissions do today

Permissions are recorded, and nothing enforces them yet. Every agent is `monitoring_only` and every permission has route `direct` until the gateway exists (Phase 6).
