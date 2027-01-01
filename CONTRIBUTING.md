# Contributing

## Set up

Needs [uv](https://docs.astral.sh/uv/) and Docker. uv installs Python 3.12 and all dependencies.

```bash
uv sync
uv run pytest
```

The tests start temporary PostgreSQL and Redis containers. To use running servers instead, set `ASOC_TEST_PG_URL` (a superuser) and `ASOC_TEST_REDIS_URL`; the test run empties that Redis database.

## Before you commit

```bash
uv run ruff format . && uv run ruff check . && uv run mypy
(cd backend && uv run lint-imports ../pyproject.toml)
uv run pytest
uv run docs/architecture/verify_phase0.py
```

CI runs the same checks and starts the Docker Compose stack.

## Layout

| Path | Content |
|---|---|
| `contracts/` | Event contract, canonical hashing, redaction. Shared with the SDK. |
| `sdk/python/` | The SDK |
| `simulator/` | Scripted agents, simulated tools and network |
| `backend/app/core` | Settings, database and tenant context, logging, tokens, rate limits |
| `backend/app/models` | ORM models |
| `backend/app/audit` | Hash chain |
| `backend/app/services` | Business rules |
| `backend/app/workers` | Event processing |
| `backend/app/api` | HTTP only |
| `backend/alembic` | Migrations |

Imports go downwards only: `api`, `workers`, `services`, `audit`, `schemas`, `models`, `core`. The import check fails otherwise.

## Rules that are easy to break

- **The SDK** must never raise into the agent, block it, or log its content. Public recording methods use `@_quiet`.
- **Tenant queries** run inside `Database.tenant_tx`. Without it, row-level security returns no rows.
- **Migrations** are written by hand. A new tenant table needs forced row-level security, a policy, grants and composite foreign keys. Change the ORM model too; a test compares them.
- **Never log or return** submitted values, event content or exception messages. Log exceptions with `exc_info`; the formatter drops the message.
- **Changes to the registry or settings** write an audit event in the same transaction, last, because it locks the organisation's chain.
- **Hash** only through `agent_soc_contract.canonical`.
- **Regular expressions** that see event content must be bounded and covered by a worst-case timing test.
