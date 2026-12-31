# Agent SOC

**A security camera for AI agents: records what they do, so harmful actions can be detected and blocked.**

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square) ![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square) ![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square) ![Redis](https://img.shields.io/badge/Redis-DC382D?style=flat-square) ![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square)

> 🚧 **Phase 1 of the roadmap is complete.** Agents can register and send events, which are cleaned, stored and protected. Detection and blocking are not built yet.

## How it works

<p align="center"><img src="docs/diagrams/how-it-works.png" alt="How it works: AI agent, FastAPI, Redact secrets, Redis Streams, Worker, PostgreSQL separate per organisation, Tamper-evident audit log, Detect threats, Block actions" width="784"></p>

Solid boxes work today. Dashed boxes are planned.

## What is already guaranteed

| If this happens | The platform |
|---|---|
| 🔑 An agent sends a password or key | Removes it before it is stored or logged |
| 📨 The same event arrives twice | Stores it once |
| 💥 Redis goes down | Keeps the events and catches up later |
| 🏢 One organisation looks for another's data | Finds nothing, enforced by the database |
| ✏️ Someone edits the audit log | The broken hash chain reveals it |

Each row is covered by automated tests: **170 passing**.

## Run it

Needs Docker and Python 3.

```bash
python3 infrastructure/scripts/make_env.py
docker compose up --build --detach --wait api worker
```

Then follow the [API quick start](docs/api/README.md#quick-start). This setup is for local use only.

📄 [Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md) · [Threat model](docs/architecture/THREAT_MODEL.md) · [Roadmap](docs/ROADMAP.md) · [Status](IMPLEMENTATION_STATUS.md) · [Contributing](CONTRIBUTING.md)
