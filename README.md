# Agent SOC

A security operations and runtime protection platform for autonomous AI agents. It is planned to observe what agents do, detect harmful behaviour, investigate it with evidence, and stop dangerous actions before they run.

> **Status: early development.** The backend foundation works: agents can be registered and can send events, which are redacted, stored and kept apart per organisation. A Python SDK records what an agent does. Nothing is detected or blocked yet. See [implementation status](IMPLEMENTATION_STATUS.md).

## Read in this order

1. [System architecture](docs/architecture/SYSTEM_ARCHITECTURE.md)
2. [First demonstration](docs/architecture/DEMO_SCENARIO.md)
3. [Decisions](ARCHITECTURE_DECISIONS.md), especially those marked ◆
4. [Roadmap](docs/ROADMAP.md)
5. In depth: [threat model](docs/architecture/THREAT_MODEL.md), [database](docs/architecture/DATABASE_DESIGN.md), [telemetry](docs/architecture/TELEMETRY_SCHEMA.md), [detection rules](docs/architecture/DETECTION_RULES.md)

## Run it

Needs Docker and Python 3. The [API guide](docs/api/README.md#quick-start) has a full walkthrough.

```bash
python3 infrastructure/scripts/make_env.py
docker compose up --build --detach --wait api worker
```

This setup is for local use: it has no TLS and listens on this machine only.

To connect an agent, see the [SDK guide](docs/guides/SDK.md).

## Develop

See [CONTRIBUTING.md](CONTRIBUTING.md).
