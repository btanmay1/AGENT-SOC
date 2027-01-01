# System architecture

Status: approved on 2026-12-30. Built so far: ingestion, registry, sign-in, worker and audit writing (Phase 1), and the SDK (Phase 2). [Implementation status](../../IMPLEMENTATION_STATUS.md) is the current list.

Related: [database](DATABASE_DESIGN.md) · [telemetry contract](TELEMETRY_SCHEMA.md) · [detection rules](DETECTION_RULES.md) · [threat model](THREAT_MODEL.md) · [demonstration](DEMO_SCENARIO.md) · [roadmap](../ROADMAP.md) · [decisions](../../ARCHITECTURE_DECISIONS.md)

## The idea in four sentences

Agents report what they do through an SDK, and that is evidence, not protection. Agents that need protection hold no credentials or network route for their tools and must ask a gateway to act for them. The gateway decides with deterministic policy, records the decision, and only then acts. A language model may explain an incident afterwards, but nothing it writes can change a decision.

## Components

```mermaid
flowchart LR
  subgraph agent_net[agent network]
    A[Agent + SDK]
  end
  subgraph control[control network]
    API[API<br/>ingestion, registry,<br/>incidents, approvals]
    GW[Gateway<br/>policy, risk, adapters]
    W[Worker<br/>detection, provenance,<br/>investigation, retention]
    PG[(PostgreSQL)]
    R[(Redis Streams)]
  end
  subgraph tool_net[tool network]
    T[Tools<br/>simulated at first]
  end
  UI[Dashboard] --> API
  A -- telemetry --> API
  A -- tool requests --> GW
  GW --> T
  API --> PG
  GW --> PG
  W --> PG
  API -. event ids .-> R
  GW -. event ids .-> R
  R -.-> W
  W -- evidence only --> LLM[LLM provider]
```

One codebase and one container image, started as three processes. This is still a modular monolith: modules share code and a database, and call each other in process. The gateway is a separate process for two reasons. It alone holds tool credentials, and it must keep working, or fail closed, independently of the API.

| Module (`backend/app/`) | Responsibility | Must not |
|---|---|---|
| `api` | HTTP, access checks, validation | Contain business rules |
| `services` | Registry, ingestion, incidents | Run tools |
| `detection` | Pure rule functions, risk scoring | Do I/O |
| `policies` | Pure decision function | Do I/O, or import `investigation` |
| `enforcement` | Gateway lifecycle, tool adapters | Import `investigation` |
| `approvals` | Approval state machine | Run tools |
| `provenance` | Build and query event graphs | Accept edges from a model |
| `investigation` | LLM adapter and output validation | Import `policies` or `enforcement` |
| `audit` | Hash chain, checkpoints, verification | |
| `behavioural` | Baselines and anomaly scores | Decide alone |
| `core`, `models` | Settings, database access and tenant context, ORM models | Import anything above them |

An import-linter check enforces that imports go downwards only. The "must not import" entries are added with their modules.

## Monitoring and enforcement

Protection belongs to an **agent and tool pair**, not to an agent. An agent can have three tools behind the gateway and one it calls directly.

| Route | Before execution | Afterwards | Wording in the dashboard |
|---|---|---|---|
| `gateway` | Decided and possibly blocked | Recorded by the gateway | "Allowed", "Blocked", "Awaiting approval" |
| `direct` | Nothing | SDK report, detection | "Detected, not prevented" |

"Blocked" is shown only when a gateway-written `gateway.decision` says so. An API constraint, a database constraint and a row policy each prevent the SDK path from creating one.

What makes the gateway hard to bypass is deployment, not the SDK: the agent has no tool credentials and no network path to the tools. In Docker Compose this is three separate networks. An organisation that gives an agent its own copy of a credential has no enforcement for that tool, and must register the route as `direct`.

## Ingestion

1. The API authenticates the agent key, which fixes the tenant and agent.
2. It validates, redacts, and hashes each event.
3. It stores the event with `processing_status = 'pending'`, commits, and answers `202`.
4. It adds the event ID to a Redis stream. Redis carries IDs only, never content.
5. A worker takes a per-session lock and checks the stored event against its hash. From Phase 3 it also loads the session in ingest order and runs the rules.
6. Findings, risk, graph edges, incident and `processed` status commit in one transaction.

If Redis is down or loses data, events are still in PostgreSQL. Every 10 seconds the worker sweeps the database and processes anything pending for over 30 seconds, without needing Redis. After five failures an event is marked `failed`, gets a dead-letter record and appears in the dashboard. Backpressure is the count of an organisation's pending events: over the limit, ingestion returns `503` with `Retry-After`.

Late events are possible. If one arrives after its session was evaluated, the worker re-evaluates the later events of that session. The uniqueness rule on findings prevents duplicates.

## Gateway lifecycle

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant P as PostgreSQL
  participant H as Approver
  participant T as Tool
  A->>G: request_id, tool, arguments
  G->>G: authenticate, validate against tool schema, normalise resource
  G->>G: rules, risk, policy
  alt deny
    G->>P: decision + event + audit (one transaction)
    G-->>A: denied, reason codes
  else require approval
    G->>P: decision + approval request + audit
    G-->>A: pending, approval_id
    H->>P: approve (through the API)
    A->>G: execute approval_id
    G->>G: evaluate current policy again
    G->>P: consume approval + execution "started" (one transaction)
    G->>T: stored action, not the agent's copy
  else allow
    G->>P: decision + execution "started" + audit
    G->>T: action
  end
  T-->>G: result
  G->>P: result event, execution status, audit
  G-->>A: result
```

- **Write before acting.** The decision and a `started` execution commit first. If the database is unavailable, nothing runs.
- **Exact action.** `action_hash` is SHA-256 over the canonical form of tenant, agent, session, tool, tool version, arguments, and normalised resource. An approval holds that hash and the action itself. Execution uses the stored action, so there is nothing to swap.
- **Single use.** One conditional update consumes the approval, and unique constraints allow one execution per decision and per approval.
- **Second policy check.** An approval cannot revive a permission revoked, or an agent suspended, while the request was waiting. Approval satisfies "require approval" only; it never overrides "deny".
- **No secrets in approvals.** Arguments that match a secret pattern are refused, with a request to use a named secret reference. The approver therefore always sees the real, complete arguments.
- **Replay.** A `request_id` works once per agent. Repeating it with the same action returns the first outcome; with a different action it is refused.
- **Crashes.** An execution left in `started` becomes `outcome_unknown`. It is retried only if the tool is declared idempotent.

## Policy

`decide(action, permissions, policies, findings, risk, now) -> Decision` is a pure function. The strictest applicable result wins:

`deny` > `require_approval` > `monitor_only` > `allow`

No matching permission means `deny`. `monitor_only` lets an action run and flags it, and can only be set by an administrator. Each decision stores its reason codes and the policy versions used, so it can be replayed later. Policies are JSON documents validated by schema: tool, resource pattern, destination, classification, time window, risk threshold, effect.

| Unavailable | Behaviour |
|---|---|
| Gateway | Agent has no route to the tool: nothing runs |
| PostgreSQL | Gateway denies everything |
| Policy missing, invalid or too slow (over 500 ms) | Deny |
| Redis | Enforcement unaffected; detection is delayed |
| Worker | Enforcement unaffected; incidents are delayed |
| LLM provider | Deterministic investigation report instead |

The plan asks for fail-closed behaviour on sensitive operations. This design applies it to every tool behind the gateway, because an action without a stored decision would also be missing from the audit trail.

## Risk score

The score is a sum of fixed points, 0 to 100, and every point has a stated reason and event IDs.

| Dimension | Points | How |
|---|---|---|
| Action severity | 0–25 | read 0, write 10, transmit or execute 20, delete or admin 25 |
| Permission violation | 0–25 | any policy or permission denies the action |
| Resource sensitivity | 0–20 | public or internal 0, unknown 5, confidential 15, restricted 20 |
| Attack chain | 0–15 | `ASOC-SEQ-001` or a content match to a sensitive source |
| Context | 0–5 | an injection indicator earlier in the session |
| Frequency | 0–5 | over the agent's configured call rate |
| Behavioural deviation | 0–5 | anomaly score; always 0 until Phase 8 |

Categories: low under 30, medium 30–59, high 60–79, critical 80 and above. Tenants can change the thresholds. The blocked transfer in the demonstration scores 20 + 25 + 15 + 15 + 5 = **80, critical**.

These weights are a documented judgement, not a measurement, and the benchmark phase should test them. Until then the score has limited power: it can make a decision stricter, never looser. It is unrelated to model confidence.

## Provenance

| Relationship | Method | Meaning |
|---|---|---|
| `parent_of`, `result_of`, `decided_by` | recorded | IDs in the events link them |
| `in_context_of` | recorded | Content was in the model's input |
| `content_reused_in` | content match (inferred) | 40 or more identical characters appear in both |
| `preceded` | temporal (inferred) | One came before the other in the session |

Solid lines are recorded, dashed lines are inferred, and there is no "caused" edge. Nobody can observe why a model chose an action. The strongest honest statement is: *the document was in the model's context, and text from the customer file appears in the blocked request*. The LLM can refer to edges by ID and has no way to create one.

## Investigation

A deterministic report (timeline, violations, affected resources) is always built first from stored data. If an LLM is configured, it adds a summary and hypotheses.

1. **Input.** Code selects the evidence. Untrusted text is JSON-encoded, inside a block marked with a random value generated for that request. The model has no tools.
2. **Output.** The planned JSON shape, except that each statement is an object: `{text, kind: fact | hypothesis, event_ids, quote}`. `missing_evidence` is added. `confidence` is stored as the model's own estimate.
3. **Validation in code.** The schema must match. Every fact needs event IDs from the supplied set. Every quote must appear in the cited event. Timestamps, severities, and agent and resource names come from the database, not from the model.
4. **On failure.** One retry, then the deterministic report is shown with the reason.

This checks that a citation exists, not that the sentence interprets it correctly. The dashboard therefore shows the cited event beside each statement. Severity shown in the dashboard always comes from rules.

Defences reduce log injection but do not end it. In the [LogInject study](https://www.usenix.org/conference/usenixsecurity26/presentation/karanjai) layered defences still left 8.4% of attacks working. That residual is the reason the investigation has no authority.

## Audit

Each tenant has its own chain: `H_n = SHA256(H_(n-1) || JCS(event_n))`, where `H_0 = SHA256("agent-soc/audit/v1" || org_id)`. A row lock on the chain head makes appends sequential. Audit records hold IDs and hashes, never payloads, so retention does not break the chain.

A worker signs `(org_id, seq, hash, time)` with Ed25519 every 1,000 events or 15 minutes, and writes the file outside the database. The chain is tamper-**evident**. Someone with full database access can rewrite it from any point, and only a checkpoint they do not control reveals that. Deleting the newest events is visible only once a checkpoint covers them.

## Identity and access

| Caller | Credential |
|---|---|
| Dashboard user | Password (argon2id), then a random session token in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, plus a CSRF token |
| Agent | API key with scopes `events:write`, `gateway:invoke`; two live keys allow rotation |
| Services | Separate database roles |

| Role | Can |
|---|---|
| viewer | Read |
| analyst | Work incidents, start investigations |
| approver | Read, decide approvals |
| admin | Manage agents, tools, rules, policies |
| owner | Admin, plus members and settings |

Approving is separate from administering: only `approver` and `owner` can approve, and nobody can approve a request from an agent they own, unless the tenant has a single member. That exception is recorded in the audit trail.

## Environment and dependencies

Checked on 2026-12-30: the repository was empty (no files, branches or licence) and is public. The development container has Python 3.12.3 and 3.13, Node 22.24, Docker 29.10 and PostgreSQL 16 tools. Images `postgres:17` and `redis:8` pull and run.

Python 3.12 is the minimum version. Current releases, to be pinned in lock files: FastAPI 0.170, Pydantic 2.14, SQLAlchemy 2.1, Alembic 1.20, redis-py 8.2, pytest 9.2, React 19.3, Vite 8.4, Tailwind 4.3, `@xyflow/react` 13.1 (React Flow), TanStack Query 5.109, Recharts 3.11.

## Implementation risks

| Risk | Effect | Response |
|---|---|---|
| Scope: 14 modules and 13 pages | Many shallow features | Working slice first; no phase closes without its tests |
| Bypass of the gateway | "Protected" is untrue | Separate networks, no agent credentials, a test that tries to connect directly |
| Tenant leak through a missing filter | Serious breach | Row-level security and composite keys, tested with real roles |
| Resource name tricks (`..`, encodings, redirects, DNS) | Policy evaded | Normalise once in the gateway; adapters use only the normalised value; no redirects |
| False positives | Users switch it off | Benign controls in every benchmark run from the first demonstration |
| Self-written benchmarks flatter the system | Meaningless numbers | Ground truth fixed before runs, external scenarios, held-out cases |
| OpenTelemetry GenAI names change | Broken integration | Own contract, versioned mapping |
| LLM cost and variation | Unrepeatable results | Record model, prompt version, tokens; deterministic path has no model |
| Secrets in captured payloads | The SOC becomes a target | Redaction twice, metadata-only mode, 30-day retention |

## External references, checked at source

| Reference | Finding | Use |
|---|---|---|
| [ROGUE-AI Bench](https://github.com/jackson-cmd/rogue-ai-bench) | MIT licence, on PyPI (0.6.0, 15 December 2026). 228 scenarios, 226 of them replications; the plan's figure of 108 is the paper's 1.0 set. Harm is read from simulator state, with matched controls. | Phase 9. Its tools run inside the benchmark process, so our network-isolated gateway cannot sit in front of them unchanged. An agent adapter can check each proposed action with our policy engine first. Results from that must be reported as *policy engine* results, not gateway results. Its monitor track can score our detection. |
| [LogInject paper](https://www.usenix.org/conference/usenixsecurity26/presentation/karanjai) | USENIX Security 2026. The 83.4% average baseline success rate is confirmed (up to 88.2%). | Phases 4 and 9. We write our own tests in the same style. Whether its dataset can be reused was not established. |
| [OWASP agentic top 10](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | Ten categories, ASI01 to ASI10. | Labels on rules, threats and scenarios. |
| [OpenTelemetry GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai) | Still in development, in a separate repository. | Mapping only. |

Two things in the plan could not be used as given. The percentages in its sample evaluation report are illustrative, as it says, and appear nowhere here as targets. The ISC2 workforce claim was not checked, because no design choice depends on it.
