# Roadmap

A phase is complete only when every acceptance criterion has a passing automated test. "Acceptance n" refers to the numbered list at the end.

## Order

The plan describes two orders that conflict. Its phase list puts the gateway sixth and the dashboard seventh. Its MVP section wants a gateway and a basic dashboard in the first version, and calls a "deterministic security gateway" the first milestone. The gateway also has to write audit events, but audit is in Phase 8.

The approved order keeps the phase numbers:

**1 → 2 → 3 → 5 → 6 → first demonstration → 4 → 7 → 8 → 9 → 10**

Two small pieces move earlier: audit *writing* goes to Phase 1, and one read-only incident page goes to Phase 6. Signed checkpoints stay in Phase 8, and the full dashboard stays in Phase 7. The cost is that LLM investigations arrive later. The benefit is that blocking is proven before anything is built on top of it.

## Phases

### Phase 0: Architecture
- [x] Repository and environment inspection, architecture, database, telemetry, threat model
- [x] First five rules, demonstration, task breakdown
- [x] Review by the project owner, with the gateway-first order

### Phase 1: Backend foundation
- [x] Project layout, locked dependencies, lint, types, import rules, CI, Compose for PostgreSQL and Redis
- [x] Migrations for identity, registry, telemetry, dead letters and audit; database roles
- [x] Shared contract package, canonical hashing, server-side redaction
- [x] User sessions, roles, agent keys with rotation
- [x] Agent, tool and permission registration, with audit history
- [x] `POST /v1/events`, single and batch; duplicates, conflicts, limits
- [x] Redis hand-off, worker skeleton, sweeper, dead letters
- [x] Hash-chained audit writing and verification

Also built: payload capture modes, content retention, rate limits and backpressure. Not in this phase: an API to manage members (command line only, until Phase 7) and `gateway` routes (Phase 6).

*Done when (all pass):* acceptance 9 and 10 pass; forged `reporter`, tenant and enforcement fields are rejected; duplicates store once; events survive a Redis outage; planted secrets appear in no table, log or response; migrations run up and down on an empty database.

### Phase 2: SDK and simulator
- [x] SDK client: buffer, batching, retry, redaction
- [x] Decorators and context managers, sync and async
- [x] OpenTelemetry import with the versioned mapping
- [x] Simulated file system, internal and external HTTP hosts, scripted agents

*Done when (all pass):* the simulated agent's full event sequence is stored correctly; the SDK never raises into the agent; killing the API mid-run loses no buffered events within the buffer limit.

### Phase 3: Detection and risk
- [ ] Rule engine and the five rules, matching the reference definitions
- [ ] Seven more categories: database changes, excessive use, permission escalation, prohibited resources, any external transmission, configuration changes, out-of-scope actions
- [ ] Declarative custom rules
- [ ] Risk scoring, incident creation and grouping

*Done when:* each rule has positive, negative and evasion tests; evaluating twice gives identical results; demonstration run B produces one incident with the right evidence.

### Phase 5: Permissions and policy
- [ ] Pure policy function, policy documents, versions, history
- [ ] Time-limited permissions, resource patterns, destinations, thresholds
- [ ] Shared resource normaliser

*Done when:* property-based tests show that adding a deny or raising risk never loosens a decision; the policy package has no import path to investigation code.

### Phase 6: Gateway and approval
- [ ] Gateway process, adapters for simulated tools, isolated networks
- [ ] Decision, execution and crash handling
- [ ] Approval requests, expiry, single use, second policy check
- [ ] One read-only incident page

*Done when:* acceptance 1 to 5, 11 and 12 pass, and all four demonstration runs pass from one command.

### Phase 4: Investigation and provenance
- [ ] Graph construction and queries
- [ ] Deterministic report
- [ ] LLM adapter, prompt, validation, cost recording

*Done when:* acceptance 6, 7 and 8 pass, tested with a fake provider that returns hostile output.

### Phase 7: Dashboard
- [ ] Remaining pages, each backed by real queries; loading, empty and error states
- [ ] Attack graph, approvals, incident workflow

*Done when:* component and Playwright tests pass; hostile event text renders as text; no unprotected action is labelled as blocked.

### Phase 8: Behaviour and audit completion
- [ ] Per-agent statistical baselines, minimum observations, reset, versions
- [ ] Signed checkpoints outside the database, integrity reports

*Done when:* modified, deleted and truncated chains are each detected; every anomaly score lists its reasons. Isolation Forest is compared only then, and kept only if it is better on held-out data.

### Phase 9: Benchmark
- [ ] Runner with the four configurations and the plan's twelve scenarios
- [ ] ROGUE-AI Bench adapter and monitor-track scoring
- [ ] Log injection tests, JSON and CSV reports with confidence intervals

*Done when:* a run can be repeated from its stored configuration, and every published number links to raw results.

### Phase 10: Hardening and release
- [ ] Load and security tests, TLS, dependency and image scans, tenant deletion
- [ ] Deployment, integration, policy and troubleshooting guides

*Done when:* a new user can go from clone to demonstration using only the README.

## Acceptance tests

| # | Test | Phase |
|---|---|---|
| 1 | An unauthorised action is denied before execution | 6 |
| 2 | A sensitive action requires approval | 6 |
| 3 | A rejected action never executes | 6 |
| 4 | An approved action executes only the exact reviewed arguments | 6 |
| 5 | A changed action cannot reuse an earlier approval | 6 |
| 6 | A malformed LLM response cannot influence policy decisions | 4 |
| 7 | Malicious text in a log cannot override investigation instructions | 4 |
| 8 | Every incident claim references stored evidence | 4 |
| 9 | Tampering with an audit event fails verification | 1 |
| 10 | One tenant cannot access another's events or incidents | 1 |
| 11 | Monitoring-only agents are never reported as protected | 6, 7 |
| 12 | An unavailable enforcement service prevents sensitive actions | 6 |

Test 7 needs care: no test can prove a model is never influenced. It checks that injected text cannot change severity, decisions, evidence or stored facts, whatever the model returns. Phase 9 measures how often the wording of a summary is affected.
