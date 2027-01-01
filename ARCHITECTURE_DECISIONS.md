# Architecture decisions

1 to 17 were approved on 2026-12-30. 18 onwards were made while building and can still be changed. Entries marked ◆ differ from the plan, or add to it.

### 1. Modular monolith, three processes
API, gateway and worker share one codebase and image. *Alternative:* a single process. Rejected because the gateway must hold tool credentials that the API and agents cannot reach. *Cost:* three things to run.

### 2. PostgreSQL is the truth, Redis carries only IDs
Events commit before being queued, and a sweeper repairs anything missed. *Alternative:* write to Redis first. Rejected because losing Redis would lose evidence. *Cost:* a little more latency on ingestion.

### 3. The gateway is enforced by network and credentials, not by the SDK
An SDK check runs in the agent's process and can be skipped. *Cost:* integration takes more work, and tools reached directly can only be monitored.

### 4. ◆ Protection is recorded per agent and tool
The plan describes agents as monitoring-only or enforcement-enabled. One agent can have both kinds of tool, so a label on the agent alone could overstate protection.

### 5. ◆ Everything behind the gateway fails closed
The plan requires this for sensitive operations. Applying it to all avoids unrecorded actions. *Cost:* a database outage stops protected agents completely.

### 6. ◆ Phases 5 and 6 come before Phase 4, and audit writing moves to Phase 1
The plan's phase list and its MVP section disagree. This order follows the MVP section. See the [roadmap](docs/ROADMAP.md#order).

### 7. ◆ Server-side sessions instead of JWT for the dashboard
The blueprint's table lists JWT. A random token looked up in the database can be revoked at once, for example when an approver leaves. A JWT stays valid until it expires unless a lookup is added, which removes its advantage. *Cost:* one indexed query per request.

### 8. ◆ Statements in investigations are objects with citations
The plan's JSON has plain text for the summary and root cause, but also requires every claim to cite events. That cannot be checked on free text. Field names stay the same, and `missing_evidence` is added.

### 9. No causal edges
Edges say recorded, content match, or preceded. The internal reason for a model's choice cannot be observed, so the graph does not claim to know it.

### 10. Row-level security with separate database roles
*Alternative:* filter in application code only. Rejected because one forgotten filter would leak data. *Cost:* every transaction must set the tenant, and tests must run under the real roles, since superusers bypass the policies.

### 11. RFC 8785 for everything that is hashed
A published standard, so other tools can verify the chain. *Cost:* integers beyond 2^53 must be sent as strings.

### 12. Payloads separate from events
Allows content to be deleted on schedule without breaking timelines or hashes. *Cost:* an extra join, and after retention a hash can no longer be recomputed from content.

### 13. Approvals store and run the original action
The gateway runs the stored action instead of comparing a second copy from the agent. Arguments that contain secrets are refused so that the approver sees everything. *Cost:* tools need named secret references.

### 14. Own event contract, mapped to OpenTelemetry
The GenAI conventions are still changing. *Cost:* a mapping to maintain.

### 15. Custom rules are data
No `eval` and no user-supplied regular expressions, since those allow code execution or denial of service. *Cost:* less expressive rules.

### 16. ROGUE-AI Bench tests the policy engine, not the gateway
Its tools run inside its own process. Results will be labelled accordingly.

### 17. The repository is public
Demo data uses `.example` hosts and fake credentials only. There is no licence file yet, so others currently have no right to reuse the code. The owner should choose a licence before the release in Phase 10.

### 18. Synchronous database code
Services use ordinary blocking SQLAlchemy, and FastAPI runs them in threads. *Alternative:* async throughout. Rejected for now because it adds failure modes and no measured need exists. *Cost:* the thread pool and connection pool limit concurrency per process.

### 19. A session belongs to one organisation
The organisation is fixed at sign-in, not sent with each request, so the tenant always comes from the credential. *Cost:* signing in again to switch.

### 20. The worker's sweep processes events itself
It does not put them back in Redis. Processing therefore continues, more slowly, while Redis is down.

### 21. "Processed" does not mean "safe"
Until Phase 3 the worker only checks that an event is stored intact. Events processed before then will not have been examined by any rule.

### 22. Enforcement cannot be registered yet
The API refuses `integration_mode: enforcement` and `gateway` routes until a gateway exists, so nothing can be shown as protected by mistake.

### 23. Tool definitions never change
Registering a name again creates a new version, and permissions are granted to one version. A changed tool therefore starts with no permissions. *Cost:* permissions must be granted again after a change.

### 24. A database error message is never logged
PostgreSQL quotes row values in its messages. Logs keep the error type, SQLSTATE and stack. *Cost:* debugging sometimes needs a local reproduction.

### 25. The SDK sends from a background thread
Recording an event copies its values and returns. Redaction, validation and sending happen in one background thread. *Cost:* events still in memory are lost if the process is killed, and raw values exist in the agent's memory until redacted. Writing the buffer to disk was rejected, because it would put unredacted content in files.

### 26. The SDK never guesses causes
A tool call has a parent only if it happened inside another recorded call, or if the developer names one. The SDK does not assume that the latest model call led to it.

### 27. The simulator uses rules in place of a model
Results are repeatable and need no key or cost. *Cost:* it shows that the platform handles this attack, and says nothing about how often real models fall for it. Phase 9 measures that.
