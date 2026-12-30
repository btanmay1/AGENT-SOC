# Threat model

Scope: the Agent SOC platform, the agents connected to it, and the tools behind its gateway. "Phase" is when a control is due. Only the Phase 1 parts exist: T10, T11, T15 and T19, and the server side of T9, T16, T17, T18 and T23.

## What we protect

1. Tools and data that agents can reach.
2. The truth of the record: events, decisions, approvals, audit.
3. Separation between tenants.
4. Secrets and personal data inside captured events.
5. The judgement of the people reading the dashboard.

## Who might attack

| Actor | Can | Cannot (assumed) |
|---|---|---|
| Outside content author | Put any text in documents, pages, mail, tool output | Call our APIs |
| Hijacked or faulty agent | Use its own API key, send false telemetry, choose any tool arguments | Reach the tool network, read gateway credentials |
| Malicious tenant user | Use their role, craft requests | Use database or host access |
| Careless or compromised approver | Approve what is presented | Change what was presented |
| Database administrator | Read and rewrite any table | Reach the checkpoint signing key and store, *if deployed separately* |

A hijacked agent is the normal case to design for, not an exception.

## Trust boundaries

1. Agent process to API: everything is a claim.
2. Agent process to gateway: authenticated, still hostile.
3. Gateway to tools: the only path; results come back untrusted.
4. Stored evidence to LLM: attacker-controlled text enters a prompt.
5. LLM to platform: output is untrusted input.
6. Evidence to browser: attacker-controlled text is displayed.
7. Tenant to tenant, inside one database.

## Threats and controls

| ID | Threat | Control | Phase | Tested by |
|---|---|---|---|---|
| T1 | Injected text makes an agent misuse a tool (ASI01, ASI02) | Permissions, destination policy and approval in the gateway; none depends on spotting the text | 5, 6 | Acceptance 1, demo run A |
| T2 | Agent calls a tool without the gateway | Separate networks; credentials only in the gateway | 6 | Direct connection attempt from the agent container |
| T3 | Approval used for a different action | Hash binding; the stored action runs; single use | 6 | Acceptance 4, 5 |
| T4 | Race: one approval executed twice | Conditional update plus unique constraints | 6 | Concurrent execution test |
| T5 | Approval outlives a revoked permission | Policy is evaluated again at execution | 6 | Revoke while pending |
| T6 | Approver is misled (ASI09) | Exact arguments shown, with invisible characters made visible; origin shown; no model-written text on the approval screen | 6, 7 | Display tests |
| T7 | Request replay | `request_id` unique per agent; approval expiry | 6 | Replay test |
| T8 | Path or URL tricks evade policy | One normaliser, shared by policy and adapter; ambiguous input denied; redirects off; private address ranges blocked after DNS resolution | 3, 6 | Encoded path and redirect cases |
| T9 | False or missing telemetry | `reporter` set by the server; gateway's own records for protected tools; sequence gaps shown | 1, 2 | Forged field tests |
| T10 | Agent claims an action was blocked, or poses as the gateway | No client type for it; database constraint; row policy | 1 | Acceptance 11 |
| T11 | Event altered by re-sending its ID | Content hash compared; conflict recorded | 1 | Conflict test |
| T12 | Log injection steers the investigation (ASI06) | No tools, no authority, encoded evidence, validated citations, server-side facts | 4 | Acceptance 6, 7, 8 |
| T13 | Injection split across several events | As T12; the evidence is marked as a whole, not filtered per line | 4, 9 | Scenario 11 |
| T14 | Script injection through event text | React escaping, no raw HTML, content security policy, links not clickable | 7 | Payload rendering test |
| T15 | Cross-tenant access | Tenant from credential only; forced row-level security; composite keys | 1 | Acceptance 10 |
| T16 | Audit rows edited or deleted | Hash chain, append-only guards, external signed checkpoints | 1, 8 | Acceptance 9 |
| T17 | Secrets captured in events or errors | Redaction in SDK and server; errors never repeat input; retention | 1, 2 | Planted secret search across tables, logs and responses |
| T18 | Flooding hides an attack or exhausts storage | Per-agent rate limits, size limits, backpressure; gateway capacity is separate | 1, 10 | Load test |
| T19 | Stolen agent key | Scoped, hashed, expiring, revocable; two keys for rotation | 1 | Revocation test |
| T20 | Malicious or changed tool (ASI04) | Tool versions and schemas pinned; version is in the action hash | 5, 6 | Changed tool test |
| T21 | Platform outage used to get actions through (ASI08) | Fail closed | 6 | Acceptance 12, demo run D |
| T22 | Baseline slowly poisoned to look normal | Baselines can raise risk, never lower it; versioned and resettable | 8 | Drift scenario |
| T23 | Agent changes its own permissions (ASI03) | Agent keys have no management scope | 1, 5 | Scope test |

Unexpected code execution (ASI05) is avoided by not offering a shell tool. Messages between agents (ASI07) and agents acting against their owners (ASI10) are covered only so far as they go through gateway tools.

## What this design does not protect against

- **Tools called directly.** They are monitored, and possibly by an agent that is lying.
- **Harm inside granted permissions.** If policy allows it, it happens.
- **Hidden channels.** Data can leak slowly through permitted destinations, encodings or timing.
- **Host or container escape**, and compromise of the gateway itself, which holds tool credentials.
- **A database administrator who also controls the checkpoint store and signing key.**
- **Tampering between checkpoints** by someone with full database access.
- **An approver who approves the wrong thing.**
- **Wrong conclusions by the LLM** that cite real events. People must read the evidence.
