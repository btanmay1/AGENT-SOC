# Telemetry event contract

Contract version `1.0`.

## Principles

1. **An event is a claim until the gateway makes it.** The SDK runs inside the agent's process, so a compromised agent can lie in it. The server sets `reporter`, tenant, agent and receive time from the credential. A client that sends any of these fields is rejected.
2. **Clients cannot claim enforcement.** There is no client event type for "blocked". Only the gateway writes `gateway.decision`, and the database enforces this too.
3. **Unknown fields are rejected**, so a misspelt field fails loudly instead of losing evidence.
4. **Redact before sending, then again on receipt.** The server does not trust the SDK to have done it.
5. **Exposure is recorded, influence is not.** `input_event_ids` on a model call says which content was in the context. It does not say that the content caused what followed.

## Contract

The contract is code: [`contracts/src/agent_soc_contract/events.py`](../../contracts/src/agent_soc_contract/events.py). The SDK and the backend import the same package, and the API publishes it at `/openapi.json`.

| Event type | Sent when | Main fields |
|---|---|---|
| `session.start` | A session begins | `task`, `allowed_tools` |
| `session.end` | A session ends | `status`, `error` |
| `user.request` | A person asks for something | `content`, `source` |
| `model.invocation` | A model call has finished | models, token counts, `input_event_ids`, `output` |
| `content.retrieved` | Content arrives other than through a tool | `source`, `content`, `data_classification` |
| `tool.call` | Before a tool runs | `call_id`, `tool_name`, `arguments`, `resource`, `data_classification` |
| `tool.result` | After a tool ran | `call_id`, `status`, `output`, `source`, `data_classification`, `error` |
| `agent.config_changed` | The agent's configuration changed | `changed_keys`, `before_hash`, `after_hash` |
| `gateway.decision` | Server side only, from Phase 6 | `decision_id`, `action_hash`, `outcome`, `reason_codes` |

Every event also has `event_id`, `session_id`, `execution_id`, `sequence` and `occurred_at`, and optionally `parent_event_id`, `duration_ms`, `trace_id` and `span_id`. Limits: 32,768 characters in a text field, 128 KiB in an event, 500 events in a batch.

Every field in the plan maps to this contract:

| Plan field | Contract |
|---|---|
| Agent ID | Set by the server from the API key |
| Session, execution, parent event ID | `session_id`, `execution_id`, `parent_event_id` |
| Timestamp | `occurred_at` (claimed) and server-side `received_at` |
| User request | `user.request` |
| Model invocation metadata | `model.invocation` |
| Tool name, arguments, output | `tool.call`, `tool.result`, joined by `call_id` |
| Resource accessed | `resource` |
| Execution result, error, duration | `status`, `error`, `duration_ms` |
| Data classification | `data_classification` |
| Source provenance | `source` (kind, URI, trust), `input_event_ids`, `parent_event_id` |

A *session* is one user conversation or job. An *execution* is one run of the agent loop inside it. `sequence` increases by one per event within an execution, so gaps are visible as missing evidence.

## Ingestion rules

| Case | Result |
|---|---|
| New valid event | Stored, `202` |
| Same `event_id`, same content hash | Accepted as a duplicate, nothing stored |
| Same `event_id`, different content | That event is rejected as `event_conflict` and recorded, because it may be tampering |
| Some events in a batch rejected | `207`: the others are stored, and the response gives an error for each rejected index |
| A single event rejected | `422`, or `409` for a conflict |
| Unsupported major `schema_version` | Rejected with the supported versions |
| Body or batch over the limit | `413`; the SDK splits and retries |
| Too many events, or backlog over the limit | `429` or `503` with `Retry-After` |
| A session ID that belongs to another agent | That event is rejected as `session_conflict` and recorded |
| An integer beyond ±(2^53−1) | That event is rejected as `number_out_of_range` |
| A NUL character in text | Replaced with U+FFFD, so it cannot be used to stay out of the log |

Error responses name the field and the reason. They never repeat the submitted value, which could be a secret.

`content_hash` is SHA-256 over `canonical(event)` after server-side redaction. JCS follows JavaScript number rules, so integers beyond ±(2^53−1) are refused. Tools must pass such values as strings.

The [SDK](../guides/SDK.md) retries on network errors and on every status that could change, with exponential backoff and jitter. Retries are safe because `event_id` is created once, on capture. Its buffer is bounded: when full, it drops the oldest model call, or the oldest event if there is none, and counts it. The missing `sequence` numbers show the loss on the server. SDK failures never raise into the agent. That is acceptable only because the SDK is monitoring; the gateway behaves the opposite way.

## Redaction and retention

- **By key**: values under names such as `password`, `token`, `authorization`, `api_key`, `cookie` and `secret` are always replaced.
- **By pattern**: private key blocks, JWTs, cloud and LLM provider key formats, connection strings with passwords, and card numbers that pass a Luhn check.
- **Replacement** is `[REDACTED:<kind>:<fingerprint>]`. The fingerprint is the first 12 hex characters of an HMAC-SHA-256 under a per-tenant key, so the same secret can be recognised in two events. A plain hash would let someone guess weak secrets offline.
- **Payload capture** is `full_redacted`, `metadata_only` or `none`, per tenant. A setting per tool is planned.
- **Session scope** is taken from the first `session.start`. A later one cannot widen it.
- **Retention** deletes rows from `event_payloads`, 30 days by default. The event row and its hash remain, so timelines survive.

Pattern redaction misses secrets with no recognisable form. This is a known limitation, and the reason `metadata_only` exists.

## OpenTelemetry mapping

The [GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai) are still at *Development* status, moved to their own repository in 2026, and can change without a deprecation period. Agent SOC therefore keeps its own contract and maps at the edge. The map is versioned, and the names below were checked against that repository's registry on 2026-12-30.

| OpenTelemetry | Agent SOC |
|---|---|
| `invoke_agent` span | `session.start`, `session.end`; nested runs belong to the outer session |
| `chat`, `text_completion`, `generate_content` spans | `model.invocation`, without its text |
| `execute_tool` span | `tool.call`, `tool.result` |
| `gen_ai.conversation.id` | Used to derive `session_id` (UUIDv5 of the agent and conversation) |
| `gen_ai.agent.name` | Part of the session's `task` text; never used as identity |
| `gen_ai.tool.name`, `gen_ai.tool.call.id` | `tool_name`, `call_id` |
| `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` | `arguments`, `output` (opt-in in OTel, and marked sensitive) |
| `error.type`, span status | `error`, `status` |
| `gen_ai.request.model`, `gen_ai.response.model` | `request_model`, `response_model` |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` | `input_tokens`, `output_tokens` |

A span is exported when it ends, so an OTel-only integration sees a tool call after it ran. Such agents are always `monitoring_only`.
