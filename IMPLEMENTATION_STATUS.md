# Implementation status

Updated 2026-12-30.

**Current phase:** 2, the Python SDK and simulated agents, is complete. **Next:** Phase 3, detection and risk scoring.

**Nothing is detected or blocked yet.** The platform records what agents report, and that is all.

| Module | State |
|---|---|
| A. Agent registry | Built. Tool enforcement routes wait for Phase 6. |
| B. Telemetry SDK | Built, with OpenTelemetry import |
| C. Event pipeline | Built up to storage and integrity checking; no detection step |
| L. Audit | Hash chain and verification built; signed checkpoints are Phase 8 |
| N. Benchmark | Two scripted scenarios exist; no runner or measurements |
| D to K, M | Not started |

## Tests

Last full run on 2026-12-30, against real PostgreSQL 17 and Redis 8, as the real service roles.

| Suite | Passed | Failed |
|---|---|---|
| Event contract and redaction | 64 | 0 |
| SDK | 47 | 0 |
| Simulator | 6 | 0 |
| Backend, including the SDK against the real API | 110 | 0 |
| **Total** | **227** | **0** |

Also passing: `ruff`, `mypy --strict`, the import check, and 68 design checks for the parts not built yet. The Docker Compose stack was started and the API guide's walkthrough run against it, including with Redis stopped (Phase 1). Both simulator scenarios were run against it too (Phase 2). The CI workflow has not run yet, because nothing has been pushed.

### Phase 2 acceptance criteria

| Criterion | Test |
|---|---|
| The simulated agent's full event sequence is stored correctly | `test_the_simulated_agent_is_recorded_completely` |
| The SDK never raises into the agent | `test_broken_monitoring_code_does_not_reach_the_agent`, `test_record_failures_do_not_reach_the_agent`, `test_a_revoked_key_does_not_disturb_the_agent` |
| Stopping the API mid-run loses no buffered events | `test_no_buffered_event_is_lost_when_the_api_stops` |

### Phase 1 acceptance criteria

| Criterion | Test |
|---|---|
| Acceptance 9: audit tampering is detected | `backend/tests/test_audit.py` |
| Acceptance 10: tenants are isolated | `backend/tests/test_tenancy.py` |
| Forged reporter, tenant and enforcement fields are rejected | `test_forged_server_fields_are_rejected` |
| Duplicates are stored once | `test_duplicates_are_stored_once`, `test_concurrent_duplicates_are_stored_once` |
| Events survive a Redis outage | `test_events_survive_a_redis_outage` |
| Planted secrets appear in no table, log or response | `test_planted_secrets_are_stored_logged_and_returned_nowhere` |
| Migrations run up and down | `test_up_down_up_on_an_empty_database` |

Acceptance tests of the whole platform: **2 of 12** pass. The other ten belong to later phases.

## Known limitations

- **"Processed" events have not been checked for threats.** It means stored intact.
- Someone with full database access can rewrite the end of the audit chain, and its head, without being detected. A test documents this. Signed checkpoints close the gap in Phase 8.
- Redaction finds secrets by field name and known formats only. A password in ordinary prose is stored. `metadata_only` capture avoids this.
- The SDK keeps unsent events in memory only. They are lost if the agent's process is killed.
- A compromised agent can send false events, or none. Only gateway records (Phase 6) will be trustworthy.
- An agent that uses only OpenTelemetry has no trust or classification labels, so detection will know less about it.
- Members are managed from the command line. There is no password change or reset yet.
- No TLS, and Compose uses a PostgreSQL superuser for migrations. Local use only until Phase 10.
- Risk weights are judgement, and the detection rules have only been run on the demonstration events.
- See also [what the design does not protect against](docs/architecture/THREAT_MODEL.md#what-this-design-does-not-protect-against).
