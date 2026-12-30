# Implementation status

Updated 2026-12-30.

**Current phase:** 1, backend foundation, is complete. **Next:** Phase 2, the Python SDK and simulated agents.

**Nothing is detected or blocked yet.** The platform records what agents report, and that is all.

| Module | State |
|---|---|
| A. Agent registry | Built. Tool enforcement routes wait for Phase 6. |
| B. Telemetry SDK | Contract and redaction built; the SDK itself is Phase 2 |
| C. Event pipeline | Built up to storage and integrity checking; no detection step |
| L. Audit | Hash chain and verification built; signed checkpoints are Phase 8 |
| D to K, M, N | Not started |

## Tests

Last full run on 2026-12-30, against real PostgreSQL 17 and Redis 8, as the real service roles.

| Suite | Passed | Failed |
|---|---|---|
| Event contract and redaction | 64 | 0 |
| Backend | 106 | 0 |
| **Total** | **170** | **0** |

Also passing: `ruff`, `mypy --strict`, the import check, and 68 design checks for the parts not built yet. The Docker Compose stack was started and the API guide's walkthrough run against it, including with Redis stopped. The CI workflow has not run yet, because nothing has been pushed.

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
- Members are managed from the command line. There is no password change or reset yet.
- No TLS, and Compose uses a PostgreSQL superuser for migrations. Local use only until Phase 10.
- Risk weights are judgement, and the detection rules have only been run on the demonstration events.
- See also [what the design does not protect against](docs/architecture/THREAT_MODEL.md#what-this-design-does-not-protect-against).
