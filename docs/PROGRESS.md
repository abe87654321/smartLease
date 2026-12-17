# Progress

| Task | Status | Notes |
|---|---|---|
| A0-01 | done (9d85963) | repo skeleton, Makefile targets, docker-compose (postgres 16), CI workflow running `make check`; `make check` green on empty project |
| A0-02 | done (92c50dd) | `internal/money` (ISO 4217 allow-list, exact decimal Amount, canonical JSON, currency guards) + `internal/region` (region registry, currency/timezone rules, region-bound Money, mismatch errors); unit tests + SI-1/SI-14 security tests; security-reviewer PASS. Deferred low notes for later: region.Money wire JSON, arithmetic numeric(20,6) bounds, invalid-amount String behavior, SI-1 cross-package type check |
| A0-03 | done (2030f02) | `internal/canonjson` RFC 8785 JCS: UTF-16 key sorting, JCS string escaping, ECMAScript number serialization, duplicate-key/surrogate/UTF-8/range rejection, Canonicalize + Hash; RFC 8785 test vectors + SI-12 security test. security-reviewer subagent could not run (Token Plan quota reached); self-reviewed against SI-12/RFC 8785 |
| A0-04 | done (b343f53) | `db/migrations/0001_initial.sql`: regions, users, passkeys, wallets, agents, device_requests, access_tokens, refresh_tokens, request_nonces, audit_log with FK indexes and money/status CHECKs; `TestInt_Migrations0001UpDown` verifies goose up/down/up/down and schema constraints (testcontainers in CI, `TEST_DATABASE_URL` override verified locally against PostgreSQL 16.9) |

Statuses: todo · in-progress · blocked (say why) · done (commit hash)
