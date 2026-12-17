# Progress

| Task | Status | Notes |
|---|---|---|
| A0-01 | done (9d85963) | repo skeleton, Makefile targets, docker-compose (postgres 16), CI workflow running `make check`; `make check` green on empty project |
| A0-02 | done (92c50dd) | `internal/money` (ISO 4217 allow-list, exact decimal Amount, canonical JSON, currency guards) + `internal/region` (region registry, currency/timezone rules, region-bound Money, mismatch errors); unit tests + SI-1/SI-14 security tests; security-reviewer PASS. Deferred low notes for later: region.Money wire JSON, arithmetic numeric(20,6) bounds, invalid-amount String behavior, SI-1 cross-package type check |
| A0-03 | done (2030f02) | `internal/canonjson` RFC 8785 JCS: UTF-16 key sorting, JCS string escaping, ECMAScript number serialization, duplicate-key/surrogate/UTF-8/range rejection, Canonicalize + Hash; RFC 8785 test vectors + SI-12 security test. security-reviewer subagent could not run (Token Plan quota reached); self-reviewed against SI-12/RFC 8785 |
| A0-04 | done (b343f53) | `db/migrations/0001_initial.sql`: regions, users, passkeys, wallets, agents, device_requests, access_tokens, refresh_tokens, request_nonces, audit_log with FK indexes and money/status CHECKs; `TestInt_Migrations0001UpDown` verifies goose up/down/up/down and schema constraints (testcontainers in CI, `TEST_DATABASE_URL` override verified locally against PostgreSQL 16.9); follow-up eefa421 added container readiness wait |
| A0-05 | done (75c6cbf) | `api/openapi.yaml` OpenAPI 3.1 skeleton (auth, catalog, quote, wallet read, reports read; Money/ErrorResponse/spec_version; public vs Bearer+signature security), `api/oapi-codegen.yaml`, generated `api/api.gen.go`, Redocly lint wired into `make lint` (0 warnings), Go toolchain 1.26.12; follow-up c850ef7 scoped staticcheck config for generated api package; GitHub Actions CI green; security-reviewer subagent could not run (Token Plan quota reached); self-reviewed against AGENTS rules incl. Idempotency-Key on revoke |
| A0-06 | todo | `internal/apierr`, redaction logger, request-id, rate limiter; unit tests + SI-10 scaffold |

Statuses: todo · in-progress · blocked (say why) · done (commit hash)
