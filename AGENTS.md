# Project instructions — Agent-Native Compute Lease Platform

You are building the platform specified in `docs/DESIGN.md` (product/API spec, v1.1).
How to build it (stack, layout, data model, tasks) is in `docs/IMPLEMENTATION.md`.
If the two disagree, **DESIGN.md wins on behaviour, IMPLEMENTATION.md wins on structure**. If you cannot resolve a conflict, stop and ask; do not invent behaviour.

## Priorities (in this order)

1. Security
2. Correctness of money (holds, charges, caps, refunds, ledger)
3. Agent experience (CLI/REST/MCP ergonomics)
4. Everything else

## How to work

- Work task by task from `docs/IMPLEMENTATION.md` §9. Each task has an ID (e.g. `A1-07`), files, and acceptance tests.
- Before coding a task: read the task, the DESIGN sections it cites, and the security invariants (§7 of IMPLEMENTATION.md) it touches.
- Write the acceptance tests first, then the code, then run the checks below.
- One task per commit/PR. Commit message: `A1-07: <summary>`.
- After any change to `internal/auth`, `internal/money`, `internal/ledger`, `internal/policy`, `internal/endpointkeys`, `internal/approval`, `nodeagent/gateway` or `api/openapi.yaml`: run the `security-reviewer` subagent on the diff before declaring the task done.
- Update `docs/PROGRESS.md` (task ID, status, notes) when a task is done.

## Commands

```
make gen          # oapi-codegen + sqlc; run after editing api/openapi.yaml or db/queries/*.sql
make lint         # gofmt -l, go vet, staticcheck, govulncheck
make test         # unit tests (no Docker)
make test-int     # integration tests (testcontainers: Postgres)
make test-sec     # security invariant suite (tests/security/...)
make check        # gen + lint + test + test-int + test-sec — must pass before a task is done
make dev          # docker compose: postgres + api + approval web + fake node
```

## Hard rules (never break; tests in tests/security enforce them)

1. **Money is never a float.** Use `money.Amount` (decimal string + ISO 4217 currency). Arithmetic across currencies panics in tests and returns `REGION_MISMATCH` in the API.
2. **Caps are enforced in the database transaction** that creates the hold (row lock on the wallet). Never check caps in one transaction and write in another.
3. **Agent credentials can never approve anything.** Only a human_token bound to that exact `confirmation_id` / policy proposal can. No MCP tool or CLI command approves.
4. **Every agent request is signature-verified** (`X-QL-Agent-Sig`) with timestamp skew ≤ 5 min and a nonce that has not been seen. No route is exempt except `POST /v1/oauth/device` and public catalog reads.
5. **Ledger is append-only.** No UPDATE/DELETE on `ledger_entries` (DB trigger enforces). Corrections are new entries.
6. **Secrets are never logged or returned twice.** Endpoint keys and refresh tokens are stored as hashes; the plaintext exists only in the one response that created it. Log redaction middleware must stay on.
7. **Responses never contain instructions.** Human-readable text goes in `note` objects. Third-party and LLM-generated text carries `"untrusted": true` (and `"generated": true` for LLM output).
8. **Approval pages render only server-side data.** Never put agent-supplied text on an approval page except the agent's registered display name, HTML-escaped, labelled as such.
9. **All writes require `Idempotency-Key`**, scoped per agent. Same key + different body → 409.
10. **Region isolation.** A wallet, node, schedule and contract share one region. Queries that touch money filter by region.
11. **No plaintext through the tunnel operator.** frps routes by SNI only; TLS terminates on the node gateway.
12. **Webhook targets** must be HTTPS and must not resolve to private/loopback/link-local ranges (check at registration and at each delivery).

## Code conventions

- Go 1.23+. Standard library first; dependencies listed in IMPLEMENTATION.md §2 only. Adding a dependency needs a line in `docs/DECISIONS.md`.
- `context.Context` first arg on every I/O function. No global state except config loaded at start.
- Errors: return `apierr.Error{Code, HTTP, Detail, Remediation}`; codes are SCREAMING_SNAKE and listed in `internal/apierr/codes.go`. Never return raw Go errors to clients.
- SQL lives in `db/queries/*.sql` (sqlc). No string-built SQL.
- Time: store UTC; convert to region timezone only for billing-day/month boundaries and display.
- JSON canonicalisation for anything signed or hashed: RFC 8785 (JCS) via `internal/canonjson`.
- Tests: table-driven; integration tests named `TestInt_*`; security tests named `TestSec_*`.

## Do not

- Do not change `api/openapi.yaml` response shapes under `/v1` once A0 is tagged; add fields only.
- Do not disable or skip tests to make `make check` pass.
- Do not commit real keys, tokens, `.env` files or test wallets with real money.
- Do not implement payment-rail integrations, regional compliance or production frps deployment without a human-approved task; stub them behind interfaces.
