# Audit fixes implementation plan (2026-12-19)

> Track steps with `- [x]`. One finding per commit: `AUDIT-<ID>: <summary>`.

**Goal:** Resolve actionable findings in `docs/smartLease-audit-2026-12-19.md`.

**Spec:** `docs/superpowers/specs/2026-12-19-audit-fixes-design.md`.

**Tech stack:** Go 1.26, Postgres 16, frp, vLLM, OpenAPI/sqlc codegen.

## Global constraints

- Security invariants in `AGENTS.md` and `docs/IMPLEMENTATION.md` §7 hold.
- Money exact decimal (SI-1); caps under wallet lock (SI-2); no agent approval
  (SI-3); signed requests (SI-4..7); append-only ledger (SI-11).
- Local checks: `make gen lint test test-sec`; integration/e2e compile via
  `go test -run '^$' ./...` (Docker unavailable locally → CI gate).

## Review focus

- Host-bound signature v2: relayed request to a different host must fail;
  CLI refuses credentials bound to another origin and non-loopback http.
- Streaming metering: usage captured from streamed SSE including client
  disconnect mid-stream; missing usage chunk fails closed (no free usage).
- Caps: credits do not raise monthly spend; confirmation bypass limited to
  approved reason codes and approved month-to-date ceiling.
- MCP HTTP: bearer token required; no token = 401 before tool dispatch.
- Nodeagent: gateway/tunnel connected in real binary; ip_allow rejected ever.

---

### Task 1: H1 — Host-bound signatures + CLI origin binding

**Files:**
- `internal/auth/signature.go`, `middleware.go`, `auth.go`
- `internal/butler/client.go`, `credentials.go`, `app.go`
- `cmd/api/main.go`, `server.go`
- `internal/mcp` tests/fixtures as needed
- tests updating `SignRequest`/`VerifyRequestSignature` call sites

**Interfaces:**
- `auth.SignRequest(priv, agent, host, method, path, body, accessToken, ts, nonce) string` (header `v2`)
- `auth.VerifyRequestSignature(pub, host, method, path, body, accessToken, header, now)`
- `auth.NewMiddleware(store, now, publicHost)`
- `auth.Config.APIHost`; `cmd/api` `Config.APIHost` / `PUBLIC_API_HOST` env (default host of `APP_BASE_URL`)
- `butler.Credentials.APIOrigin`; `NewClient` validates URL scheme (https unless loopback) and origin binding.

Steps:
- [x] Add v2 host-bound signed string + parse/verify; server rejects wrong host/version.
- [x] CLI signs request host; stores/validates API origin; rejects http non-loopback.
- [x] Update all call sites/tests; add SI test host A signature rejected by host B; CLI mismatch-origin refusal test.
- [x] `go test` unit/sec + compile all; commit.

### Task 2: H2 — Streaming inference metering

- [x] Gateway streams response incrementally (flush per chunk) with size cap.
- [x] Force `stream_options.include_usage=true`; parse final SSE usage chunk.
- [x] Missing usage after stream: fail closed (end stream + flag lease) / local token fallback per tests.
- [x] Tests: streaming usage, client disconnect mid-stream, missing usage chunk.
- [x] Checks + commit.

### Task 3: M2 — Credits excluded from monthly cap spend

- [x] Change `db/queries/caps.sql` monthly sum to `rental_hour`/`usage` only (keep exact limits; open holds unchanged).
- [x] Regression test: SLA credit does not increase MTD cap spend / cannot trigger OVER_MONTHLY_CAP.
- [x] Record decision in DECISIONS; checks; commit.

### Task 4: M3 — Narrow approved cap bypass

- [x] Persist approved cap reason code(s) and approved month-to-date after in confirmation subject.
- [x] At sign: bypass only approved reason codes; re-check current MTD after hold <= approved MonthToDateAfter else confirmation mismatch.
- [x] Tests: approval for monthly cap does not bypass concurrency/per-lease; later spending over approved MTD rejected.
- [x] Record decision; checks; commit.

### Task 5: M8 — Verification process truth

- [x] Update PROGRESS/DECISIONS with exact CI-gate status and required security review focus list; add CI required-check note if workflow file exists; ensure all integration/e2e compile locally.
- [x] Commit.

### Task 6: H3 + M1 + L3 — Nodeagent assembly, ip_allow rejection, gateway path/size limits

- [x] Gateway allow-list paths (`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`) and request/response body limits; tests.
- [x] M1: endpoint key API rejects non-empty `ip_allow` with clear error+remediation; OpenAPI description; tests.
- [x] H3: nodeagent real mode wiring mTLS control → supervisor → gateway (key hashes/throttle/usage sink) → tunnel frpc; pluggable per-lease cert source; unit/config tests + CI-gated binary e2e.
- [x] PROGRESS marks library vs integration honestly; checks; commit(s).

### Task 7: M6 + M7 + L1 + L2 — Hardening

- [x] M6: migration/owner vs app DB role guidance + migration creating restricted app role/grants (no UPDATE/DELETE/TRUNCATE/ownership on ledger_entries); periodic ledger verification worker job alerting on break; tests.
- [x] M7: MCP HTTP requires random bearer token stored next to credentials (or explicit `--no-auth` only? no — token required); constant-time check; tests.
- [x] L1: verify signature before nonce insert; worker GC for nonces + expired idempotency; tests.
- [x] L2: no cwd fallback, loud warning on file fallback, Windows user-only ACL; tests.
- [x] Checks; commit(s).

### Task 8: M4/M5 records + §12

- [x] Document M4 per-node frp credentials/authorization plugin plan and M5 KMS envelope encryption plan in DECISIONS/PROGRESS with exact open owner decisions; no fake implementation.

### Task 9: L4/L5 records + final verification

- [x] Record first-period auto-renew fail-closed decision in DESIGN/DECISIONS (or implement list-rate variant per owner instruction); record ledger throughput ceiling measurement note.
- [x] Run full local gates (`make gen lint test test-sec`, compile e2e/int); update PROGRESS.
