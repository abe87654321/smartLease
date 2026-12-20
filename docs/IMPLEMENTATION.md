# Implementation Design — Agent-Native Compute Lease Platform

> Companion to `docs/DESIGN.md` (v1.2). DESIGN.md says **what** the system does; this document says **how to build it**: stack, repository layout, components, data model, algorithms, security invariants, and an ordered task list with acceptance tests.
> Audience: the opencode build agent and human reviewers.
> Version 1.1 · 2026-12-19

---

## 1. Scope of the first build

In scope (phases A0–A3 of DESIGN.md §11):
- control-plane API (REST `/v1`), CLI `butler`, MCP server `compute-lease`;
- identity: device flow, agent keys, sender-constrained tokens, human approvals with passkeys;
- contracts, ledger, holds/charges, caps, renewal, usage metering;
- node agent (runs on GPU nodes): vLLM supervisor, inference gateway, frpc;
- events (SSE, polling, webhooks), reports, audit, SLA probes.

Stubbed behind interfaces (no real integration until a human-approved task):
- payment rails (`internal/payments`: `Fake` implementation only),
- regional compliance checks (`internal/compliance`: allow-list config),
- IM notifications (`internal/notify`: log + webhook only),
- production frps fleet (dev uses a local frps container).

Out of scope: community nodes (A4), multi-region wallets per user beyond one per region, confidential compute.

---

## 2. Technology decisions

| Concern | Choice | Why |
|---|---|---|
| Language | **Go 1.23+** for everything (API, CLI, MCP, node agent) | single static binaries; frp is Go; one toolchain |
| HTTP | `net/http` (Go 1.22 pattern routing) | no framework needed |
| API contract | **OpenAPI 3.1** in `api/openapi.yaml`, server/client types via `oapi-codegen` | spec-first; CLI and MCP reuse the generated client |
| Database | **PostgreSQL 16** (only datastore in v1) | transactions + row locks for money; LISTEN/NOTIFY for events |
| SQL | `sqlc` + `pgx/v5` | typed queries, no ORM |
| Migrations | `goose` | plain SQL files |
| Decimal | `shopspring/decimal` wrapped in `internal/money` | no floats for money |
| Crypto | stdlib `crypto/ed25519`, `crypto/sha256`, `crypto/rand` | no custom crypto |
| Passkeys | `go-webauthn/webauthn` | human approval |
| Canonical JSON | RFC 8785 (JCS) — small in-house package `internal/canonjson` with test vectors | signing/hashing contracts and ledger |
| MCP | official Go MCP SDK (`modelcontextprotocol/go-sdk`) | standard tools/resources |
| CLI | `spf13/cobra` | `--help` as documentation |
| Approval web | server-rendered `html/template`, no JS framework; strict CSP | minimal attack surface |
| Tunnel | frp (`frpc` on node, `frps` per region) as external binaries | see DESIGN §2.3 |
| Inference engine | vLLM (container on node) | per DESIGN workload |
| Tests | `go test`, `testcontainers-go` (Postgres), `httptest` | |
| Lint/security | `gofmt`, `go vet`, `staticcheck`, `govulncheck` | |

Any change to this table → entry in `docs/DECISIONS.md`.

---

## 3. Repository layout

```
.
├── AGENTS.md
├── Makefile
├── docker-compose.yml               # dev: postgres, api, approval, frps, fake-node
├── api/
│   └── openapi.yaml                 # source of truth for /v1
├── cmd/
│   ├── api/                         # control-plane server (REST + SSE + approval web)
│   ├── butler/                      # CLI
│   ├── mcp/                         # MCP server (stdio + streamable HTTP)
│   ├── worker/                      # background jobs: renewal, billing ticks, webhooks, SLA
│   └── nodeagent/                   # runs on GPU node
├── internal/
│   ├── apierr/                      # error type + codes
│   ├── auth/                        # device flow, tokens, request-signature verification
│   ├── approval/                    # confirmations, human tokens, passkeys, approval pages
│   ├── policy/                      # policy objects, proposals, versioning
│   ├── money/                       # Amount, currency, region→currency
│   ├── region/                      # region registry, timezones, schedules
│   ├── pricing/                     # time-of-use schedules, usage prices, quotes
│   ├── caps/                        # cap evaluation (inside tx)
│   ├── lease/                       # state machine, contracts, renewal evaluator
│   ├── contract/                    # contract build, canonicalise, sign, verify
│   ├── ledger/                      # append-only hash-chained ledger
│   ├── billing/                     # holds, hourly charges, usage charges, refunds, credits
│   ├── endpointkeys/                # show-once keys, rotation, revocation
│   ├── nodes/                       # node registry, scheduling, node-agent protocol
│   ├── events/                      # outbox, SSE, polling, webhooks
│   ├── reports/                     # summary/usage/cost/performance/sla/anomalies/ask
│   ├── sla/                         # probes, status flag, credits
│   ├── audit/                       # audit log queries
│   ├── idempotency/                 # per-agent idempotency store
│   ├── canonjson/                   # RFC 8785
│   ├── redact/                      # log redaction
│   ├── payments/                    # interface + Fake
│   ├── compliance/                  # interface + config allow-list
│   └── notify/                      # interface + log/webhook
├── nodeagent/
│   ├── supervisor/                  # vLLM container lifecycle, healthchecks
│   ├── gateway/                     # TLS termination, API-key check, metering
│   └── tunnel/                      # frpc config + process management
├── db/
│   ├── migrations/                  # goose SQL
│   └── queries/                     # sqlc
├── tests/
│   ├── e2e/                         # full flows against docker-compose
│   └── security/                    # TestSec_* invariant suite
└── docs/
    ├── DESIGN.md
    ├── IMPLEMENTATION.md
    ├── DECISIONS.md
    └── PROGRESS.md
```

---

## 4. Components

```
          agent (CLI / MCP / REST)                       user phone
                    │  HTTPS + X-QL-Agent-Sig                 │ HTTPS + passkey
                    ▼                                         ▼
          ┌───────────────────────────── cmd/api ─────────────────────────────┐
          │ auth · policy · lease · contract · billing · caps · endpointkeys   │
          │ events(SSE/poll) · reports · audit · approval web                  │
          └───────────────┬───────────────────────────────┬───────────────────┘
                          │ Postgres (single source of truth) │
          ┌───────────────┴───────────┐        ┌──────────┴───────────────┐
          │ cmd/worker                │        │ node control channel      │
          │ renewal · billing ticks · │        │ (nodeagent ↔ api, mTLS,   │
          │ webhooks · SLA probes ·   │        │  outbound from node)      │
          │ key-expiry · grace timers │        └──────────┬───────────────┘
          └───────────────────────────┘                   │
                                                   ┌──────┴────────────────┐
  user's app ──HTTPS(SNI)──▶ frps (region, ×2) ──▶ │ nodeagent             │
                                                   │ frpc → gateway → vLLM │
                                                   └───────────────────────┘
```

### 4.1 cmd/api
Stateless HTTP server. All state in Postgres. Middleware order: request-id → redaction logger → rate limit → auth (token lookup + signature verify) → idempotency (writes) → handler. Approval web served under `/approve/*` and `/link/*` on a separate host name (`app.<domain>`) with its own cookie and CSP.

### 4.2 cmd/worker
Runs periodic jobs with Postgres advisory locks (one active instance per job):
| Job | Interval | Purpose |
|---|---|---|
| `billing.hourly` | 5 min | close completed hours: skip platform-down hours (v1.2 C-5), compute time-of-use charge per active/expiring lease and retention charge per suspended lease (v1.2 C-1), write ledger entries |
| `usage.ingest` | 60 s | read metering batches from node agents, charge usage, evaluate usage caps |
| `renewal.evaluate` | 5 min | leases with expiry ≤ notice window: run §6.4 evaluator |
| `lease.timers` | 60 s | grace expiry, provisioning timeouts, key overlap expiry, suspended-lease auto-release (v1.2) |
| `events.webhooks` | continuous | deliver outbox to webhook subscribers with retries |
| `sla.probe` | 60 s | in-region probes of every active endpoint; update `sla_status` |
| `sla.settle` | at period end | compute uptime, apply credits |
| `confirmations.expire` | 60 s | expire past-deadline confirmations |

### 4.3 cmd/butler (CLI)
Uses the generated OpenAPI client. Handles: key generation, keychain storage (OS keychain via `zalando/go-keyring`, fallback 0600 file under `$XDG_CONFIG_HOME/butler/`), request signing, token refresh, idempotency keys (`<agent_id>:<uuidv7>`; reuse the same key on automatic retry), contract signing step, `--format json|md`. Exit codes: 0 ok, 2 usage error, 3 `pending_confirmation`, 4 API error (JSON error on stdout), 5 network.

### 4.4 cmd/mcp
Thin wrapper over the same client package as the CLI. Tools per DESIGN §10.2. No approval tool exists. Tool results return JSON; when a call yields `pending_confirmation`, return it as a normal result (not an error) so the agent relays the QR/link.

### 4.5 nodeagent
- **control channel**: outbound HTTPS with node client certificate to `api` (`/node/v1/*`), long-poll for desired state (lease assignments, recipe, keys hashes), push heartbeats, deploy stages, metering batches.
- **supervisor**: pulls weights by recipe, starts vLLM container bound to localhost, healthchecks, reports `deploy.stage`.
- **gateway**: listens on localhost; frpc forwards raw TLS to it. Terminates TLS with the per-lease cert, checks `Authorization: Bearer qlk_…` against the hashed key set (constant-time compare of SHA-256), enforces usage-cap throttle flag from control plane, meters tokens per request (from vLLM usage fields), proxies to vLLM. Never logs request/response bodies.
- **tunnel**: writes frpc config (TLS to frps on, per-node credentials, `https` proxy type with the lease's custom domain → SNI routing, no TLS plugin), supervises frpc process.
- On lease end: revoke keys locally, stop vLLM, wipe non-cache state, report `wiped`.

---

## 5. Data model (PostgreSQL)

Conventions: ids are `text` with prefix (`w_`, `ag_`, `ls_`, `ct_`, `cf_`, `pol_`, `nd_`, `ek_`), generated as prefix + ULID. Money columns: `numeric(20,6)` + `currency char(3)`. Timestamps `timestamptz` (UTC).

```sql
-- regions & pricing
CREATE TABLE regions (
  id text PRIMARY KEY,                 -- 'cn-gd', 'us-east'
  currency char(3) NOT NULL,           -- 'CNY', 'USD'
  timezone text NOT NULL,              -- 'Asia/Shanghai', 'America/New_York'
  jurisdiction text NOT NULL,          -- 'CN', 'US'
  enabled boolean NOT NULL DEFAULT false
);
CREATE TABLE tou_schedules (           -- time-of-use multipliers, versioned, immutable
  id text PRIMARY KEY,                 -- 'tou-cn-gd-2026'
  region_id text NOT NULL REFERENCES regions,
  hours jsonb NOT NULL,                -- 24 entries: multiplier per local hour, e.g. "0.70"
  valid_from date NOT NULL
);
CREATE TABLE usage_prices (
  id text PRIMARY KEY, region_id text NOT NULL REFERENCES regions,
  model text NOT NULL, per_1m_in numeric(20,6), per_1m_out numeric(20,6), per_1m_cache numeric(20,6),
  currency char(3) NOT NULL, valid_from date NOT NULL
);

-- users, wallets, agents
CREATE TABLE users (id text PRIMARY KEY, created_at timestamptz NOT NULL);
CREATE TABLE passkeys (id bytea PRIMARY KEY, user_id text NOT NULL REFERENCES users, public_key bytea NOT NULL, sign_count bigint NOT NULL, created_at timestamptz NOT NULL);
CREATE TABLE wallets (
  id text PRIMARY KEY, user_id text NOT NULL REFERENCES users,
  region_id text NOT NULL REFERENCES regions, currency char(3) NOT NULL,
  balance numeric(20,6) NOT NULL DEFAULT 0,       -- available, excludes holds
  held numeric(20,6) NOT NULL DEFAULT 0,
  UNIQUE (user_id, region_id),
  CHECK (balance >= 0 AND held >= 0)
);
CREATE TABLE agents (
  id text PRIMARY KEY, wallet_id text NOT NULL REFERENCES wallets,
  display_name text NOT NULL, pubkey bytea NOT NULL, key_fp text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','frozen','revoked')),
  frozen_reason text, created_at timestamptz NOT NULL, revoked_at timestamptz
);
CREATE TABLE device_requests (
  device_code_hash bytea PRIMARY KEY, user_code text UNIQUE NOT NULL,
  agent_name text NOT NULL, agent_pubkey bytea NOT NULL, requester_ip inet NOT NULL,
  status text NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
  agent_id text, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL
);
CREATE TABLE access_tokens (
  token_hash bytea PRIMARY KEY, agent_id text NOT NULL REFERENCES agents,
  scopes text[] NOT NULL, expires_at timestamptz NOT NULL
);
CREATE TABLE refresh_tokens (
  token_hash bytea PRIMARY KEY, agent_id text NOT NULL REFERENCES agents,
  family_id text NOT NULL, used_at timestamptz, expires_at timestamptz NOT NULL
);
CREATE TABLE request_nonces (agent_id text, nonce text, seen_at timestamptz NOT NULL, PRIMARY KEY (agent_id, nonce));

-- policy & approvals
CREATE TABLE policies (
  id text NOT NULL, version int NOT NULL, agent_id text NOT NULL REFERENCES agents,
  body jsonb NOT NULL, body_hash bytea NOT NULL, approved_at timestamptz NOT NULL,
  PRIMARY KEY (id, version)
);
CREATE TABLE policy_proposals (id text PRIMARY KEY, agent_id text NOT NULL, body jsonb NOT NULL, status text NOT NULL, created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL);
CREATE TABLE confirmations (
  id text PRIMARY KEY, agent_id text NOT NULL REFERENCES agents,
  kind text NOT NULL CHECK (kind IN ('create_lease','renew','topup','policy_change','cap_raise')),
  subject jsonb NOT NULL,              -- server-built summary shown on the approval page
  subject_hash bytea NOT NULL,
  status text NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
  deadline timestamptz NOT NULL, approved_at timestamptz, created_at timestamptz NOT NULL
);
CREATE TABLE human_tokens (token_hash bytea PRIMARY KEY, confirmation_id text NOT NULL REFERENCES confirmations, user_id text NOT NULL, used_at timestamptz, expires_at timestamptz NOT NULL);

-- nodes & leases
CREATE TABLE nodes (
  id text PRIMARY KEY, region_id text NOT NULL REFERENCES regions,
  node_class text NOT NULL, location_class text NOT NULL, trust text NOT NULL CHECK (trust IN ('platform','community')),
  cert_fp text NOT NULL, status text NOT NULL, last_heartbeat timestamptz
);
CREATE TABLE benchmarks (id text PRIMARY KEY, node_class text, recipe_id text, engine_version text NOT NULL, method text NOT NULL, ctx_in int, decode_tok_s numeric, ttft_ms numeric, measured_at timestamptz);
CREATE TABLE recipes (id text PRIMARY KEY, model text, quant text, engine text, engine_image text NOT NULL DEFAULT 'vllm/vllm-openai', engine_version text NOT NULL DEFAULT '0.11.0', params jsonb, mem_required_gb numeric);
CREATE TABLE node_accelerators (           -- v1.2 C-2: structured accelerator inventory per node class
  node_class text NOT NULL,
  model text NOT NULL,
  count int NOT NULL CHECK (count > 0),
  vram_gb_per_card int NOT NULL CHECK (vram_gb_per_card > 0),
  power_w int NOT NULL DEFAULT 0 CHECK (power_w >= 0),
  interconnect text NOT NULL,
  PRIMARY KEY (node_class, model)
);
CREATE TABLE leases (
  id text PRIMARY KEY, wallet_id text NOT NULL REFERENCES wallets, agent_id text NOT NULL REFERENCES agents,
  region_id text NOT NULL, node_id text REFERENCES nodes, contract_id text,
  state text NOT NULL CHECK (state IN ('draft','signed','provisioning','active','expiring','suspended','terminating','terminated','failed')),
  sla_status text NOT NULL DEFAULT 'ok' CHECK (sla_status IN ('ok','degraded','breached')),
  period_start timestamptz, period_end timestamptz,
  suspended_at timestamptz,              -- v1.2 C-1: set on suspend, cleared on resume
  suspend_release_at timestamptz,        -- v1.2 C-1: suspended_at + pricing.retention.release_after_hours
  version int NOT NULL DEFAULT 0       -- optimistic concurrency for state transitions
);
CREATE TABLE contracts (
  id text PRIMARY KEY, lease_id text NOT NULL REFERENCES leases,
  body jsonb NOT NULL, body_hash bytea NOT NULL,     -- sha256(JCS(body without signatures))
  lessee_sig bytea, lessor_sig bytea, ledger_seq bigint
);
CREATE TABLE holds (
  id text PRIMARY KEY, lease_id text NOT NULL, wallet_id text NOT NULL,
  amount numeric(20,6) NOT NULL, currency char(3) NOT NULL,
  period_start timestamptz NOT NULL, period_end timestamptz NOT NULL,
  status text NOT NULL CHECK (status IN ('open','captured','released'))
);
CREATE TABLE charges (
  id text PRIMARY KEY, lease_id text NOT NULL, kind text NOT NULL CHECK (kind IN ('rental_hour','usage','credit','refund')),
  amount numeric(20,6) NOT NULL, currency char(3) NOT NULL,
  window_start timestamptz NOT NULL, window_end timestamptz NOT NULL, ledger_seq bigint NOT NULL,
  UNIQUE (lease_id, kind, window_start)                  -- makes billing ticks idempotent
);
CREATE TABLE endpoint_keys (
  id text PRIMARY KEY, lease_id text NOT NULL REFERENCES leases,
  key_hash bytea NOT NULL, last4 text NOT NULL, ip_allow cidr[],
  created_at timestamptz NOT NULL, expires_at timestamptz, revoked_at timestamptz
);

-- ledger (append-only, hash-chained per region)
CREATE TABLE ledger_entries (
  region_id text NOT NULL, seq bigint NOT NULL,
  kind text NOT NULL, ref_id text NOT NULL, body jsonb NOT NULL,
  prev_hash bytea NOT NULL, hash bytea NOT NULL, created_at timestamptz NOT NULL,
  PRIMARY KEY (region_id, seq)
);
-- trigger: RAISE EXCEPTION on UPDATE or DELETE of ledger_entries

-- events, idempotency, audit, sla
CREATE TABLE events (id bigserial PRIMARY KEY, wallet_id text NOT NULL, agent_id text, type text NOT NULL, payload jsonb NOT NULL, created_at timestamptz NOT NULL);
CREATE TABLE webhook_subscriptions (id text PRIMARY KEY, agent_id text NOT NULL, url text NOT NULL, secret_hash bytea NOT NULL, event_globs text[] NOT NULL, status text NOT NULL);
CREATE TABLE webhook_deliveries (event_id bigint, subscription_id text, attempts int, next_at timestamptz, status text, PRIMARY KEY (event_id, subscription_id));
CREATE TABLE idempotency (agent_id text, key text, request_hash bytea NOT NULL, response_status int, response_body jsonb, created_at timestamptz NOT NULL, PRIMARY KEY (agent_id, key));
CREATE TABLE audit_log (id bigserial PRIMARY KEY, agent_id text, user_id text, action text NOT NULL, params_digest bytea, result text, ledger_seq bigint, created_at timestamptz NOT NULL);
CREATE TABLE sla_samples (lease_id text, at timestamptz, source text CHECK (source IN ('platform','client')), up boolean, rtt_ms numeric, PRIMARY KEY (lease_id, at, source));
CREATE TABLE usage_batches (node_id text, batch_id text, lease_id text, tokens_in bigint, tokens_out bigint, tokens_cache bigint, window_start timestamptz, window_end timestamptz, PRIMARY KEY (node_id, batch_id));
```

Indexes: add for every foreign key and for `leases(state, period_end)`, `events(wallet_id, id)`, `charges(lease_id, window_start)`.

---

## 6. Key algorithms

### 6.1 Request signature (`X-QL-Agent-Sig`)

Header: `X-QL-Agent-Sig: v2; agent=ag_…; ts=<unix>; nonce=<base64url 16B>; sig=<base64url>`

Signed string (UTF-8, `\n`-joined; audit H1 adds the host binding):
```
v2
<host[:port] lowercase: the API authority the request is addressed to>
<METHOD>
<path + '?' + raw query, or path>
<hex sha256(body)>
<ts>
<nonce>
<hex sha256(access token)>
```
Verify: token lookup → agent active → `|now − ts| ≤ 300 s` → ed25519 verify with agent pubkey against the server's configured public host (`PUBLIC_API_HOST`, default host of `APP_BASE_URL`; never the request Host header) → `INSERT INTO request_nonces` succeeds (conflict = replay → 401 `REPLAYED_REQUEST`). Nonces older than 10 min are purged by the worker. The CLI binds stored credentials to the API origin recorded at login and refuses plain `http://` for non-loopback hosts; legacy `v1` signatures are rejected.

### 6.2 Tokens
- access token: 32 random bytes, base64url, prefix `qla_`; store sha256; TTL 1h.
- refresh token: prefix `qlr_`; store sha256 + `family_id`; on use: mark `used_at`, issue new pair in the same family. If a token with `used_at` set is presented → freeze agent, revoke the whole family, emit `agent.frozen` (reason `REFRESH_REUSE`).
- `/oauth/token` and `/oauth/refresh` responses also require the agent signature (proof of key possession).

### 6.3 Creating a lease (two-step signing)

```
POST /v1/leases {node_class, recipe_id, period_days, region, renewal?}   (Idempotency-Key)
  tx:
    load policy (current version), wallet FOR UPDATE
    quote = pricing.Quote(...)              -- list rate × period, fit check, benchmark refs
    caps.Check(tx, agent, wallet, quote.prepay_hold)
       → over cap: insert confirmation(kind=create_lease, subject=server-built summary)
                   return 202 pending_confirmation
    build contract body (DESIGN §4.1), body_hash = sha256(JCS(body))
    insert lease(state=draft), contract(body, hash)
  return 201 {lease_id, state:"draft", contract, contract_hash}

POST /v1/leases/{id}/sign {lessee_sig}     (agent signs contract_hash with its key)
  tx:
    verify sig over contract_hash with agent pubkey
    wallet FOR UPDATE; caps.Check again (state may have changed)
    move prepay_hold: balance -= hold, held += hold; insert hold(open)
    lessor_sig = platform key signs contract_hash
    ledger.Append(region, 'lease.signed', {contract_hash, hold})
    lease.state = signed
    outbox event lease.signed
```
Draft leases expire after 15 min (worker). After an approved confirmation, the agent repeats `POST /v1/leases` with `confirmation_id`; the server checks the subject hash matches the new request, then skips the cap failure exactly once (confirmation → `consumed`).

### 6.4 Renewal evaluator (worker, per lease near expiry)
```
policy  = current policy for agent
snap    = contract.term.renewal
mode    = strictest(policy.renewal.mode, snap.mode)   -- off < ask < auto
if agent not active or mode == off → schedule expiry; return
cost_pd = sum(rental_hour charges in last period) / period_days     -- before credits
cond = cost_pd ≤ min(policy.if_last..., snap.if_last...)
   and sla_7d ≥ max(policy.if_sla..., snap.if_sla...)
   and now < min(policy.stop_after, snap.stop_after)
   and no pending contract.proposed
hold = list_rate × renew_period_days (use min of the two renew_period_days)
if mode == auto and cond and hold ≤ min(max_cost_per_renewal) and caps.Check(hold) ok:
    tx: new hold, extend period, ledger 'lease.renewed', event lease.renewed
else:
    confirmation(kind=renew, subject=…) ; lease.state=expiring ; event confirmation.created
```

### 6.5 Caps (`caps.Check`, always inside the caller's tx with wallet locked)
```
month_window = local month of region timezone
mtd = sum(charges in window for agent) + sum(open holds for agent, uncaptured part)
fail if hold > policy.spend_per_lease_max
fail if mtd + hold > policy.spend_per_month_max
fail if active or suspended leases of agent ≥ max_concurrent_leases   (v1.2 C-1: suspended counts toward concurrency)
fail if wallet.balance < hold   → INSUFFICIENT_BALANCE (not a confirmation)
```

### 6.6 Billing
- `billing.hourly`: for each `active`/`expiring`/`suspended` lease and each completed local hour not yet charged: skip hours with a platform down sample (v1.2 C-5, `downtime: "not_billed"`); a `suspended` lease bills `contract.pricing.retention.rate_per_day / 24` (no TOU multiplier) as `rental_hour`; otherwise `charge = list_rate_per_day / 24 × tou.hours[local_hour]`; insert into `charges` (unique key makes reruns safe); capture from the hold. Minimum billable hour on cancel: if < 1 hour used, charge 1 hour (a down-only hour does not bill).
- Period end: release `hold − captured` to balance; ledger entry.
- Usage: from `usage_batches` (idempotent by `(node_id, batch_id)`), price by `usage_prices`, charge wallet balance directly; update usage-cap counters; at ≥ 80% emit `cap.warning`; at ≥ 100% set lease throttle flag → nodeagent gateway returns 429 `CAP_REACHED`.

### 6.7 Ledger
```
Append(tx, region, kind, ref_id, body):
  SELECT seq, hash FROM ledger_entries WHERE region_id=$1 ORDER BY seq DESC LIMIT 1 FOR UPDATE
  seq  = last.seq + 1 (genesis: seq 1, prev_hash = 32 zero bytes)
  hash = sha256(prev_hash || be64(seq) || JCS({kind, ref_id, body, created_at}))
  INSERT
```
`GET /v1/ledger/verify?region=&from=&to=` (admin) recomputes the chain. Export for users: their contract + the entries referencing it + chain proof (prev/next hashes).

### 6.8 Endpoint keys
`qlk_<region>_<32 bytes base62>`; store sha256 + last4. Create returns plaintext once. Node agents receive only hashes via the control channel. Rotation: new key + set `expires_at = now + overlap` on old keys. Gateway compares in constant time against the active hash set.

### 6.9 Approval pages
- `/link` (device flow): user logs in with passkey → enters user_code → page shows agent display name (escaped, labelled "name chosen by the agent"), key fingerprint, requester IP city, request age, warning banner; wallet picker; scopes; caps; renewal mode — then passkey assertion to approve.
- `/confirm/{id}`: shows `confirmations.subject` only (server-built): action, node class, model, period, amount + currency, month-to-date after approval, contract hash prefix. Passkey assertion → mints human_token bound to `{id, subject_hash}` → confirmation `approved`.
- Headers: `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, SameSite=Strict cookies, CSRF token on POST.

### 6.10 Events
Every state change writes to `events` in the same transaction (outbox). SSE `/v1/events/stream` uses `LISTEN events_new` + `Last-Event-ID`. Polling `/v1/events?after=`. Webhooks: HMAC-SHA256 over `ts.body` with per-subscription secret (shown once), header `X-QL-Signature: t=<ts>,v1=<hex>`; URL validation at registration and before each delivery (resolve, reject private/loopback/link-local/metadata ranges, no redirects).

---

## 7. Security invariants (tested in `tests/security`)

| ID | Invariant | Test idea |
|---|---|---|
| SI-1 | No float type in `internal/money`, `billing`, `caps`, `pricing` | static check: grep/AST for `float32/float64` in those packages |
| SI-2 | Cap check and hold write happen in one transaction with wallet row locked | concurrent test: 50 parallel lease creates at cap edge → total holds ≤ cap |
| SI-3 | Agent tokens cannot approve confirmations or policy proposals | call approve endpoints with agent auth → 403, for every such route |
| SI-4 | Every non-public route requires valid signature | route table walk: request without/with bad sig → 401 |
| SI-5 | Replayed nonce rejected | send same signed request twice → second 401 `REPLAYED_REQUEST` |
| SI-6 | Skew > 300 s rejected | ts ± 301 s → 401 |
| SI-7 | Access token without agent key is useless | valid token + signature from other key → 401 |
| SI-8 | Refresh reuse freezes agent | reuse old refresh → agent frozen, family revoked, event emitted |
| SI-9 | Endpoint key plaintext returned once only | create, then GET endpoint/list keys → no plaintext anywhere; DB has hash only |
| SI-10 | No secret in logs | run full e2e with log capture; scan for `qla_`, `qlr_`, `qlk_`, private-key PEM, passkey data |
| SI-11 | Ledger immutable | UPDATE/DELETE on ledger_entries → error; chain verify after e2e passes |
| SI-12 | Contract hash/signature uses JCS | JCS test vectors; reordering JSON keys doesn't change hash |
| SI-13 | Idempotency scoped per agent; body mismatch → 409 | two agents same key → independent; same agent same key different body → 409 |
| SI-14 | Cross-region / cross-currency money ops impossible | lease in region A with wallet in B → `REGION_MISMATCH` |
| SI-15 | Approval pages contain no agent-supplied text except escaped display name | inject `<script>` and instruction text as agent name/params → rendered escaped & labelled; params not shown |
| SI-16 | Human token bound to one confirmation | use token for another confirmation → 403; reuse → 403 |
| SI-17 | Renewal never exceeds caps or `max_cost_per_renewal` without confirmation | property test over random policies/costs |
| SI-18 | Webhook SSRF blocked | URLs to 127.0.0.1, 10/8, 169.254.169.254, DNS-rebinding fixture → rejected |
| SI-19 | Untrusted/generated marking present | reports/ask, contract.proposed, community names → `untrusted: true` |
| SI-20 | frps sees no plaintext | e2e: capture traffic at frps container → TLS ClientHello only, no HTTP plaintext |
| SI-21 | Node control channel requires a verified client cert; identity always from the cert | `si21_node_control_test.go`: `TestSec_NodeControlChannelRequiresVerifiedCertAndCertIdentity` — missing/unverified/unknown/disabled cert → identical 401 (no oracle); body-supplied `node_id` ignored; covers heartbeat/desired-state/healthcheck/deploy-stage/usage-batches |
| SI-22 | Endpoint gateway stores key hashes only and throttles | `si22_gateway_test.go`: `TestSec_EndpointGatewayHashesKeyAndThrottles` — plaintext keys rejected, only 32-byte SHA-256 hashes bound per lease; bad key → 401 before upstream/sink; throttled lease → 429 `CAP_REACHED` |
| SI-23 | Audit query is wallet- and region-scoped through the acting agent | `si23_audit_scope_test.go`: `TestSec_AuditQueryWalletAndRegionScoped` — static SQL guard requires `EXISTS (agents ag … ag.wallet_id = $1)`, forbids `user_id`/wallet fallback fragments; `since`/`after`/`limit`/`agent` scope validated |
| SI-24 | MCP exposes no approval tool; HTTP transport loopback-only | `si24_mcp_test.go`: `TestSec_MCPNoApprovalToolAndLoopbackOnly` — tool/resource inventory exactly the DESIGN §10.2 set with no approval surface; HTTP mode rejects non-loopback Host / DNS-rebinding |
| SI-25 | Request signatures are host-bound (v2); CLI refuses origin mismatch | `si25_host_bound_signature_test.go`: `TestSec_HostBoundSignatureRejectsCapturedHost` (captured request replayed to another host fails), `TestSec_CLIRefusesCredentialOriginMismatchAndPlainHTTP` |
| SI-26 | Suspend/resume routes sit behind the full signature + idempotency stack | `si26_suspend_resume_test.go`: `TestSec_SI26_SuspendResumeRoutesSecurityStack` — `POST /v1/leases/{id}/suspend|resume`: unsigned → 401, signed without `Idempotency-Key` → 400, replay byte-identical, key reuse across lease ids → 409; cross-tenant 404 pinned by `TestInt_B006SuspendResumeCancel` + cmd/api mapping |

---

## 8. Error codes (initial set, `internal/apierr/codes.go`)

`UNAUTHENTICATED` `INVALID_SIGNATURE` `REPLAYED_REQUEST` `CLOCK_SKEW` `TOKEN_EXPIRED` `AGENT_FROZEN` `AGENT_REVOKED` `FORBIDDEN_SCOPE` `HUMAN_APPROVAL_REQUIRED` `CONFIRMATION_EXPIRED` `CONFIRMATION_MISMATCH` `IDEMPOTENCY_KEY_REQUIRED` `IDEMPOTENCY_KEY_REUSED` `INSUFFICIENT_BALANCE` `OVER_PER_LEASE_CAP` `OVER_MONTHLY_CAP` `MAX_CONCURRENT_LEASES` `CAP_REACHED` `LEASE_SUSPENDED` `REGION_MISMATCH` `REGION_DISABLED` `WORKLOAD_DOES_NOT_FIT` `NO_CAPACITY` `INVALID_STATE_TRANSITION` `CONTRACT_SIGNATURE_INVALID` `DRAFT_EXPIRED` `WEBHOOK_URL_REJECTED` `RATE_LIMITED` `INTERNAL`

Over-cap conditions return `202 pending_confirmation`, not an error, when a confirmation can resolve them.

---

## 9. Task list

Status is tracked in `docs/PROGRESS.md`. Do tasks in order unless marked parallel (∥).

### A0 — Foundations, access, read-only (target 2 weeks)

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| A0-01 | Repo skeleton, Makefile targets, docker-compose (postgres), CI running `make check` | `Makefile`, `docker-compose.yml`, `.github/workflows/ci.yml` | `make check` green on empty project |
| A0-02 | `internal/money` + `internal/region`: Amount, currency per region, arithmetic guards | `internal/money`, `internal/region` | unit tests; SI-1, SI-14 (money layer) |
| A0-03 | `internal/canonjson` (RFC 8785) | `internal/canonjson` | RFC test vectors pass; SI-12 |
| A0-04 | Migrations for regions, users, passkeys, wallets, agents, device_requests, tokens, nonces, audit | `db/migrations/0001_*.sql` | `goose up/down` clean |
| A0-05 | `api/openapi.yaml` v1 skeleton: auth, catalog, quote, wallet(read), reports(read) + error schema + Money schema | `api/openapi.yaml` | `make gen` builds; spectral/redocly lint passes |
| A0-06 | `internal/apierr`, redaction logger, request-id, rate limiter | `internal/apierr`, `internal/redact` | unit tests; SI-10 scaffold |
| A0-07 | Device flow endpoints + `/link` approval page with passkeys | `internal/auth`, `internal/approval`, `cmd/api` | e2e: CLI login → phone page → tokens; SI-15 for `/link` |
| A0-08 | Tokens: access/refresh issuance, rotation, reuse detection | `internal/auth` | SI-8 |
| A0-09 | Signature verification middleware + nonce store | `internal/auth` | SI-4, SI-5, SI-6, SI-7 |
| A0-10 | CLI `butler auth login|whoami|agents|revoke`, keychain storage, signing, refresh | `cmd/butler` | e2e login + whoami; revoke → next call 401 |
| A0-11 ∥ | Catalog: regions, node classes, recipes, benchmarks (seed data) | `internal/nodes`, `internal/pricing` | `butler catalog …` JSON + md |
| A0-12 ∥ | Quote engine: list price, TOU estimate, memory-fit check, benchmark refs | `internal/pricing` | fit/no-fit cases → `WORKLOAD_DOES_NOT_FIT`; every perf number has `benchmark_id` |
| A0-13 ∥ | Wallet read + Fake payments top-up (dev only) | `internal/payments`, wallet handlers | `butler wallet get` |
| A0-14 | Idempotency middleware | `internal/idempotency` | SI-13 |
| A0-15 | Acceptance: fresh agent with only CLI answers "run model X in region Y" in 10 min (scripted e2e) | `tests/e2e/a0_test.go` | passes |

### A1 — Contracts, leases, money, network (target 3 weeks)

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| A1-01 | Migrations: policies, proposals, confirmations, human_tokens, nodes, recipes, leases, contracts, holds, charges, endpoint_keys, ledger (+ immutability trigger), events, usage_batches | `db/migrations/0002_*.sql` | SI-11 trigger test |
| A1-02 | Ledger append + verify | `internal/ledger` | chain test, concurrent appends keep seq gapless |
| A1-03 | Policy objects, versions, proposals, `/policy` endpoints; approval via `/confirm` | `internal/policy`, `internal/approval` | SI-3 for policy routes |
| A1-04 | Confirmations + `/confirm/{id}` page + human tokens | `internal/approval` | SI-15, SI-16 |
| A1-05 | Caps evaluation | `internal/caps` | SI-2 (concurrency test) |
| A1-06 | Contract builder + platform signing key (file-based in dev, KMS interface) | `internal/contract` | contract matches DESIGN §4.1 schema; signature verifies |
| A1-07 | Lease create (draft) + sign + holds + pending_confirmation path | `internal/lease`, `internal/billing` | §6.3 flows; over-cap → 202; approve → retry succeeds once |
| A1-08 | State machine with optimistic concurrency; invalid transitions rejected | `internal/lease` | table test of all transitions in DESIGN §4.2 |
| A1-09 | Hourly billing, TOU, min billable hour, period close, cancel refunds | `internal/billing`, `cmd/worker` | golden tests per region/timezone incl. DST (us-east) |
| A1-10 | Renewal evaluator + modes off/ask/auto | `internal/lease`, `cmd/worker` | SI-17 property test; DESIGN §8.3 scenarios |
| A1-11 | Node registry + control channel (mTLS) + fake node for tests | `internal/nodes`, `cmd/nodeagent` | fake node goes provisioning → active |
| A1-12 | nodeagent supervisor (vLLM container), deploy stages | `nodeagent/supervisor` | with a tiny model on CPU (dev), stages reported |
| A1-13 | nodeagent gateway: TLS, key check, metering, throttle | `nodeagent/gateway` | 401 bad key, 429 when throttled, usage batches emitted |
| A1-14 | frp integration: frpc config writer, dev frps container, SNI routing, per-lease certs | `nodeagent/tunnel`, `docker-compose.yml` | SI-20 |
| A1-15 | Endpoint keys: create (show once), rotate with overlap, revoke, push hashes to node | `internal/endpointkeys` | SI-9 |
| A1-16 | Usage ingest, usage pricing, usage caps, `cap.*` events | `internal/billing` | 80% → warning; 100% → gateway 429 |
| A1-17 | CLI + REST for lease/deploy/endpoint/policy commands | `cmd/butler`, `api/openapi.yaml` | DESIGN §8.2 flow e2e |
| A1-18 | Acceptance: rent 1 day → deploy → key → renewal per mode, no browser except binding + one approval | `tests/e2e/a1_test.go` | passes |

### A2 — Events, reports, SLA, audit (target 2 weeks)

| ID | Task | Acceptance |
|---|---|---|
| A2-01 | Outbox events for every transition; SSE stream; polling | e2e receives full lease lifecycle via `butler watch` |
| A2-02 | Webhooks with HMAC, retries, SSRF guard | SI-18; retry schedule test |
| A2-03 | Reports: summary, usage, cost (with baseline source/date), performance, sla, anomalies; json + md; ETags; `source_ref` on every number | snapshot tests for md output |
| A2-04 | SLA probes (platform + `butler sla probe`), `sla_status`, credits tiers, maintenance notices | injected outage → breach event + correct credit |
| A2-05 | Site-outage migration offer (same region) | node down 60 min (simulated clock) → `lease.migration_offered` |
| A2-06 | Audit endpoint + CLI | every write in e2e appears with ledger seq |
| A2-07 | Acceptance: nightly md summary; SLA breach visible with credit | passes |

### A3 — MCP + natural-language reports (target 2 weeks)

| ID | Task | Acceptance |
|---|---|---|
| A3-01 | MCP server (stdio + HTTP) with tools/resources per DESIGN §10.2; no approval tool | MCP inspector lists tools; e2e flow over MCP |
| A3-02 | `reports/ask`: LLM with read-only tool access to this wallet's report endpoints; answers marked generated/untrusted with `source_ref` | row-isolation test: cannot see other wallet's data even with crafted question; SI-19 |
| A3-03 | opencode / Claude Code config examples in `docs/integrations/` | manual check |

### B0 — v1.2 Tier 1: harden the lease product (target 2 weeks; per `docs/smartLease design v1.2 proposal.md`)

All B0 changes are additive: no `/v1` response shapes change, contract 1.1 documents keep their signed meaning, `contract.Verify` accepts 1.1 and 1.2. Every task touching `internal/billing`, `internal/endpointkeys`, `internal/contract` or `api/openapi.yaml` gets a `security-reviewer` PASS before done.

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| B0-01 | Sync DESIGN/IMPLEMENTATION to v1.2 Tier 1 | `docs/DESIGN.md`, `docs/IMPLEMENTATION.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md` | DESIGN v1.2 carries C-1..C-5 + decisions T/S in §4.1/§4.2/§4.3/§4.5/§6.1/§10.1; IMPLEMENTATION §5/§9/§10 updated; decisions recorded |
| B0-02 | C-2 structured accelerator inventory + TP-aware fit check | `db/migrations/0019_node_accelerators.sql`, `internal/nodes`, `internal/pricing`, `cmd/api`, `api/openapi.yaml` | `GET /catalog/machines` exposes `accelerators`; fit = smallest `tp ∈ {1,2,4,8,16,32}` with `tp ≤ count` and `required/tp ≤ vram_gb_per_card`; mixed / non-power-of-two classes fail closed (`WORKLOAD_DOES_NOT_FIT`) |
| B0-03 | C-5 do not bill platform-down hours + contract 1.2 | `internal/contract`, `internal/billing`, `db/queries/billing.sql`, `tests/security` | new builds are `lease-contract/1.2` + `billing.downtime: "not_billed"`; stored 1.1 fixtures still validate/verify; an hour with a platform down sample is not charged, no-sample hours bill normally, reruns idempotent; SLA credit base = charged rental only |
| B0-04 | C-3 `cost_per_1k_tokens` in summary + performance reports | `internal/reports`, `api/openapi.yaml` | `(rental + usage − credits) ÷ (tokens_out / 1000)` exact decimal rounded half-up to 6 places; zero `tokens_out` → `null` + basis note; negative net exact; `source_refs` registered |
| B0-05 | C-4 recipe engine image/version + benchmark pinning | `db/migrations/0020_recipe_engine_metadata.sql`, `internal/pricing`, `internal/contract`, `cmd/api`, `api/openapi.yaml` | recipes carry `engine_image`/`engine_version`; every benchmark pins the recipe's `engine_version` + non-empty `method` (mismatch rejects catalog build); contracts record `workload.engine_version`; 1.1 fixtures without the fields still validate |
| B0-06 | C-1a `suspended` state, retention terms, suspend/resume API | `db/migrations/0021_lease_suspended.sql`, `internal/lease`, `internal/contract`, `internal/pricing`, `cmd/api`, `api/openapi.yaml` | edges `active→suspended` (`lease.suspended`), `suspended→active` (`lease.resumed`), `suspended→terminating`, `suspended→terminated`; contract `pricing.retention` (list rate × 0.20, `release_after_hours` 48); signed `POST /leases/{id}/suspend` + `/resume` with `Idempotency-Key`; invalid edges rejected |
| B0-07 | C-1b suspended billing, caps/renewal, gateway 503, nodeagent, auto-release | `internal/billing`, `internal/caps`, `internal/lease`, `internal/nodes`, `internal/endpointkeys`, `nodeagent`, `cmd/nodeagent`, `api/openapi.yaml` | suspended hours bill `retention.rate_per_day / 24` as `rental_hour`; suspended counts toward `max_concurrent_leases`; suspended never auto-renews; gateway 503 `LEASE_SUSPENDED` (no usage batch); nodeagent stops runtime keeping weights; auto-release settles the hold, revokes keys and terminates exactly once |
| B0-08 | Final verification, docs, B1 handoff | `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/IMPLEMENTATION.md` | `make gen lint test test-sec` green locally (integration/e2e CI-gated); `security-reviewer` PASS on the full B0 diff; open v1.2 decisions (R, A, C, D2, L) recorded in DECISIONS |

### Launch gate (humans, not the build agent)
External security review + pen test; regional compliance checklist (DESIGN §9.4); production frps fleet; real payment rails.

---

## 10. Testing strategy

- **Unit**: pure logic (money, canonjson, caps math, renewal evaluator, TOU pricing) — fast, no I/O.
- **Integration (`TestInt_*`)**: Postgres via testcontainers; every query and transaction path.
- **Security (`TestSec_*`)**: SI-1…SI-26 (table in §7 is the authoritative inventory, one row per invariant with its test file); run in CI on every PR; failures block merge.
- **E2E (`tests/e2e`)**: docker-compose stack with fake node (and a real tiny CPU model behind gateway for A1-12/13); simulated clock (`internal/clock` interface — never call `time.Now()` directly outside it).
- **Property tests**: caps and renewal (random policies, costs, concurrency).
- **v1.2 Tier 1 (B0) suites**: TP-aware fit (multi-card / mixed / non-power-of-two classes fail closed when no power-of-two TP degree fits); downtime billing (down hour not charged, no-sample hour billed normally, reruns idempotent, SLA credit on charged rental only); `suspended` lifecycle (counts toward caps, no auto-renew, gateway 503 with no usage batch, retention-rate billing, auto-release settles hold + revokes keys + terminates exactly once, cancel-while-suspended, suspend/resume optimistic concurrency).
- **Golden files**: md reports, contract JSON, approval page HTML.

## 11. Definition of done (per task)

1. Acceptance tests written and passing.
2. `make check` green.
3. Security invariants touched have tests; `security-reviewer` subagent returns PASS for sensitive paths.
4. OpenAPI updated and `make gen` committed if the API changed.
5. `docs/PROGRESS.md` updated; any new dependency or deviation recorded in `docs/DECISIONS.md`.

## 12. Open questions for the human owner

Record answers in `docs/DECISIONS.md`; the build agent must not guess these.
1. Production domain names (`app.`, `ep.` hosts) and certificate authority for per-lease node certs.
2. Platform signing key storage in production (cloud KMS vs. HSM).
3. Which regions launch first, and their price schedules and usage prices.
4. Payment providers per region.
5. Which LLM powers `reports/ask`, and where it runs (must respect data residency).
6. Retention period for audit log, events and SLA samples.
