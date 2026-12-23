# Implementation Design — smartLease

> Companion to `docs/DESIGN.md` (v1.2). DESIGN.md says **what** the system does; this document says **how to build it**: stack, repository layout, components, data model, algorithms, security invariants, and an ordered task list with acceptance tests.
> Audience: the opencode build agent and human reviewers.
> Version 1.2 · 2026-12-20 · v1.2 Tier 2 (flow contracts + pool keys + session resolution); Tier 1 (B0) content included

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

v1.2 Tier 2 (migration `0022_token_flow.sql`, B1-02) — generalize for token contracts; every existing row keeps `kind='lease'` / `scope_kind='lease'` semantics:

```sql
-- contracts: kind + owner (wallet/agent/region) columns; backfill lease rows from leases, then NOT NULL
ALTER TABLE contracts ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE contracts ADD COLUMN kind text NOT NULL DEFAULT 'lease' CHECK (kind IN ('lease','flow','plan'));
ALTER TABLE contracts ADD COLUMN wallet_id text REFERENCES wallets;
ALTER TABLE contracts ADD COLUMN agent_id text REFERENCES agents;
ALTER TABLE contracts ADD COLUMN region_id text REFERENCES regions;
-- UPDATE contracts c SET (wallet_id, agent_id, region_id) = (l.wallet_id, l.agent_id, l.region_id)
--     FROM leases l WHERE c.lease_id = l.id;  then SET NOT NULL on the three columns
ALTER TABLE contracts ADD CHECK ((kind = 'lease' AND lease_id IS NOT NULL) OR (kind IN ('flow','plan') AND lease_id IS NULL));

-- charges: exactly one owner (lease_id XOR contract_id); flow usage uses kind 'usage' (kind CHECK unchanged)
ALTER TABLE charges ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE charges ADD COLUMN contract_id text REFERENCES contracts;
ALTER TABLE charges ADD CHECK ((lease_id IS NOT NULL) <> (contract_id IS NOT NULL));

-- endpoint_keys: lease keys vs pool keys are mutually exclusive
ALTER TABLE endpoint_keys ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE endpoint_keys ADD COLUMN contract_id text REFERENCES contracts;
ALTER TABLE endpoint_keys ADD COLUMN scope_kind text NOT NULL DEFAULT 'lease' CHECK (scope_kind IN ('lease','flow','plan'));
ALTER TABLE endpoint_keys ADD CHECK ((scope_kind = 'lease' AND lease_id IS NOT NULL AND contract_id IS NULL) OR (scope_kind IN ('flow','plan') AND contract_id IS NOT NULL AND lease_id IS NULL));

-- usage_batches: lease batches vs contract (pool) batches are mutually exclusive
ALTER TABLE usage_batches ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE usage_batches ADD COLUMN contract_id text REFERENCES contracts;
ALTER TABLE usage_batches ADD COLUMN session_id text;
ALTER TABLE usage_batches ADD CHECK ((lease_id IS NOT NULL AND contract_id IS NULL) OR (lease_id IS NULL AND contract_id IS NOT NULL));

-- platform pool deployments (dedicated nodes; one deployment per node)
CREATE TABLE pool_deployments (
  id text PRIMARY KEY,                 -- 'pd_…'
  node_id text NOT NULL UNIQUE REFERENCES nodes,
  region_id text NOT NULL REFERENCES regions,
  node_class text NOT NULL,
  recipe_id text NOT NULL,
  model text NOT NULL,
  status text NOT NULL CHECK (status IN ('provisioning','active','disabled')),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE INDEX pool_deployments_region_model_status_idx ON pool_deployments (region_id, model, status);

-- short-lived token sessions (session resolution, decision R)
CREATE TABLE token_sessions (
  id text PRIMARY KEY,                 -- 'ts_…'
  contract_id text NOT NULL REFERENCES contracts,
  pool_key_id text NOT NULL REFERENCES endpoint_keys,
  deployment_id text NOT NULL REFERENCES pool_deployments,
  session_key_hash bytea NOT NULL UNIQUE,     -- sha256 of the show-once qls_ session key
  last4 text NOT NULL,
  region_id text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);
CREATE INDEX token_sessions_contract_expires_idx ON token_sessions (contract_id, expires_at);
CREATE INDEX token_sessions_deployment_expires_idx ON token_sessions (deployment_id, expires_at);
```

Indexes: add for every foreign key and for `leases(state, period_end)`, `events(wallet_id, id)`, `charges(lease_id, window_start)`, plus (0022) `contracts(wallet_id, kind)`, `contracts(kind)`, `charges_contract_id_window_start_idx (contract_id, window_start)`, `endpoint_keys_contract_id_idx (contract_id)`, `usage_batches (contract_id, ingested_at)`. The 0022 down migration reverses cleanly (drop new tables/columns/indexes/checks; re-add NOT NULL only after data absent, guarded as existing migrations do).

v1.2 Tier 2b (migration `0023_plans.sql`, B2-02) — prepaid plans: quota counters, purchase, expiry/refund, throughput-guarantee measurement and credits:

```sql
-- plan quotas: one row per signed plan contract (created in the sign tx, B2-04)
CREATE TABLE plan_quotas (
  contract_id text PRIMARY KEY REFERENCES contracts,   -- kind = 'plan' enforced by the service
  tokens_in_total bigint NOT NULL CHECK (tokens_in_total >= 0),
  tokens_out_total bigint NOT NULL CHECK (tokens_out_total >= 0),
  tokens_cache_total bigint NOT NULL CHECK (tokens_cache_total >= 0),
  tokens_in_remaining bigint NOT NULL CHECK (tokens_in_remaining >= 0),
  tokens_out_remaining bigint NOT NULL CHECK (tokens_out_remaining >= 0),
  tokens_cache_remaining bigint NOT NULL CHECK (tokens_cache_remaining >= 0),
  valid_until timestamptz NOT NULL,                     -- purchased_at + valid_days
  max_concurrency int NOT NULL CHECK (max_concurrency > 0),
  max_context int NOT NULL CHECK (max_context > 0),
  overflow_policy text NOT NULL CHECK (overflow_policy IN ('flow','hard_stop')),
  price numeric(20,6) NOT NULL CHECK (price >= 0),
  currency char(3) NOT NULL,
  purchased_at timestamptz NOT NULL,
  throttled boolean NOT NULL DEFAULT false,             -- hard_stop quota exhaustion (gateway 429)
  refunded_at timestamptz,
  refund_amount numeric(20,6) CHECK (refund_amount IS NULL OR refund_amount >= 0),
  guarantee_window_minutes int NOT NULL DEFAULT 60,
  guarantee_min_decode_tok_s numeric,                   -- from the pinned benchmark (NULL = no guarantee)
  guarantee_max_ttft_ms numeric,
  CHECK (tokens_in_remaining <= tokens_in_total),
  CHECK (tokens_out_remaining <= tokens_out_total),
  CHECK (tokens_cache_remaining <= tokens_cache_total)
);
CREATE INDEX plan_quotas_valid_until_idx ON plan_quotas (valid_until) WHERE refunded_at IS NULL;
CREATE INDEX plan_quotas_throttled_idx ON plan_quotas (throttled) WHERE refunded_at IS NULL;

-- throughput-guarantee measurement (B2-07): per-usage-batch values measured at the node gateway
ALTER TABLE usage_batches
  ADD COLUMN duration_ms bigint CHECK (duration_ms IS NULL OR duration_ms >= 0),
  ADD COLUMN ttft_ms numeric CHECK (ttft_ms IS NULL OR ttft_ms >= 0);

-- charges: plan purchase kind (counts toward the monthly cap; credits/refunds stay excluded)
ALTER TABLE charges DROP CONSTRAINT charges_kind_check;
ALTER TABLE charges ADD CONSTRAINT charges_kind_check
  CHECK (kind IN ('rental_hour','usage','credit','refund','plan_purchase'));

-- guarantee credits: one row per (contract, window) — PK dedupe, max one credit per window
CREATE TABLE plan_guarantee_credits (
  contract_id text NOT NULL REFERENCES contracts,
  window_start timestamptz NOT NULL,
  window_end timestamptz NOT NULL,
  observed_decode_tok_s numeric,
  observed_ttft_ms numeric,
  tokens_out bigint NOT NULL CHECK (tokens_out >= 0),
  tier_percent numeric,
  credit_amount numeric(20,6) NOT NULL CHECK (credit_amount >= 0),
  currency char(3) NOT NULL,
  ledger_seq bigint NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (contract_id, window_start, window_end)
);
```

The 0023 down migration reverses cleanly (drop `plan_guarantee_credits` + `plan_quotas` + the two indexes, drop `usage_batches.duration_ms`/`ttft_ms`, restore the 0005 `charges_kind_check` after no `plan_purchase` rows exist — guarded `DO` block, same pattern as 0022). (0023) indexes: `plan_quotas(valid_until) WHERE refunded_at IS NULL`, `plan_quotas(throttled) WHERE refunded_at IS NULL`; `plan_guarantee_credits` is scanned through its PK.

v1.2 Tier 3 (migration `0024_lessors.sql`, B3-02) — lessor supply: roles/profiles, node ownership, sale calendar, reputation, owner revenue account + ledger owner index, payout stub, retirement:

```sql
-- lessor role on the existing users table (decision L: not a new principal)
CREATE TABLE user_roles (
  user_id text NOT NULL REFERENCES users,
  role text NOT NULL CHECK (role IN ('lessor','admin')),
  granted_at timestamptz NOT NULL,
  granted_by text,                                  -- user id of the approving admin
  PRIMARY KEY (user_id, role)
);

-- public lessor profile (one per lessor user); display_name/hardware_summary
-- are returned with untrusted: true in public output (hard rule 7)
CREATE TABLE lessor_profiles (
  user_id text PRIMARY KEY REFERENCES users,
  display_name text NOT NULL,
  region_id text NOT NULL REFERENCES regions,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended')),
  hardware_summary text,
  reputation_score numeric CHECK (reputation_score IS NULL OR reputation_score BETWEEN 0 AND 100),  -- B3-06 worker (30-day window, fixed weights — DECISIONS B3-01 fix round 1)
  uptime_pct numeric CHECK (uptime_pct IS NULL OR uptime_pct BETWEEN 0 AND 100),                  -- B3-06 worker; NULL = no declared sellable windows in the window
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

-- node ownership: platform nodes keep owner_id NULL (today's behaviour)
ALTER TABLE nodes ADD COLUMN owner_id text REFERENCES users;
CREATE INDEX nodes_owner_region_idx ON nodes (owner_id, region_id);

-- declared sale calendar (decision B): weekly recurring windows + ad-hoc
-- self_use/sold windows; 1 h granularity; min lead time default 24 h
CREATE TABLE node_availability (
  id text PRIMARY KEY,                              -- 'na_…'
  node_id text NOT NULL REFERENCES nodes,
  owner_id text NOT NULL REFERENCES users,          -- must equal nodes.owner_id
  kind text NOT NULL CHECK (kind IN ('weekly','self_use','sold')),
  weekday smallint CHECK (weekday IS NULL OR weekday BETWEEN 0 AND 6),
  start_local time,                                 -- weekly: node-local wall-clock
  end_local time,
  starts_at timestamptz,                            -- ad-hoc: exact UTC
  ends_at timestamptz,
  status text NOT NULL DEFAULT 'declared' CHECK (status IN ('declared','draining','drained','active','cancelled')),
  min_lead_hours int NOT NULL DEFAULT 24,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  CHECK ((kind = 'weekly' AND weekday IS NOT NULL AND start_local IS NOT NULL AND end_local IS NOT NULL)
       OR (kind IN ('self_use','sold') AND starts_at IS NOT NULL AND ends_at IS NOT NULL AND ends_at > starts_at))
);
CREATE INDEX node_availability_node_window_idx ON node_availability (node_id, starts_at, ends_at);
CREATE INDEX node_availability_owner_idx ON node_availability (owner_id, node_id);

-- reputation events: objective supply inputs; the worker recomputes a
-- rolling 30-day score (B3-06)
CREATE TABLE lessor_reputation_events (
  id bigserial PRIMARY KEY,
  owner_id text NOT NULL REFERENCES users,
  node_id text REFERENCES nodes,
  kind text NOT NULL CHECK (kind IN ('lead_time','accuracy','no_show','violation')),
  delta numeric NOT NULL,
  ref_id text,                                      -- the event/window/charge id the input came from
  created_at timestamptz NOT NULL
);
CREATE INDEX lessor_reputation_events_owner_idx ON lessor_reputation_events (owner_id, created_at);

-- per-owner revenue account (decision C): append-only accruals + reversals.
-- NO zero floor on balance: owner.revenue_reversal may drive it negative —
-- a tracked owner liability, exact decimal (§6.16). The account is a
-- balance-sheet line, not a wallet: never used to pay, never capped.
CREATE TABLE lessor_accounts (
  owner_id text NOT NULL REFERENCES users,
  region_id text NOT NULL REFERENCES regions,
  currency char(3) NOT NULL,
  balance numeric(20,6) NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (owner_id, region_id, currency)
);

-- ledger: owner attribution index (append-only trigger unchanged; no
-- backfill — existing rows keep owner_id NULL)
ALTER TABLE ledger_entries ADD COLUMN owner_id text REFERENCES users;
CREATE INDEX ledger_entries_owner_region_seq_idx ON ledger_entries (owner_id, region_id, seq);

-- payout stub: records payout requests only — no rail, no real money (launch gate)
CREATE TABLE payouts (
  id text PRIMARY KEY,                              -- 'po_…'
  owner_id text NOT NULL REFERENCES users,
  region_id text NOT NULL REFERENCES regions,
  currency char(3) NOT NULL,
  amount numeric(20,6) NOT NULL CHECK (amount >= 0),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','failed')),
  provider_ref text,
  created_at timestamptz NOT NULL,
  paid_at timestamptz
);
CREATE INDEX payouts_owner_idx ON payouts (owner_id, region_id, status);

-- node retirement: 30-day notice, server-computed effective_at
CREATE TABLE node_retirements (
  node_id text PRIMARY KEY REFERENCES nodes,
  announced_at timestamptz NOT NULL,
  effective_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'notice' CHECK (status IN ('notice','retiring','retired')),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
```

The 0024 down migration reverses cleanly (drop `node_retirements`, `payouts`, the `ledger_entries.owner_id` index + column, `lessor_accounts`, `lessor_reputation_events`, `node_availability` + indexes, `nodes.owner_id` + index, `lessor_profiles`, `user_roles` — guarded `DO` blocks where a column is dropped, same pattern as 0022/0023; no money rows depend on the new columns: `ledger_entries.owner_id` is additive-nullable and `charges`/`holds`/wallets are untouched). Deliberate non-columns: the public profile's `recipes` + `price` are NOT stored on `lessor_profiles` — they are derived read-time (§6.15: the union of the catalog recipes of the owner's active, non-retiring nodes' node class; the platform list price from the pricing catalog, decision C) so no cached supply/price column can drift from node/catalog state. (0024) indexes: `nodes(owner_id, region_id)`, `node_availability(node_id, starts_at, ends_at)` + `(owner_id, node_id)`, `lessor_reputation_events(owner_id, created_at)`, `ledger_entries(owner_id, region_id, seq)`, `payouts(owner_id, region_id, status)`.

```sql
-- v1.2 Tier 4 (migration 0028_routing_benchmarks.sql, B4-03 — the DDL
-- landed with the comparison reports: the C-7 baseline read needed
-- market_price_refs; the C-6 service + C-7 feed consume it in B4-04):
-- C-6 user-run benchmarks + C-7 market-data reference prices (DESIGN §0.4).

-- C-6: user-run benchmark SUBMISSIONS (the platform validates + records).
-- A submission is a measured result for an EXISTING node class + recipe +
-- method; the platform validates it against the catalog (recipe, engine
-- image/version, ctx, method) and processes it through the BenchmarkRunner
-- interface (stub in B4: records without executing — no model download,
-- no execution of untrusted input, no arbitrary code).
CREATE TABLE benchmark_submissions (
  id text PRIMARY KEY,                              -- 'bsm_…'
  owner_id text REFERENCES users,                   -- NULL = platform-run
  node_id text REFERENCES nodes,                    -- the node it ran on
  node_class text NOT NULL,
  recipe_id text NOT NULL REFERENCES recipes,
  method text NOT NULL,                             -- the catalog method (e.g. 'vllm-bench-serving')
  ctx_in int NOT NULL CHECK (ctx_in > 0),
  decode_tok_s numeric,                             -- measured, exact decimal (never float)
  ttft_ms numeric,                                  -- measured, exact decimal
  status text NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted','validated','recorded','rejected')),
  reject_reason text,                               -- server-built, allow-listed (no free text)
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE INDEX benchmark_submissions_owner_idx ON benchmark_submissions (owner_id, created_at);
CREATE INDEX benchmark_submissions_class_recipe_idx ON benchmark_submissions (node_class, recipe_id, created_at);

-- C-6: the immutable benchmark RECORD extends the 0020 benchmarks table:
-- one row per recorded measurement; the router only READS it (freshness-
-- gated, §6.18); no UPDATE/DELETE query exists for recorded rows — a
-- correction is a NEW record (append-only principle, table-local).
ALTER TABLE benchmarks
  ADD COLUMN engine_image text NOT NULL DEFAULT 'vllm/vllm-openai',
  ADD COLUMN node_id text,                          -- the node it ran on (NULL = platform seed)
  ADD COLUMN source text NOT NULL DEFAULT 'platform' CHECK (source IN ('platform','owner'));
-- (0020 seed rows keep source='platform'; owner-submitted records require
-- the platform's validation gate + owner consent, §6.20)

-- C-7: versioned market-data REFERENCE PRICES (stubbed source in B4 — no
-- live scraping, no live API keys). One version is an immutable import
-- snapshot; a new import writes a new version (+ market_data.updated event),
-- never mutating an existing one. REFERENCE DATA ONLY — never a billing
-- input (billing keeps reading the signed contract's pinned prices).
CREATE TABLE market_price_refs (
  id text PRIMARY KEY,                              -- 'mpr_…'
  version int NOT NULL CHECK (version >= 1),
  source text NOT NULL,                             -- e.g. 'official-api-prices-2026-12' (untrusted: true in output)
  as_of timestamptz NOT NULL,                       -- the data's as-of date (cited by reports)
  region_id text NOT NULL REFERENCES regions,
  model text NOT NULL,
  price_in_1k numeric(20,6) NOT NULL CHECK (price_in_1k >= 0),
  price_out_1k numeric(20,6) NOT NULL CHECK (price_out_1k >= 0),
  imported_at timestamptz NOT NULL,
  UNIQUE (version, region_id, model)
);
CREATE INDEX market_price_refs_region_model_idx ON market_price_refs (region_id, model, version DESC);
```

The 0028 down migration reverses cleanly (drop the `market_price_refs` index + table, the `benchmarks` added columns, the `benchmark_submissions` indexes + table — guarded `DO` blocks for the `benchmarks` columns, same pattern as 0022/0023/0024; no money rows depend on the new columns: `market_price_refs` is reference data and `benchmark_submissions`/`benchmarks` are ranking inputs, never billing inputs). Router-consumer contract: the router reads `benchmarks` (freshness-gated), `lessor_profiles.reputation_score`/`uptime_pct` (the B3-06 worker's output) and the active pool deployments only — 0028 adds no router state (B4-02 uses existing deployments/reputation/benchmarks/catalog; the submission/record and market-data writes live in B4-04's service, not in the session-creation hot path).

**B5 (Tier 5) provider performance billboard and audit trail (migrations 0031-0034, 0038):**

```sql
-- 0031: per-minute gateway outcome counters (supporting evidence only; never
-- a billing input and never a ranking term by themselves).
-- usage_batches.streaming boolean (NULL = old gateway);
CREATE TABLE gateway_outcomes (
  node_id text NOT NULL REFERENCES nodes, batch_id text NOT NULL,
  deployment_id text NOT NULL REFERENCES pool_deployments,
  window_start timestamptz NOT NULL, window_end timestamptz NOT NULL,
  ok_count int, http_5xx_count int, timeout_count int, broken_count int, too_busy_count int,
  received_at timestamptz NOT NULL, PRIMARY KEY (node_id, batch_id)
);

-- 0032: platform-paid probe samples (append-only; retention may delete old rows).
-- deployment_health is the current up/misses/hits row per deployment.
CREATE TABLE perf_samples (
  id bigserial PRIMARY KEY, round_at timestamptz NOT NULL,
  request_type text CHECK (request_type IN ('chat','coding','long_doc')),
  deployment_id text REFERENCES pool_deployments, node_id text REFERENCES nodes,
  offer_id text NOT NULL, region_id text REFERENCES regions, recipe_id text, model text,
  outcome text CHECK (outcome IN ('ok','short_output','http_5xx','too_busy','timeout',
    'broken_stream','connect_error','draining','cap_reached','client_error','platform_error')),
  started_at timestamptz, first_token_ms int, total_ms int, tokens_in int, tokens_out int,
  output_chars int, http_status int, prober text NOT NULL,
  UNIQUE (round_at, request_type, deployment_id)
);
-- deployment_health(deployment_id PK, up, misses, hits, changed_at, checked_at)

-- 0033: board snapshots (append-only), hold state, append-only board trail.
CREATE TABLE board_snapshots (
  id bigserial PRIMARY KEY, region_id text REFERENCES regions, recipe_id text, model text,
  request_type text, computed_at timestamptz, window_start timestamptz,
  settings_version text, seed bigint, leader_offer_id text, body jsonb -- perf.Board
);
CREATE TABLE board_state (
  region_id text, recipe_id text, request_type text,
  leader_offer_id text, challenger_offer_id text, challenger_since timestamptz,
  updated_at timestamptz, PRIMARY KEY (region_id, recipe_id, request_type)
);
CREATE TABLE board_changes (
  id bigserial PRIMARY KEY, region_id text, recipe_id text, model text, request_type text,
  kind text CHECK (kind IN ('leader_changed','rank_changed','status_changed','offer_added',
    'offer_removed','offer_gated','offer_ungated','settings_changed')),
  offer_id text, from_value text, to_value text,
  reason_code text, reason_text text, reason_params jsonb,
  snapshot_before bigint REFERENCES board_snapshots, snapshot_after bigint REFERENCES board_snapshots,
  created_at timestamptz
);

-- 0034: saved route choice (one row per contract) + append-only contract trail.
-- token_sessions gains offer_id and board_snapshot_id; strategy CHECK gains
-- 'fastest' and 'pinned'.
CREATE TABLE route_preferences (
  contract_id text PRIMARY KEY REFERENCES contracts,
  mode text CHECK (mode IN ('auto','pinned')), offer_id text,
  fallback text CHECK (fallback IN ('next_best','stop')),
  request_type text CHECK (request_type IN ('chat','coding','long_doc')),
  owner_locked boolean DEFAULT false, version int CHECK (version >= 1),
  set_by_kind text CHECK (set_by_kind IN ('user','agent')), set_by_id text, updated_at timestamptz,
  CHECK ((mode = 'pinned') = (offer_id IS NOT NULL))
);
CREATE TABLE route_changes (
  id bigserial PRIMARY KEY, contract_id text REFERENCES contracts, wallet_id text REFERENCES wallets,
  region_id text REFERENCES regions,
  kind text CHECK (kind IN ('preference_changed','lock_changed','provider_selected',
    'provider_changed','switch_refused')),
  actor_kind text CHECK (actor_kind IN ('user','agent','system')), actor_id text,
  from_offer_id text, to_offer_id text, before jsonb, after jsonb,
  reason_code text, reason_text text, reason_params jsonb, note text CHECK (char_length(note) <= 300),
  session_id text REFERENCES token_sessions, board_snapshot_id bigint REFERENCES board_snapshots,
  created_at timestamptz, CHECK (actor_kind = 'system' OR actor_id IS NOT NULL)
);

-- 0038: B5-15 model checks (B5-16 renumbered from the build file's 0035,
-- which is AUTH-X recovery_codes). Append-only per-check rows.
CREATE TABLE model_checks (
  id bigserial PRIMARY KEY, deployment_id text REFERENCES pool_deployments,
  offer_id text NOT NULL, recipe_id text NOT NULL, test_version text NOT NULL,
  result text CHECK (result IN ('pass','fail','inconclusive')),
  scores jsonb NOT NULL, checked_at timestamptz NOT NULL
);
```

Both `board_changes` and `route_changes` are append-only (row/statement `reject_change()` triggers + `REVOKE UPDATE, DELETE, TRUNCATE FROM lease_app`); `model_checks` and `perf_samples` are append-only by trigger. Board snapshots are immutable evidence (retention never deletes snapshots named by a trail row or session). Region isolation is via `region_id` / contract-wallet join; third-party lessor names are never duplicate columns (display-name resolution happens read-time and is marked `untrusted`).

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

### 6.11 Token flow contracts + pool keys + session resolution (v1.2 Tier 2, B1)

```
POST /v1/token-contracts {kind:"flow", region, recipe_id, model?}   (Idempotency-Key)
  tx:
    load agent (active), wallet (FOR UPDATE), region; wallet region == contract region
    latest approved policy exists (policy currency == wallet currency)
    recipe exists and model matches; benchmark exists (no perf claim without); recipe ctx/fit sanity
    build TokenContract (token-contract/2.0) via internal/tokencontract; body_hash = sha256(JCS(body without signatures))
    insert contracts row (kind='flow', lease_id NULL, wallet_id, agent_id, region_id, body, body_hash)
    event token_contract.created + audit
  return 201 {contract_id, contract_hash, state:"draft"}

POST /v1/token-contracts/{id}/sign {lessee_sig}     (agent signs contract_hash with its key)
  tx:
    lock contract row FOR UPDATE; verify agent ownership + active, state draft
    verify lessee sig over the 32-byte body hash with agent pubkey (else CONTRACT_SIGNATURE_INVALID)
    lessor_sig = platform Signer signs body hash
    ledger.Append(region, 'token_contract.signed', {contract_id, contract_hash, kind, region})
    event token_contract.signed + audit
  (NO hold: flow contracts never reserve wallet balance)

Pool keys (endpoint_keys, scope_kind='flow', contract_id set; lease keys keep lease scope):
  POST /v1/token-contracts/{id}/keys          — same show-once/hashed/overlap/revoke rules as lease keys
    (qlk_ prefix; rotation overlap default 1h, 0–24h; events endpoint.issued/key_rotated/key_revoked carry
     additive contract_id + scope_kind; plaintext never in DB/events/logs/idempotency replays)
  GET /v1/token-contracts/{id}/keys           — metadata only (key ids, last4, scope, timestamps)
  DELETE /v1/token-contracts/{id}/keys/{key_id} — immediate, idempotent; in the SAME transaction marks all
    non-revoked, unexpired token_sessions of that pool_key_id revoked (sets revoked_at), emits
    token_session.revoked (payload contract_id/session_id/pool_key_id/reason) + audit. Rotation only
    shortens old keys' expires_at (existing sessions remain valid until TTL/expiry, enforced gateway-side).
    Key revoke/expiry prevents new sessions naturally (the session lookup matches active keys only);
    there is no separate session-revoke endpoint in B1. TTL expiry is not an event.

POST /v1/token/sessions {pool_key}   (Idempotency-Key)
  tx:
    hash pool key (sha256); lookup active pool key (scope_kind flow/plan, not revoked/expired)
      + signed flow contract + agent active + wallet/region ownership
      (unknown/revoked/expired/cross-agent → generic 401/403, no existence oracle)
    select active pool_deployments in contract region matching contract recipe_id + model
      (B1: deterministic ORDER BY id ASC LIMIT 1 — B4 replaces with the strategy router;
       decision D2 session-sticky by construction)
      → none: NO_CAPACITY (no session created)
    create token_sessions row (session_key_hash, last4, region, expires_at = now + ttl)
    event token_session.created + audit
  return 201 {session_id, contract_id, node_url, session_key (shown once), model, expires_at, session_ttl_seconds}
    node_url = https://<deployment_id>.<region>.ep.<endpoint-domain>   (DESIGN §2.3; hard rule 11 preserved)
```

Session keys: prefix `qls_` (`internal/tokenflow.GenerateSessionKey`); TTL default 1 h (`DefaultSessionTTL`), request `ttl_seconds` bounded 60..86400. Idempotency `RedactResponse` redacts `session_key` before persistence (same pattern as endpoint keys — replays return the redacted stored response). Node desired state for a pool deployment joins active unexpired `token_sessions` → `PoolKeyBinding{KeyHashHex, ContractID, SessionID, ExpiresAt}` (hashes only; updated on every desired-state poll).

Gateway pool mode (`nodeagent/gateway`): `SetPoolDeployment(deploymentID, upstreamURL, domain, bindings)` — authorizes `qls_` session keys only (pool keys `qlk_` rejected 401 at the node); expired/revoked session → 401 gateway-side at `expires_at`/`revoked_at` even if control-plane push lags (node desired state filters expired/revoked sessions); SNI domain enforced; per-scope in-flight cap; throttling/suspension (lease concepts) not applicable to pool; usage batches carry `contract_id` + `session_id` (+ `lease_id` empty). No plaintext keys in logs or desired state.

Pool nodes are **dedicated platform nodes**: a node with a current lease assignment never serves a pool deployment (and vice versa — checked at pool-deployment creation); lease scheduling (`FreeCounts`) excludes pool nodes.

### 6.12 Flow usage billing (v1.2 Tier 2, B1)
- **No hold**: flow contracts never open holds; exposure is bounded by wallet available balance + the agent's monthly spend cap.
- `ingestUsageBatch` branches on `batch.contract_id` non-null: lock order `usage_batch → wallet (FOR UPDATE) → contract`; verify contract row `kind='flow'`, JCS body hash + both signatures, wallet/agent/region/currency match, contract signed; usage price from the contract's pinned `usage.price_ref` (valid_from ≤ now), model/region match.
- Compute the exact usage charge with the existing `ComputeUsageCharge` (per_1M_tokens in/out/cache, exact decimals, wallet never negative).
- Monthly cap: the existing sqlc query `GetCapsMonthlyCharges` is extended to sum lease charges + flow charges (charges with `contract_id`, agent/region/currency, kinds `rental_hour`/`usage`; credits/refunds excluded). In B2 the same union gains the `plan_purchase` kind (both branches) so plan purchases and plan overflow usage count against the monthly cap — §6.14; credits/refunds (incl. guarantee credits and expiry refunds) stay excluded.
  `charge = min(priced, monthlyRemaining, walletAvailable)`; `absorbed = priced − charge`. Positive charge: debit wallet balance, insert `charges(kind='usage', lease_id NULL, contract_id)`, append ledger `billing.usage` (ref contract_id), mark batch ingested (idempotent by `(node_id, batch_id)`). Overage above cap/balance is absorbed — never charged.
- **No per-contract daily usage throttle in B1** (monthly cap + wallet bound exposure; a per-contract daily cap is a later decision). Lease usage billing is unchanged; flow usage consumes the same monthly cap as lease charges and vice versa.
- Reports (B1): summary/cost/usage include flow usage charges + tokens (wallet-scoped, typed Money, `source_refs`); anomalies/performance may exclude flow rows in B1 (documented in DECISIONS).

### 6.13 Plan contract create + purchase at Sign (v1.2 Tier 2, B2)

```
POST /v1/token-contracts {kind:"plan", region, recipe_id, model?, quota_in, quota_out, quota_cache,
                          valid_days, max_concurrency, max_context, overflow_policy, benchmark_id?}   (Idempotency-Key)
  tx:
    load agent (active), wallet (FOR UPDATE), region; wallet region == contract region
    latest approved policy exists (policy currency == wallet currency)
    recipe exists and model matches; benchmark exists (perf claim + guarantee floors need it)
    plan term validation (exact, fail closed):
      quota in/out > 0, cache ≥ 0 (each ≤ 10^12); valid_days ≥ 1 and ≤ 365
      max_concurrency ≥ 1 and ≤ 1024; max_context ≥ 1 and ≤ workload ctx_in
      overflow_policy ∈ {flow, hard_stop}
    price = pricing.Catalog.PlanPrice(region, model, recipe, quotaIn, quotaOut, quotaCache):
      = quota_in/1M × per_1m_in + quota_out/1M × per_1m_out + quota_cache/1M × per_1m_cache
        (exact decimals, wallet currency, from the catalog usage price — SERVER-COMPUTED;
         the client never sets the price; no discount in B2; unknown/invalid price → error)
    throughput_guarantee = benchmark fields of benchmark_id (default: workload.benchmark_id):
      min_decode_tok_s, max_ttft_ms (both > 0 when present), window_minutes default 60 (1..1440),
      credit_tiers = the standard tier set (server-populated, signed into the body)
    build TokenContract (token-contract/2.0, kind plan) via internal/tokencontract;
      body_hash = sha256(JCS(body without signatures))
    insert contracts row (kind='plan', lease_id NULL, wallet_id, agent_id, region_id, body, body_hash)
    event token_contract.created + audit
  return 201 {contract_id, contract_hash, state:"draft", plan:{price, valid_days, quota, guarantee}}
  (NO wallet debit at create — the purchase happens at Sign)

POST /v1/token-contracts/{id}/sign {lessee_sig}     (kind plan branch; the flow branch is unchanged)
  tx:
    lock contract row FOR UPDATE; verify agent ownership + active, state draft, kind plan
    verify lessee sig over the 32-byte body hash with agent pubkey (else CONTRACT_SIGNATURE_INVALID)
    wallet FOR UPDATE                       (lock order contract → wallet → agent, as B1-08(1))
    caps for the purchase (caps.Check machinery, amount = price, NO hold):
      price > policy.spend_per_lease_max                                    → OVER_PER_LEASE_CAP
      mtd (charges kinds rental_hour/usage/plan_purchase + open holds) + price
          > policy.spend_per_month_max                                      → OVER_MONTHLY_CAP
      wallet.balance < price                                                → INSUFFICIENT_BALANCE
      (B2: hard errors, FAIL CLOSED — no pending_confirmation / agent approval flow;
       caps are never silently exceeded; sign idempotency via the contract row lock:
       one winner, no double purchase)
    balance -= price
    insert charges (kind='plan_purchase', lease_id NULL, contract_id, window_start = now)
    ledger.Append(region, 'billing.plan_purchase', {contract_id, price, currency, quota, valid_days, overflow_policy})
    insert plan_quotas (totals/remaining from the plan terms, valid_until = now + valid_days,
                        max_concurrency, max_context, overflow_policy, price, currency,
                        purchased_at = now, guarantee fields from the signed throughput_guarantee)
    lessor_sig = platform Signer signs the body hash
    update contract signatures + ledger_seq (same guarded update as B1)
    events plan.signed + token_contract.signed + audit (ledger_seq)
  return 200 {contract_id, state:"signed", plan:{price, purchased_at, valid_until, quota totals, guarantee}}

Pool keys + sessions for plans (endpoint_keys scope_kind='plan' — already accepted by the 0022 scope CHECK;
same show-once/hash/overlap/revoke rules as B1):
  CreatePoolKey / rotation (kind plan branch, in the B1 create tx):
    same contract/agent locks + ownership pre-checks as B1 (a foreign agent gets the generic
    not-found BEFORE any serviceability check — no state oracle); after the signed check:
    lock the plan_quotas row FOR UPDATE and apply the SAME serviceability predicate as session
    admission — refunded_at IS NOT NULL OR valid_until <= now (strict: valid_until = now is
    expired) → 409 INVALID_STATE_TRANSITION (fail closed: an expired/refunded plan accepts no
    new key and no rotation); a signed plan with no plan_quotas row is data corruption (the
    sign tx creates it atomically) → 500 integrity error, never a silent admit
    (lock order contract → agent → plan_quotas — no cycle: the session path is
    contract → plan_quotas → endpoint_keys → token_sessions; the B1 revoke path never locks plan_quotas)
    List/Revoke deliberately skip the gate: an expired/refunded plan must stay inspectable and
    cleanable, and the B2-06 settle tx (which revokes the plan's pool keys) is never blocked by
    the very expiry it settles
  CreateSession (kind plan branch, in the B1 session transaction):
    same pre-checks as flow (pool key lookup + JCS-reverified contract, agent active, ownership, no oracle)
    contract signed AND plan_quotas row exists AND refunded_at IS NULL AND valid_until > now
      (expired/refunded plan → reject; the gateway also filters expired/refunded plans out of desired state)
    max_concurrency: inside the session tx, lock the plan_quotas row FOR UPDATE (after the contract lock)
      and count non-revoked, non-expired token_sessions of the contract;
      count ≥ max_concurrency → NO_CAPACITY (409)
      (lock order: contract → plan_quotas → endpoint_keys → token_sessions — no wallet lock;
       the B1 revocation path locks contract → endpoint_keys and never locks plan_quotas, so no cycle)
    max_context: create-time validation only (request-level context capping reuses the workload ctx fields)
    create token_sessions row + event token_session.created + audit (as B1)
  Node desired state: PoolKeyBinding gains Throttled bool (from plan_quotas.throttled); the gateway answers
    429 CAP_REACHED for plan sessions with Throttled=true BEFORE upstream/metering (no usage batch; sticky
    until the plan is settled — there is no top-up in B2).
```

### 6.14 Plan usage billing: quota drawdown, overflow, expiry refund, guarantee credits (v1.2 Tier 2, B2)

- **Quota drawdown in the ingest tx** (`ingestPlanUsageBatch`, one transaction; lock order usage_batch (`FOR UPDATE SKIP LOCKED`, caller tick) → contract FOR UPDATE (kind plan pinned) → plan_quotas FOR UPDATE → wallet FOR UPDATE → agent — the contract-first prefix shared by every plan path: the flow/lease wallet-first paths never lock plan contracts, so there is no cross-kind lock cycle; Postgres deadlock detection remains the backstop, as B1-08(1)):
  - verify the stored contract exactly as the flow path (JCS body hash constant-time + `Validate` + both signatures + platform signer fail-closed; pinned `usage.price_ref` valid); session check as flow (expired/revoked sessions still billed — B1-06(5)).
  - **post-settlement absorbed tail (B2-06 fix):** after verifying the contract, if `quota.RefundedAt` is set (the plan was settled by the `plan.expire` worker under this same `plan_quotas` row lock) the batch is **absorbed as prepaid tail usage** — the ≤ 60 s metering window can land a batch after the settle tick. It draws down nothing, is charged nothing for BOTH overflow policies, and leaves the plan and wallet untouched (no double refund, no free in-quota tokens, no overflow charge on already-refunded quota); the batch is still marked ingested (`charge_id` NULL, `absorbed 0`) so the usage stays visible in reports. The `UpdatePlanQuotasDrawdown` guard (`AND refunded_at IS NULL`) is the DB-level backstop for the same invariant. Settle-then-ingest and ingest-then-settle are the only two outcomes (the paths serialize on the `plan_quotas` row lock): a batch ingested *before* the settle draws down normally and the settle refund reflects the lowered remaining; a batch ingested *after* is absorbed.
  - draw down the quota buckets: per bucket (in/out/cache) `consumed = min(batch_tokens, remaining)`, `overflow = batch_tokens − consumed`; write the new remaining values to `plan_quotas` in the SAME tx as the charge/ledger (atomic — a crash never loses quota or double-charges).
  - no overflow in any bucket → **no wallet charge** (prepaid): no `charges` row, no ledger entry, `absorbed 0`, batch marked ingested; the usage is still visible in reports through the `usage_batches` rows.
  - overflow, `overflow_policy = 'flow'` → `priced = ComputeUsageCharge(overflow tokens at usage.price_ref)` (exact decimals); `charged = min(priced, monthly headroom, wallet available)` where monthly headroom counts kinds `rental_hour`/`usage`/`plan_purchase` (credits/refunds excluded — AUDIT-M2); `absorbed = priced − charged` (the ≤ 60 s rule; wallet never negative); on charged > 0: debit the balance, insert `charges(kind='usage', lease_id NULL, contract_id)`, append ledger `billing.usage` (ref = contract), audit; mark batch ingested.
  - overflow, `overflow_policy = 'hard_stop'` → the overflow is **absorbed, not charged**; when `tokens_in_remaining + tokens_out_remaining + tokens_cache_remaining == 0` set `plan_quotas.throttled = true` and emit `plan.quota_exhausted` (first exhaustion only) + `plan.throttled` (deduped, same pattern as cap events) + audit; the desired-state push (`PoolKeyBinding.Throttled`) makes the gateway answer 429 `CAP_REACHED` to the plan's sessions before upstream/metering; the flag does not clear in B2 (no top-up; the expiry settlement resets it as part of settling the plan).
  - monthly cap: `GetCapsMonthlyCharges` picks up plan spend automatically through the `plan_purchase` kind + plan `usage` charges (owner XOR ⇒ no double count); `cap.warning`/`cap.reached` fire from the same shared `agent:<id>:month:<ym>` scope as lease/flow.

- **Expiry + pro-rata refund** (worker `plan.expire`, `PLAN_EXPIRE_INTERVAL` default 5 min, advisory lock `worker:plan.expire`; settles every unsettled plan past its `valid_until`):
  ```
  scan on the pool with NO row locks: select contract_id from plan_quotas
    where valid_until <= now and refunded_at IS NULL order by valid_until — the scan
    never holds a lock into a settle tx; each settlement re-checks the predicate under its own locks
  per plan, one tx (contract FOR UPDATE → plan_quotas FOR UPDATE → wallet FOR UPDATE → agent;
    then endpoint_keys → token_sessions last — the contract-first prefix shared by every plan path):
    re-check under the plan_quotas lock: refunded_at IS NULL (else skip — a concurrent worker won)
      and valid_until <= now (else skip — a stale scan candidate)
    re-verify the signed contract (kind plan, JCS hash, both signatures, platform signer) — fail closed, leave unsettled
    the stored plan_quotas.price must equal the signed plan.price (drift fails closed before any money movement)
    weights = per-1M usage prices of the contract's usage.price_ref (in/out/cache), exact decimals
    remaining_weighted = in_rem/1M×per_1m_in + out_rem/1M×per_1m_out + cache_rem/1M×per_1m_cache
    total_weighted     = in_total/1M×per_1m_in + out_total/1M×per_1m_out + cache_total/1M×per_1m_cache
    refund = round(price × remaining_weighted / total_weighted, half-away-from-zero, currency minor units)
             (exact-rational division — no floats; 0 when nothing remains; capped ≤ price;
              fails closed when total_weighted is 0)
    claim: update plan_quotas set refunded_at = now, refund_amount = refund, throttled = false
           where contract_id and refunded_at IS NULL — the one-shot guard (rows != 1 → roll back, no money)
    if refund > 0: wallet balance += refund
                   + insert charges(kind='refund', lease_id NULL, contract_id, window = purchased_at → valid_until)
                   + ledger.Append(region, 'billing.plan_refund', {contract_id, refund, currency, remaining quota})
                   + audit (ledger_seq)
    always: revoke the plan's pool keys + non-revoked/unexpired sessions in the SAME tx
      (endpoint_keys.revoked_at + endpoint.key_revoked; token_sessions.revoked_at + token_session.revoked,
      reason plan_expired, each audited)
    events plan.expired + plan.refunded + audit — for EVERY settlement, including a zero refund
  idempotent + concurrent-safe: the guarded claim is one-shot under the plan_quotas row lock, so a rerun
  lists nothing and racing workers settle the plan exactly once — no double refund. A per-plan failure
  (a tampered plan) is reported and leaves that plan unsettled for the next tick without poisoning
  the healthy plans.
  A fully used plan refunds 0.00 but is still settled (refunded_at/refund_amount set, throttled reset,
  keys + sessions revoked, plan.expired + plan.refunded emitted — DESIGN §6.3). Refunds never count
  against caps (charges kind 'refund').
  ```

- **Throughput guarantee credits** (worker `plan.guarantee`, `PLAN_GUARANTEE_INTERVAL` default 5 min, advisory lock `worker:plan.guarantee`):
  ```
   scan on the pool with NO row locks (B2-07: a scan lock is never held into a credit tx; each
   credit re-checks the predicate under its own locks and re-derives its metrics under the lock)
   for active signed plans (plan_quotas: valid_until > now, refunded_at IS NULL,
                            guarantee_min_decode_tok_s/guarantee_max_ttft_ms set)
   per completed aligned window (window_minutes = plan_quotas.guarantee_window_minutes, default 60;
     window_end = floor(now / W) × W, window_start = window_end − W; walk back from the most recent
     completed window — at most the most recent 24 h of completed windows per tick, DECISIONS B2-07):
     skip if a plan_guarantee_credits row exists for (contract_id, window_start, window_end)
       -- PK dedupe; operationally the skip is the ON CONFLICT DO NOTHING claim taken under the lock
     aggregate the contract's usage_batches in [window_start, window_end):
       INGESTED rows only (ingested_at IS NOT NULL — settled usage: a stuck pending batch can
       neither create nor suppress a credit, and an uncredited rerun is stable); a batch counts
       only in the aligned window it fits FULLY inside (a straddling batch counts in neither);
       tokens_out total; duration samples = batches with tokens_out > 0 AND duration_ms > 0;
       ttft samples = batches with ttft_ms > 0
    only if tokens_out >= 100_000 (active-traffic threshold — no credit for idle/low-traffic windows):
      observed_decode_tok_s = tokens_out / (sum(duration_ms) / 1000)        -- exact decimals
      observed_ttft_ms      = p95(ttft samples)                            -- nearest-rank
      shortfall_pct = max(0, (1 − observed_decode / guarantee_min_decode_tok_s) × 100)
      ttft_ratio    = observed_ttft / guarantee_max_ttft_ms
      tier = max of the applicable tiers, capped at 50:
        shortfall_pct > 0 → 10;  ≥ 10 → 25;  ≥ 20 → 50
        ttft_ratio    > 1.1 → 25;  > 1.25 → 50
      if tier > 0, one tx (contract FOR UPDATE → plan_quotas FOR UPDATE → wallet FOR UPDATE
        → agent — the B2-05 contract-first prefix; DECISIONS B2-07):
        re-check under the plan_quotas lock: still active (refunded_at NULL, valid_until > now)
        and the window still sits inside the locked lifetime (else idempotent skip)
        re-verify the signed contract (shared verifyStoredPlanContract: JCS hash constant-time,
        both signatures, platform signer fail-closed) and cross-check the stored plan_quotas
        guarantee fields against the signed body (currency, price, window minutes, both floors,
        valid_until = purchased_at + valid_days·24h) — drift fails closed before any write
        re-derive the window metrics under the lock (late-ingested batches can change them;
        no breach under lock → no-op commit)
        window_fee = price × window_minutes / (valid_days × 1440) rounded to minor units
        credit     = window_fee × tier / 100 rounded to minor units
        (two-stage rounding, half-away-from-zero, exact decimals — DECISIONS B2-07(6))
        ledger.Append(region, 'plan.guarantee_credit', {contract_id, window_start, window_end,
                observed_decode_tok_s, observed_ttft_ms, tier, credit})  -- anchor FIRST, its seq is
        insert plan_guarantee_credits row: ON CONFLICT (contract_id, window_start, window_end)
          DO NOTHING — the one-shot claim (rows != 1 → roll back, no money: a rerun or a racing
          worker never credits the window twice)
        if credit > 0: balance += credit
          + insert charges(kind='credit', lease_id NULL, contract_id, window)
        event plan.guarantee_credit + audit (ledger_seq) — ALWAYS written, even for a
        zero-amount credit: a breach tier that rounds to 0.00 still writes the claim row +
        ledger anchor + event (zero amount, no balance movement, no charge row) so the window
        is marked evaluated and never re-evaluated (the plan_expiry zero-refund precedent)
    no breach, or no/low traffic → no credit, no row (a rerun of the same window re-evaluates — still no
    credit; a credited window writes its row atomically with the wallet credit, so it can never double).
   Guarantee credits, like credits/refunds, never count against the agent's caps (charges kind 'credit').
  ```

### 6.15 Sale calendar, admission and self-use drain (v1.2 Tier 3, B3)

```
Public profile (GET /v1/lessors/{id}, B3-03) — stored + derived read-time:
  stored (lessor_profiles): display_name + hardware_summary (both returned
    with untrusted: true), region_id, status, reputation_score + uptime_pct
    (the B3-06 worker's output, 30-day window — DECISIONS B3-01 fix round 1)
  derived read-time (NEVER stored — always fresh; node/catalog state is the
  source of truth, so no derived column can drift):
    recipes = the union of the catalog recipes of the node_class of the
    owner's ACTIVE, non-retiring nodes in the profile region (the owner's
    supply capability as of the read)
    price   = the platform list price (decision C) for each of the owner's
    node classes in the profile region, read from the pricing catalog at
    read time (same catalog source as /v1/catalog/*; TOU schedule ref
    exposed, exact decimals)
  an owner with no active nodes in the region -> recipes = [] and
  price = null (the profile still exists; onboarding does not require a node)
  region isolation: only nodes of the profile region count (hard rule 10)
  owner revenue read: GET /v1/lessors/me/revenue (signed owner auth — the
  acting user's OWN profile; a non-lessor -> 404 no oracle) returns balance
  per region/currency + accrual/reversal by month (the B3-08 owner-scoped
  read; butler lessor revenue and the owner console render the same read)

Calendar model (node_availability; owner-managed, region-scoped):
  kind 'weekly'    recurring sellable window: weekday 0..6 (0 = Sunday) +
                   start_local/end_local (node-local wall-clock, 1 h granularity)
  kind 'self_use'  ad-hoc self-use window: starts_at/ends_at (exact UTC, 1 h
                   granularity) — blocks sale, triggers the drain
  kind 'sold'      ad-hoc one-shot sale window: starts_at/ends_at (exact UTC,
                   1 h granularity)
  rules:
    - windows are 1 h aligned; a self_use/sold window may not overlap another
      self_use/sold window of the same node (reject); a weekly window may
      underlap ad-hoc windows (the ad-hoc one wins at admission)
    - minimum lead time (decision B: default 24 h, per-row min_lead_hours,
      configurable): a window may only be created while >= its lead time is
      left, and is LOCKED (no edit/cancel) once inside its lead boundary —
      no silent change under a renter's feet
    - owner-only writes (owner_id == acting lessor == nodes.owner_id;
      cross-owner -> 404, no oracle); window region == node region (hard rule 10)
    - a node with no declared calendar is not sellable in B3 (platform nodes
      keep today's admission path)

Admission (shared predicate — lease create/sign + renewal, token session
creation, the B4 router):
  AdmissionCheck(ctx, nodeID, windowStart, windowEnd) -> allowed | self_use |
  drain | lead | no_capacity
    1. node exists, not disabled, region match, NOT retiring (the B3-07
       predicate: no node_retirements row with effective_at > now in
       'notice'/'retiring')
    2. any self_use window overlapping [windowStart, windowEnd) -> self_use
    3. any window in 'draining'/'drained' overlapping -> drain
    4. any window starting within its min_lead_hours of now that overlaps
       -> lead
    5. the window must fit a declared sellable window (weekly availability
       covering it, or a 'sold' ad-hoc window) -> otherwise no_capacity
  deterministic: the same input returns the same result for the same
  calendar state; the B1 "first active deployment" order picks the first
  node that returns allowed
  lease create/sign: the full lease period (a short slot: the slot window)
  must return allowed for the assigned node (caps + hold in the same tx —
  hard rule 2)
  error mapping: every calendar rejection (self_use/drain/lead/no_capacity)
  -> 409 NO_CAPACITY on BOTH the lease and the session path (client-retryable
  — the deterministic outcome is never a 500 or an oracle; the session path
  reuses the B1 session NO_CAPACITY code, the lease path adopts the same one)
  renewal: the renewal period must pass the same check — a calendar outcome
  (self_use/drain/lead/no_capacity) is a HARD 409 NO_CAPACITY rejection:
  deterministic, and a human approval cannot make the owner's calendar
  sellable, so calendar collisions NEVER take the pending_confirmation path;
  the cap-driven pending_confirmation (DESIGN §5.3) is orthogonal and still
  applies once the calendar check passes
  token session creation: the session window (TTL from now) must pass for the
  chosen deployment's node

Drain handshake (worker 'calendar.drain', default 1 min —
CALENDAR_DRAIN_INTERVAL, DECISIONS B3-04(1) supersedes the draft's 5 min for
this job — advisory lock worker:calendar.drain):
  for each 'declared' self_use window with starts_at - drain_lead (default
  15 min, configurable) <= now:
    guarded UPDATE -> 'draining' (one winner; reruns are no-ops)
    push the node's desired state: drain = true + drain deadline (the
    existing push channel — no new SNI/TLS surface, hard rule 11 unchanged)
    event node.self_use_draining (DECISIONS B3-04(3): the draft's
    node.drain_started is realised as node.self_use_draining — only
    self_use windows walk the lifecycle)
  nodeagent: the gateway stops accepting new sessions/requests — 503
  NODE_DRAINING before upstream; rejected requests are NOT metered (no usage
  batch); in-flight requests finish (bounded by the remaining drain window)
  the node reports drain_complete over the existing control endpoint:
    window -> 'drained' + event node.drain_completed
  at starts_at: window -> 'active' + event node.self_use_started
  at ends_at: window -> 'cancelled' + event node.self_use_ended (node back
  to sale)
  undeclared self-use: the node reports runtime use (or a probe detects
  activity) outside any declared window -> one reputation 'violation' event
  per occurrence (deduped) + audit; the node is NOT drained on this path
  (a violation is handled by reputation/admin, not by the calendar)
  idempotent throughout: every transition is a guarded UPDATE, every event
  deduped like cap events
```

### 6.16 Owner revenue split, per-owner accounting and reporting (v1.2 Tier 3, B3)

```
Revenue split (decision C: the platform sets the price, the owner gets a share):
  config: OWNER_REVENUE_SHARE_BPS — server-side, exact decimal, 0..10000,
  validated at config load (default 7000 = 70 %); never client-set
  owner_amount    = round(charged × share_bps / 10000) to currency minor
                    units (exact decimal, half-away-from-zero, shared helper)
  platform_amount = charged − owner_amount
  (the platform keeps the residual, so the two sum EXACTLY to the charged
  amount — no independent rounding that could leak or lose a cent)
  attribution: every billable charge on a node with nodes.owner_id set
  carries the owner — rental_hour (the lease's node), flow/plan usage (the
  session's deployment node / the lease's node); platform nodes
  (owner_id NULL) accrue nothing (the platform keeps 100 % — today's
  behaviour, byte-stable)
  The split is written in the SAME transaction as the charge (adjacent to
  hard rule 2 — no separate "reconcile later" step):
    lease hourly settlement / cancel settlement, flow + plan overflow usage
    charge (the B1-08/B2-05 money tx):
      after the wallet debit + charge row + ledger append, in the SAME tx:
        if owner_id != NULL:
          ledger.Append(kind 'owner.revenue_accrual', ref = the charge,
            owner_id, amount = owner_amount)
          UPDATE lessor_accounts SET balance = balance + owner_amount
          WHERE (owner_id, region_id, currency)   (row locked in the tx)
    absorbed / unbilled amounts accrue NOTHING — only actually charged
    amounts split (the <= 60 s absorbed tail, wallet-floored residual, never
    charged): no owner entry, no double count
    refunds / credits reverse the owner share of money that HAD been
    accrued. The only B3 reversal source is the SLA credit (a credit on
    charged rental of the owner's node — DECISIONS B3-08(1)):
      ledger.Append(kind 'owner.revenue_reversal',
        ref = the CREDIT/REFUND CHARGE id (an SLA credit spans MANY hourly
        accruals — a one-to-one accrual ref is impossible; the credit
        charge is the single objective event being reversed),
        owner_id, amount = the owner share of the REVERSED amount — the
        same rounding rule applied to the reversed amount)
      plan expiry refunds / plan guarantee credits produce NO owner
      reversal: plan_purchase happens at sign, BEFORE any session lands on
      a node — the prepaid plan money is never split, so no accrual exists
      to reverse (DECISIONS B3-08(2)); the CHARGED plan overflow IS
      attributed at ingest (the quota portion is prepaid — never accrues)
      UPDATE lessor_accounts SET balance = balance − reversal
        the balance MAY go negative — a tracked owner liability, exact
        decimal (no zero floor — 0024 deliberately has no CHECK
        (balance >= 0)); the account is a balance-sheet line, not a wallet:
        never used to pay, never capped, never debited from the renter wallet
  the renter wallet is untouched by all of this (one wallet pays the renter;
  owner revenue never mutates it — hard rule 10 isolation)
  the ledger stays append-only (SI-11): owner entries carry owner_id
  (index ledger_entries(owner_id, region_id, seq)); no UPDATE/DELETE, no
  backfill — pre-B3 rows keep owner_id NULL

Reporting (additive only — the A0 freeze):
  renter reports: GET /v1/reports/usage?group_by=lessor and
  GET /v1/reports/cost?group_by=lessor aggregate the wallet's owner-
  attributed rows per lessor (exact Money, source_refs; the lessor display
  name marked untrusted: true); WITHOUT the parameter, owner-attributed rows
  gain an additive per-owner line (the charge's node owner) — lease/flow/
  plan-only output is byte-identical when no owner-attributed rows exist
  owner view (GET /v1/lessors/me/revenue — signed owner auth, the acting
  user's own profile, non-lessor 404 no oracle; the owner console renders the
  same owner-scoped read): the owner's own revenue — accruals, reversals,
  balance per region/currency, by month; wallet/region/owner isolation
  (hard rule 10)
  payout stub: a PayoutRail interface with Stub — records a payout request
  (payouts row, status 'pending') + event payout.requested; NO rail
  integration, NO real money movement, NO automatic payout and NO /v1 API
  route (the request is reachable ONLY from the owner console, the
  server-rendered passkey surface — B3-09: POST /owner/revenue/payout with
  one server-issued Idempotency-Key per rendered form, deduped in the
  database to the recorded row); real rails are a launch-gate /
  owner-approved task; the stub never debits a lessor_accounts balance
```

### 6.17 Node retirement (v1.2 Tier 3, B3)

```
Request (owner, signed + Idempotency-Key):
  effective_at = now + 30 days  (SERVER-computed — the owner never sets it;
  an emergency admin shortening is a separate, individually audited admin
  action)
  node_retirements row (status 'notice') + event node.retiring + audit
  un-retire: NO cancellation route exists in B3 — the owner cannot
  un-retire at all (silently or explicitly); the absence of any cancel
  route is pinned by SI-38. The only post-notice modification is the
  emergency admin shortening of effective_at (separate, individually
  audited admin action, above)

During notice (worker 'node.retire', default 5 min, advisory lock
worker:node.retire):
  no new admission on the node — the §6.15 predicate (lease create/sign +
  renewal, token session creation) and pool deployment admission/listing
  exclude retiring nodes, so plans stop drawing on the node too
  active leases keep running (serving continues until effective_at)

At effective_at (the worker):
  offer migration for every active lease of the node in the same region
  (reuse the existing lease.migration_offered path)
  revoke the node's frpc credentials + node cert (the tunnel no longer
  routes it — hard rule 11 unchanged; TLS still terminates on the node
  gateway as before)
  node -> disabled; pool deployments on it DISABLED (guarded — the rows
  are kept; the trust gate + the NodeIsRetiring exclusion keep them out of
  admission and listing); cascade-revoke its endpoint keys + live sessions
  (the pool-key-revocation pattern)
  node_retirements -> 'retired' + audit
  idempotent: a rerun sees 'retired' and does nothing; a tick that fails
  mid-retirement retries on the next tick (guarded transitions)
```

### 6.18 Strategy router — admission-first selection (v1.2 Tier 4, B4)

```
internal/router — pure service (no I/O beyond its Store seam; imports only
money/canonjson-style exact-decimal arithmetic — the db layer implements
the Store, same direction as lessor/policy/caps):

  SelectDeployment(ctx, SelectInput{
    Region, RecipeID, Model, Strategy,            -- cheapest | best_value | strongest
    ContractKind, PlanState,                      -- plan serviceable? throttled? (B2 state)
    DataClass,                                    -- the contract's data_class (§9.3)
    SpreadKey,                                    -- equal-candidate spread key (the contract id)
    Now,                                          -- server clock (internal/clock)
  }) -> SelectResult{ DeploymentID, Strategy, ScoreComponents, Reasons } | ErrNoCapacity

STEP 1 — ADMISSION (deterministic predicate, NO ranking; fail-closed):
  candidate set = ACTIVE pool deployments (pool_deployments.status = 'active')
  matching, in order:
    1. region == input.Region (hard rule 10 — cross-region never a candidate)
    2. recipe_id == input.RecipeID AND model == input.Model (the contract's
       pinned workload — the B1 admission, unchanged)
    3. node NOT retiring (the B3-07 predicate: no node_retirements row in
       'notice'/'retiring' with effective_at > now — the §6.15 step-1 reuse)
    4. node admission by calendar (B3-04 shared predicate, §6.15):
       a deployment on an owned node is admitted only while its §6.15
       check returns `allowed` at the session window — self_use/drain/
       lead/no_capacity exclude the deployment (platform nodes short-
       circuit after the health check, as in B3)
    5. plan serviceable (kind plan; enforced by the session handler on
       the ALREADY-LOCKED plan_quotas row before the router is called —
       the router mirrors the check so it is testable standalone):
       not expired/refunded (the B2-04 predicate, unchanged) and NOT
       THROTTLED — the throttle exclusion is a DELIBERATE B4 BEHAVIOUR
       CHANGE over B2: in B2 a throttled hard_stop plan at zero quota
       still accepted new sessions (the gateway then answered 429
       CAP_REACHED per request); from B4-02 a throttled plan rejects
       SESSION CREATION itself with the same 409 INVALID_STATE_TRANSITION
       as expired/refunded (no session that can only ever 429 is minted —
       B2's session/gateway tests are updated in B4-02)
    6. §9.3 data-class gate: DataClass == confidential AND node trust ==
       community -> EXCLUDED (confidential + enterprise run on platform
       nodes only; the community restriction is admission, never ranking)
   ERROR MAPPING (the 503/409 split — B1's 503 pin preserved):
     * NO candidate rows AT ALL (zero active pool deployments for the
       contract's region + recipe + model, before per-candidate admission)
       -> ErrNoCapacity -> 503 NO_CAPACITY (exactly B1 — unchanged)
     * candidate rows exist but NONE passes per-candidate admission
       (calendar self_use/drain/lead, retiring, community-confidential)
       -> ErrNoCapacity -> 409 NO_CAPACITY (client-retryable — the B3-04
       calendar rejection semantics on the session path: the rejection is
       transient by nature — windows end, drains complete, retirements
       lapse)
     * plan not serviceable (expired/refunded — B2-04, unchanged; or
       throttled — the B4 change above; session handler, before the router
       call) -> 409 INVALID_STATE_TRANSITION
     * plan session count at max_concurrency (B2-04, unchanged) ->
       409 NO_CAPACITY (client-retryable)
   nothing is leaked about other owners' nodes in any failure — the
   per-candidate predicate is per-deployment and every error is generic

STEP 2 — RANKING (only over admitted candidates; exact decimal, never
float; deterministic; every component is server-built — no untrusted text):
  per candidate gather (all read-time, no new stored state):
    price      = the deployment's pinned usage price per 1k output tokens
                 (the contract's usage price ref, TOU-adjusted with the
                 region's current schedule multiplier where one applies —
                 the same exact-decimal path as billing.HourlyCharge's
                 multiplier math, rounded to 6 places)
    decode     = the FRESHEST admitted benchmark record for (node_class,
                 recipe_id) with ctx_in <= the contract's ctx_in,
                 source in ('platform','owner'), measured_at >= Now −
                 BENCHMARK_FRESHNESS_DAYS (default 90 days — DECISIONS B4-01);
                 none fresh -> decode = nil (unscored, see DEGRADE)
    ttft       = the ttft_ms of that same record
    reputation = the owning lessor's lessor_profiles.reputation_score
                 (NULL for platform nodes / no history)
    uptime     = lessor_profiles.uptime_pct (NULL = no history)

  strategy scores (exact decimal; lower rank number = better; a candidate
  missing a component degrades per the strategy's rule, never errors):
    cheapest:
      rank = price                                    (per-1k output)
      (TOU-adjusted, so off-peak placements rank ahead at the current
      hour; exact decimal comparison, no normalization)
    strongest:
      rank = (−decode, ttft) as a lexicographic pair — highest decode_tok_s
      first, lowest ttft_ms second; a candidate with NO fresh benchmark
      degrades to the END of the ranking (decode floor is the point of the
      strategy; it is never promoted above a benchmarked candidate) and
      its reasons component says "no fresh benchmark"
    best_value (the pinned composite — DECISIONS B4-01 weights, price
    term rescaled by B5-01):
      value = w_price × (price_min/price) + w_perf × (decode/decode_max)
              + w_reputation × (reputation/100) + w_uptime × (uptime/100)
      with weights w_price = 0.40, w_perf = 0.35, w_reputation = 0.15,
      w_uptime = 0.10 (exact decimals; weights are server config, sum
      exactly 1, validated); price_min = the LOWEST POSITIVE price over
      the admitted candidate set, so price_min/price lies in (0, 1] (B5-01:
      the old 1/price was far larger than every other term and dwarfed
      decode, reputation and uptime when prices were shared); decode_max =
      the MAX decode over the admitted
      candidate set (so performance is relative within the admitted set —
      no cross-region/recipe comparison); each missing component contributes
      0 for ITS term only and its weight is redistributed proportionally
      over the present components (exact rational redistribution — the
      score never inflates a thin candidate above a fully-scored one at
      equal present terms; redistribution is exact, not float)
      platform nodes (reputation NULL) get w_reputation redistributed the
      same way — reputation NEVER disqualifies and NEVER changes the
      revenue share (the flat OWNER_REVENUE_SHARE_BPS is untouched)
  TIE-BREAK (every strategy, after all score/tie components are equal):
    spread hash ascending, then deployment id ascending. The spread hash
    is sha256(SpreadKey + "\x00" + deployment_id) as lowercase hex
    (B5-01): equal candidates share the load across different keys and
    each key (the session path passes the contract id) keeps the same
    provider among equals, whatever the input order. An empty SpreadKey
    returns an empty spread hash, keeping the deployment-id order exactly
    as before (deterministic, stable across reruns with the same inputs —
    the B1 "first deployment" behaviour recovered as a special case;
    SI-41 pins determinism on a fixed input fixture)
  return: the selected deployment id + strategy + score_components
  (per-candidate scores for the TOP-3, exact decimal strings) + reasons
  (server-built: e.g. "admitted 3, 1 stale benchmark excluded from perf
  term", "platform node — reputation/uptime terms redistributed")

INTEGRATION — POST /v1/token/sessions (B4-02):
   the session-creation transaction (the existing B1/B2/B3 lock order —
   contracts -> plan_quotas (plan kind only) -> endpoint_keys -> node
   (the B3-04 calendar check) -> token_sessions insert; NO wallet or
   agent locks — the session path never touches money rows) calls
  router.SelectDeployment INSTEAD of the B1 ORDER-BY-id first-deployment
  pick, using the SAME already-locked candidate rows (no extra query
  races); the chosen strategy + deployment are stored on the token session
  (additive session fields: strategy, deployment score snapshot for
  reporting — the session stays sticky: the deployment is fixed for the
  session's TTL, no per-request re-route in B4 v1); the route.selected
  event (additive) is written in the session transaction; usage/billing
  attribution is UNCHANGED (the session/contract id is the metering key —
  the strategy never touches money paths)
  no money caps bypass: session admission never writes holds/charges (flow/
  plan billing is unchanged — the monthly cap + wallet bound exposure,
  the plan quota counters are untouched by routing)
   NO ORACLE: a failed selection returns only the generic per-case errors
   (503/409 NO_CAPACITY, 409 INVALID_STATE_TRANSITION — the split above);
   the response of a SUCCESSFUL selection reveals only
  the selected deployment's own price/benchmark/reputation components
  (all server data; the lessor display name in reasons, when present, is
  untrusted: true — hard rule 7)
```

### 6.19 Comparison reports (v1.2 Tier 4, B4)

```
GET /v1/reports/comparison?region=&model= (?format=json|md) — wallet-scoped
(like every report: the acting agent's wallet rows only; region isolation
hard rule 10; typed Money; ETags):

  wallet figures (the wallet's own money — source_refs = ledger seq refs,
  as in reports/summary):
    cost_per_1k_tokens for the model over the current local month (the C-3
    basis: rental + usage − credits, exact decimal — the §6.1 formula)
    current effective per-1k output price (the MINIMUM TOU-adjusted
    per-1k OUTPUT price over the wallet's active flow/plan contracts —
    EXACTLY the router's `cheapest` price term, §6.18 step 2: the (0,1]
    TOU multiplier contract, fail closed, Round(6))
  baseline (C-7 market data — REFERENCE ONLY, never a billing input):
    the NEWEST market_price_refs version for (region, model) whose as_of
    is within MARKET_DATA_MAX_AGE_DAYS (default 90 days — DECISIONS B4-01);
    the response cites the entry's source + as_of + version; the source
    text is untrusted: true; a missing or stale entry -> the baseline
    section is OMITTED with a note ("no fresh official-API baseline for
    region/model — last entry … is N days old") — never a silent mix of
    vintages, never a fabricated baseline (no misleading comparison)
  offerings (the region's alternatives from the catalog — read-time, exact
  decimals):
    per recipe/plan/node-class in the region: the pinned per-1k in/out
    prices (catalog), the plan price pro-rata per 1k (the B2 server-
    computed price / quota, exact decimal), and the savings vs. the
    wallet's current effective cost (exact Money, may be negative — an
    honest comparison, not marketing); a lessor-owned offering line
    carries the lessor display name in an untrusted: true note (hard rule
    7) + the lessor's public reputation_score/uptime_pct (the B3 public
    profile fields — objective, server-computed)
  every figure carries a source_ref (ledger ref for wallet money,
  market_price_refs id for baseline, catalog ref for offerings);
  markdown follows the existing ?format=md additive pattern
  wallet/region isolation: a wallet without rows for the model gets an
  empty wallet section (still a 200 — the offerings/baseline are public
  catalog data; the wallet figures are the isolated part)
```

### 6.20 C-6 user benchmarks + C-7 market data (v1.2 Tier 4, B4)

```
C-6 — POST /v1/benchmarks/run (signed + Idempotency-Key; owner or platform):
  request: node_class, recipe_id, method, ctx_in, node_id (the node it
  ran on), measured decode_tok_s/ttft_ms (exact decimal strings; the
  platform does NOT trust a client-asserted measurement for the RECORD —
  the runner validates/re-measures before recording; a submission whose
  runner cannot validate is 'rejected' with an allow-listed reason)
  preconditions (fail-closed, per the platform's own catalog):
    - the node exists, region-scoped to the acting principal's wallet
      region (owner submissions: the node is the owner's OR a platform
      node the owner may use — "platform node or owner consent" per the
      plan: consent = the submission is signed by the owner principal
      AND the node is theirs; platform submissions = platform agent
      context), cross-region/foreign node -> 404 no oracle
    - recipe + node_class + method are catalog-valid (the recipe's
      engine_image/engine_version are PINNED on the record — a benchmark
      is always "on exactly this engine" — C-4); ctx_in > 0, <= the
      recipe's max context
  processing (B4): the BenchmarkRunner interface — the STUB records the
  submission 'validated' and writes the record WITHOUT executing anything
  (no model download, no container, no execution of untrusted input; a
  real runner is a later task behind the same interface); the record:
    benchmarks row (0028: engine_image + node_id + source
    platform|owner), measured_at = the runner clock, decode_tok_s/ttft_ms
    exact decimal — IMMUTABLE after insert (no UPDATE/DELETE query exists
    for benchmarks; a correction = a new row with a newer measured_at —
    the router reads the FRESHEST admitted record, §6.18)
    source rule (B4 security-review fix): EVERY agent-submitted C-6
    record is source=owner (submitter-asserted, unverified), regardless
    of whether the node is owned or a platform node; source=platform is
    reserved for platform seed rows / operator-measured records. The
    router's B5-02 filter skips source=owner records, so an agent
    submission can never steer strongest/best_value ranking.
  events/audit: benchmark.submitted (accepted) / benchmark.recorded
  (record written) + audit row (principal = the acting agent/user); the
  idempotency store dedupes replays (same key + same body -> the recorded
  result; different body -> 409 — hard rule 9)
  consumers: the router's freshness gate (§6.18), GET /v1/catalog/
  benchmarks (cites source + measured_at — additive response fields),
  reports (benchmark citations)

C-7 — market data feed (stubbed source in B4; no live scraping):
  the MarketDataSource interface (a seed implementation in B4: a
  versioned JSON fixture imported by an explicit operator action — a
  worker tick `marketdata.import` gated off by default, or a seed
  migration; NO live API keys, NO scraping, NO network calls in the
  default config)
  import: writes ONE new market_price_refs version (version = MAX+1 per
  region/model set, imported_at = the import clock, as_of = the source's
  claimed as-of date, source = the source label — untrusted: true in
  output) + the market_data.updated event (platform-scoped) — existing
  versions are NEVER mutated (versioning = the freshness story: reports
  use the newest version within MARKET_DATA_MAX_AGE_DAYS, §6.19)
  GET /v1/catalog/market-data?region= — PUBLIC catalog read (credential-
  free, like the other catalog GETs — it is reference data, not wallet
  data): the region's newest version's entries (model, price_in_1k,
  price_out_1k, source, as_of, version) — every row carries source +
  as_of (the citation IS the response shape); external text untrusted:
  true; region isolation is trivial (one region per request); an unknown
  region -> the existing 400 INTERNAL catalog error (A0-11 semantics)
  money note: market_price_refs prices are REFERENCE data — the
  comparison/cost reports cite them, billing NEVER reads them (billing
  reads the signed contract's pinned usage prices — the A0 invariant
  that "money is exact decimal, never a float, never a third-party
  number" is preserved by construction)
```

### 6.21 Provider performance billboard, saved choice, trail and model checks (Tier 5, B5)

1. **Measurement (`internal/prober`, `internal/perf`)**: platform-paid standard requests per pool deployment for `chat` (1,000/300 tokens, 5 min, 24 h window, 60 s), `coding` (10,000/1,000, 1 h, 7 d, 180 s) and `long_doc` (30,000/500, 1 h, 7 d, 180 s); SSE `first_token_ms`/`total_ms`, `ok` only with `length`, outcomes per `perf_samples` CHECK; typical/median, slow=p95 nearest rank, failure count excludes non-counted outcomes; failed time = +inf. `perf.BuildBoard` groups active deployments into offers (offer id = `sha256("offer/1\\0region\\0recipe\\0owner")` first 24 hex, owner `platform` or user id), gates `unavailable` (down/draining) -> `measuring` (<72 rounds) -> `failing_checks` (failure lower bound > 1%) -> `model_check_failed` (only when `RequireModelCheck`: missing, failed or >48 h old) -> `ranked`, ranks answer time with `perf.Ranks`, best set lowest price then slow-case within 1.10x, 15-minute leader hold, and stores ranks for first_word/writing_speed/slow_case/price. Snapshots older than 10 minutes are `stale` and recommend nobody. The worker `perf.score` writes the snapshot, `board_changes` (server templates only, both snapshot ids) and `board_state` in one transaction; `perf.retention` deletes old samples/snapshots except snapshots referenced by any trail/session.
2. **Read API (`internal/market`, `cmd/api/market.go`)**: signed `/v1/market/...` board/graph/evidence/changes/stream read stored snapshots and probe samples; every read is wallet-region scoped; deployment/node/owner ids and prober identities are dropped; unknown/foreign offers return the same 404; evidence exposes definitions, settings and sanitized checks only; SSE stream re-checks the token every 30 s with per-agent/global limits and ends on expiry/revocation/freeze/disconnect.
3. **Saved choice and route trail (`internal/tokenflow/preferences*.go`, `internal/routelog`)**: one `route_preferences` row per contract (`auto` or `pinned`, `fallback`, `request_type`, `owner_locked`, optimistic `version`). Agent `PUT /v1/token-contracts/{id}/route-preference` requires `lease` scope + `Idempotency-Key`; rejects unknown/lock fields; rejects cross-wallet 404; rejects stale `expected_version` 409; same choice writes nothing; locked choice -> 403 `HUMAN_APPROVAL_REQUIRED` plus a `switch_refused` row after rollback; offer must exist for the contract's region+recipe (other variant 400). Owner web (`SetRoutePreferenceAsOwner`/`SetRouteLock`) scopes contract->wallet->user, writes `set_by_kind='user'`, keeps an existing lock on choice change, and only it can write `owner_locked`; lock before choice is 409. Every change writes `route_changes` + `audit_log` (`action=route.<kind>`, `result=rc_<id>`) in the same transaction; text is rendered from strict templates; caller note <=300 chars is always `untrusted`; `reason_params` stores every number; `board_snapshot_id` names the ranking at that moment.
4. **Sessions follow the choice (`internal/tokenflow/sessions.go`, `internal/router`)**: strategies `fastest` (board-aware) and `pinned`; rule order `offer_id` > request `strategy` > saved choice > `cheapest`. A fresh snapshot (<10 min) becomes a `BoardView` tier/preferred/down/busy input; pinned/requested filters to that offer's not-down deployments and honours `fallback` (`stop` -> 409 `NO_CAPACITY` + `pinned_unavailable`; `next_best` -> auto fastest); auto stays on the previous offer while it remains in the best set, otherwise moves with reason priority `requested`, `choice_applied`, `previous_down`, `previous_unavailable`, `previous_failing`, `better_provider`, `better_tie_break`, `strategy_order`; no previous offer -> `provider_selected/first_session`. Actor is `agent` for requested/refused, `system` otherwise; trail writes are same-tx (failure fails the session); a new session on the same provider logs nothing. Session-sticky invariant (SI-41) unchanged: `token_sessions.deployment_id` is never updated.
5. **Web owner page (`internal/approval/market.go`, `cmd/api/market_console.go`)**: passkey session cookie + CSRF; `/market` pickers contract/model/request_type/sort, region shown not picked, recommendation/Use this provider or "You are using the best provider", Ranking/Graph, ranked rows (Tied, typical bar, slow case, success, status, price once or per row), Still measuring / Not recommended reasons, details with reasons/counts/last check/evidence link, stale pause with no recommendation, saved choice/lock panel, stored snapshot view, evidence panel; `/market/rows` refresh fragment (30 s JS; page works without JS); `POST /market/choice` pin/auto with switch message + Switch back; `POST /market/lock`; `/market/history` (newest first: time, You / Your agent <name> / Automatic, from->to, reason, note, "See the ranking at that moment") and `/market/history.json` download. Strict CSP `default-src 'self'`, no inline script/style; all third-party text HTML-escaped and labelled; another user's contract 404; snapshot scoped to contract region/model/recipe.
6. **Model checks (`internal/prober/modelcheck.go`)**: embedded v1 set (24 short answers, 6 JSON-schema tool calls, 2 sequences 1..400); reference deployment per recipe in prober config (`model_check_references`); candidate vs live reference pass = reference-3 correct, reference-1 valid tool calls (skipped if reference has no valid tool calls), reference-complete long outputs; failed/unfinished requests -> `inconclusive` (effective result query skips inconclusive rows so the last decisive result stays); first fail retried once after 5 minutes (within 10), `pass` stored immediately, `fail` only when both fail; daily random UTC time plus one random weekly extra day/time; `model_checks` append-only; `RequireModelCheck` gate in `perf.Settings` is false in `2026-12-1`, `WithModelCheckRequired` gives `2026-12-2` for owner-approved activation.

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
| SI-10 | No secret in logs | run full e2e with log capture; scan for `qla_`, `qlr_`, `qlk_`, `qls_`, `qht_`, `whsec_`, private-key PEM, passkey data |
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
| SI-21 | Node control channel requires a verified client cert; identity always from the cert | `si21_node_control_test.go`: `TestSec_NodeControlChannelRequiresVerifiedCertAndCertIdentity` — missing/unverified/unknown/disabled cert → identical 401 (no oracle); body-supplied `node_id` ignored; covers heartbeat/desired-state/healthcheck/deploy-stage/usage-batches/pool-healthcheck/request-outcomes; `internal/nodes/control_test.go` `TestControlClaimCodeUsesCertIdentity` covers claim-code (strict JSON, 400 on missing/unknown fields without a backend call, 404 for unknown deployment) |
| SI-22 | Endpoint gateway stores key hashes only and throttles; it forwards only request bodies it parsed itself (strict JSON object, boolean `stream`), and a metering failure blocks the one session for as long as its key is bound | `si22_gateway_test.go`: `TestSec_EndpointGatewayHashesKeyAndThrottles` — plaintext keys rejected, only 32-byte SHA-256 hashes bound per lease; bad key → 401 before upstream/sink; throttled lease → 429 `CAP_REACHED`; `nodeagent/gateway`: `TestGatewayRefusesBodiesTheUpstreamReadsDifferently`, `TestGatewayForwardsWhatItParsed`, `TestGatewayPoolMeteringFailClosed`, `TestGatewayPoolMeteringFailureIsolatesSession` |
| SI-23 | Audit query is wallet- and region-scoped through the acting agent, or explicit `audit_log.wallet_id` for owner/system rows without an agent (migration 0042) | `si23_audit_scope_test.go`: `TestSec_AuditQueryWalletAndRegionScoped` — static SQL guard requires `a.wallet_id = $1` OR `EXISTS (agents ag … ag.wallet_id = $1)`, forbids `user_id`/wallet fallback fragments; `since`/`after`/`limit`/`agent` scope validated |
| SI-24 | MCP exposes no approval tool; HTTP transport loopback-only | `si24_mcp_test.go`: `TestSec_MCPNoApprovalToolAndLoopbackOnly` — tool/resource inventory exactly the DESIGN §10.2 set with no approval surface; HTTP mode rejects non-loopback Host / DNS-rebinding |
| SI-25 | Request signatures are host-bound (v2); CLI refuses origin mismatch | `si25_host_bound_signature_test.go`: `TestSec_HostBoundSignatureRejectsCapturedHost` (captured request replayed to another host fails), `TestSec_CLIRefusesCredentialOriginMismatchAndPlainHTTP` |
| SI-26 | Suspend/resume routes sit behind the full signature + idempotency stack | `si26_suspend_resume_test.go`: `TestSec_SI26_SuspendResumeRoutesSecurityStack` — `POST /v1/leases/{id}/suspend|resume`: unsigned → 401, signed without `Idempotency-Key` → 400, replay byte-identical, key reuse across lease ids → 409; cross-tenant 404 pinned by `TestInt_B006SuspendResumeCancel` + cmd/api mapping |
| SI-27 | Token contract (token-contract/2.0; guarantee floors and credit-tier thresholds are exact decimal strings, numeric JSON fields rejected, OpenAPI/generated types string) JCS/signature tamper; signed body carries no rental/hold/lease terms; B2 lifts the B1 kind-plan rejection (plan valid only with the full signed plan term, flow must carry none); signatures do not replay across lease/token specs or across flow/plan kinds | `si27_tokencontract_test.go`: `TestSec_SI27_TokenContractJCSHashAndSignatureTamper` (pinned flow canonical bytes + sha256 hash, key-reorder invariance, tamper breaks both sigs, lease-only fields absent, smuggled top-level/pricing rental·hold·term dropped on decode), `TestSec_SI27_TokenContractSpecAndKindGuards` (kind guards: plan without term rejected, flow with plan term rejected, unknown/empty kind, lease spec version, region/currency, usage-ref guards), `TestSec_SI27_TokenContractPlanTerms` (B2: valid plan body — exact `plan` term shape, quota/price/overflow/guarantee/tier exact rules, window default 60, pinned plan canonical bytes + sha256 hash, key-reorder invariance, full plan-term rejection table), `TestSec_SI27_TokenContractPlanSignatureTamper` (B2: price/quota/overflow/floor/window/tier tamper breaks both sigs — tier tamper fails the closed standard-set validation itself; flow signature does not replay on a plan body), `TestSec_SI27_TokenContractSignaturesDoNotReplayAcrossSpecs` (same keys signing both specs; lease sig on token body and token sig on lease body fail; disjoint specs pinned) |
| SI-28 | Flow token contract routes sit behind the full signature + idempotency stack; token contract rows are kind-pinned (flow/plan) so lease rows are invisible and vice versa | `si28_tokenflow_test.go`: `TestSec_SI28_TokenFlowRoutesSecurityStack` (`POST /v1/token-contracts` + `/{id}/sign`: unsigned → 401, signed without `Idempotency-Key` → 400, exact replay byte-identical without re-execution, key reuse on different path/body → 409; `GET /{id}` signed-only), `TestSec_SI28_TokenFlowSpecSecurity` (all three operations non-public, inherit bearerAuth + agentSignature, writes declare the required `Idempotency-Key` header), `TestSec_SI28_TokenFlowKindPinning` (static SQL guard: `kind IN ('flow','plan')` in both GETs + the UPDATE guard, insert is kind 'flow' with NULL lease_id, all-NULL re-sign guard) |
| SI-29 | Pool key routes (create/list/revoke) sit behind the full signature + idempotency stack; the create route is show-once (plaintext redacted from persisted idempotency responses); pool key queries are scope-pinned (`scope_kind IN ('flow','plan')` + `contract_id`) so lease keys are invisible and vice versa; revoking a pool key cascade-revokes its non-revoked, unexpired token sessions in the same transaction | `si29_poolkeys_test.go`: `TestSec_SI29_PoolKeyRoutesSecurityStack` (`POST /v1/token-contracts/{id}/keys` + `DELETE /{id}/keys/{key_id}`: unsigned → 401, signed without `Idempotency-Key` → 400, exact replay without re-execution, key reuse on different path/body → 409; `GET /{id}/keys` signed-only, no key required), `TestSec_SI29_PoolKeySpecSecurity` (all three operations non-public, inherit bearerAuth + agentSignature, writes declare the required `Idempotency-Key` header), `TestSec_SI29_PoolKeyShowOnceRedaction` (live auth + idempotency middleware: first response shows the plaintext once, replay and the persisted record carry only `[REDACTED]`, handler runs once; `endpointkeys.RedactResponse` covers the pool create path, leaves the list path and the lease create path unchanged; `cmd/api/server.go` must keep wiring the hook), `TestSec_SI29_PoolKeyScopePinning` (static SQL guard: insert is scope 'flow' with explicit NULL lease_id, `scope_kind IN ('flow','plan')` in all five pool key queries, hash lookup requires not-revoked + not-expired + signed flow/plan contract, session cascade only `revoked_at IS NULL AND expires_at > now`, lease endpoint key queries stay lease-scoped with no `contract_id`) |
| SI-30 | `POST /v1/token/sessions` sits behind the full signature + idempotency stack and is not public; the `qls_` session key is shown once (DB stores SHA-256 hash + last4 only, node desired state carries hashes only, persisted idempotency responses redact `session_key`); session creation is serialized with pool key revocation — the session transaction re-verifies the contract and the pool key row under `FOR UPDATE` locks (contracts before endpoint_keys, the revocation path's lock order) so no new session resolves once the key is revoked/expired (DESIGN §3.5) | `si30_token_sessions_test.go`: `TestSec_SI30_TokenSessionRouteSecurityStack` (unsigned → 401, signed without `Idempotency-Key` → 400, exact replay without re-execution, key reuse on a different body → 409), `TestSec_SI30_TokenSessionSpecSecurity` (operation non-public, inherits bearerAuth + agentSignature, declares the required `Idempotency-Key` header, 201 is `TokenSessionResponse`, 503 declared for `NO_CAPACITY`), `TestSec_SI30_TokenSessionShowOnceRedaction` (live auth + idempotency middleware with the production composition: first response shows the plaintext once, replay and the persisted record carry only `[REDACTED]` and no `qls_` material, handler runs once; `tokenflow.RedactSessionResponse` redacts only the session path; `cmd/api/server.go` must keep wiring both `endpointkeys.RedactResponse` and `tokenflow.RedactSessionResponse`), `TestSec_SI30_TokenSessionSQLPinning` (static SQL guard: `InsertTokenSession` columns are hash + last4 only with no plaintext column, `LockTokenContractForSession`/`LockPoolKeyForSession` take the contracts and endpoint_keys rows `FOR UPDATE` in the revocation path's lock order with the key lock pinned to pool scope + contract binding + not-revoked + not-expired, `ListActiveTokenSessionsForDeployment` selects the hash exclusively and never `last4`); CI integration `session_int_test.go`: `TestInt_TokenSessionRevocationRace` (revoke racing session creation: every created row cascade-revoked or the creation rejected under lock — never a live session for a revoked key), `TestInt_TokenSessionConcurrentUniqueHashes` (concurrent creation: one row per creation, unique ids/hashes, one created event each) |
| SI-31 | Flow contract usage billing (B1-08): a pool usage batch is charged only after the stored signed contract is fully re-verified (JCS body hash in constant time + lessee signature against the agent's stored pubkey + lessor signature against the platform key, reconstructed per the `tokenflow.Get` pattern; missing platform signer fails closed); no hold is opened, the ingest transaction locks the wallet before the contract and agent (wallet-first prefix, like the lease paths) and charges `min(priced, monthly headroom, available balance)` so the wallet never goes negative; the monthly spend cap is the UNION of lease charges and flow contract charges (`rental_hour` + `usage` only — credits/refunds never consume cap headroom, AUDIT-M2; region + currency filtered per branch); flow charges are ledger appends (`billing.usage`, ref = contract) and exactly-one-owner charge rows; report reads of flow charges/tokens are wallet-scoped through `contracts.wallet_id` | `si31_flow_billing_test.go`: `TestSec_SI31_FlowCapUnionSQL` (static guard: `GetCapsMonthlyCharges` joins `leases` and `contracts` branches, each with `kind IN ('rental_hour', 'usage')` + `region_id` + `currency` filters; no credit/refund kind present), `TestSec_SI31_FlowIngestLockOrderAndNoHold` (`GetWalletByIDForUpdate` before `GetTokenContractForUpdate` before the agent lock; `flowChargeSplit` + `ChargeWalletBalance` + `MarkUsageBatchIngested` present; no `Reserve`/`InsertHold` in the flow branch), `TestSec_SI31_FlowContractVerification` (constant-time hash comparison, both `tokencontract.VerifyLessee` and `VerifyLessor` called, the nil-signer check precedes lessor verification, the unsigned-row rejection precedes both), `TestSec_SI31_FlowLedgerAppendOnly` (`ledger.Append` with kind `billing.usage` ref'd to the contract; charge row kind `usage` carrying `contract_id`; no `UPDATE`/`DELETE` on `ledger_entries` anywhere in the billing package; `InsertCharge` keeps the nullable `contract_id` for the 0022 owner XOR), `TestSec_SI31_FlowDispatchAndSessionScope` (`ListPendingUsageBatches` selects `contract_id, session_id` with no lease-only filter; `ingestUsageBatch` dispatches contract batches to the flow branch; `GetTokenSessionByContractAndID` scoped to `contract_id` + `id`), `TestSec_SI31_FlowReportWalletScoping` (all three flow report queries join `contracts` and filter `ct.wallet_id` + currency), `TestSec_SI31_WorkerPlatformSignerWiring` (`cmd/worker` reads `PLATFORM_SIGNING_KEY_FILE`, builds `contract.NewFileSigner`, passes it into `billing.Config.PlatformSigner`); CI integration `flow_usage_int_test.go`: `TestInt_FlowUsageIngestChargesExactWithoutHold` (exact-decimal charge, zero holds, charge/ledger/audit shapes, idempotent replay), `TestInt_FlowUsageMonthlyCapSharedWithLease` (both directions of the shared cap + `caps.Check` over-cap + event dedupe + lease throttle), `TestInt_FlowUsageInsufficientWalletAbsorbs` (wallet floored at zero, no debt), `TestInt_FlowUsageFailsClosedWithoutMoney` (unsigned / tampered / wrong-price-ref / nil-signer: no money movement, batch stays pending), `TestInt_FlowUsageSessionValidation` (foreign session fails closed; valid/revoked/expired sessions still billed) |
| SI-32 | Plan money invariants (B2): the purchase is atomic — wallet debit + `plan_purchase` charge + `plan_quotas` row + ledger `billing.plan_purchase` + signatures in ONE sign tx under the contract→wallet locks (no hold anywhere on the plan path; concurrent sign one winner, no double purchase); pool key create/rotation for a signed plan is serviceability-gated in the create tx (plan_quotas row lock; same predicate as session admission — `refunded_at` NULL and `valid_until` strictly > now) so an expired/refunded plan accepts no new keys (409 `INVALID_STATE_TRANSITION`), while list/revoke skip the gate so cleanup and the B2-06 settle stay unblocked; quota drawdown, overflow charge and ledger are in the SAME ingest tx under the contract→plan_quotas→wallet→agent lock order, and **tokens within the quota are never charged** (no double charge); overflow is exact-decimal and bounded (`charged = min(priced, monthly headroom, wallet available)`) so the wallet never goes negative and the absorbed residual is bounded (≤ 60 s metering rule); the monthly cap counts `plan_purchase` + plan overflow `usage` and excludes `credit`/`refund`; hard_stop never silently overruns — `throttled` only at zero remaining, 429 `CAP_REACHED` fail-closed before upstream/metering, flag sticky until settlement; expiry refund is the exact pro-rata once per plan (idempotent worker, `refunded_at` guard, 0 when fully used, capped ≤ price, pool keys/sessions revoked in the same tx; the worker settles EVERY overdue plan — no 24 h lower bound, the one-shot guard makes a long-overdue settlement safe); guarantee credits are PK-deduped per (contract, window), exact-decimal, wallet + `credit` charge + ledger `plan.guarantee_credit` + event in one locked tx, require ≥ 100k tokens_out in the window, and never count against caps | `si32_plans_test.go`: static pins (sign tx: `ChargeWalletBalance` + `InsertCharge` kind `plan_purchase` + `InsertPlanQuotas` + `ledger.Append('billing.plan_purchase')` + signature update present in one tx, no `Reserve`/`InsertHold` on the plan path; ingest lock order contract→plan_quotas→wallet→agent with the quota remaining update in the same tx as the charge; no charge row on the no-overflow branch; hard_stop sets `throttled` only at zero remaining; `GetCapsMonthlyCharges` includes the `plan_purchase` kind and excludes `credit`/`refund`; `CreatePoolKey` plan branch: `GetPlanQuotasForUpdate` in the create tx + predicate `refunded_at IS NOT NULL OR valid_until <= now` → `ErrPoolContractNotServiceable` (signed plan with no row → `ErrPoolContractInvalid`), placed after the signed check and before the key insert, and `ListPoolKeys`/`RevokePoolKey` must NOT contain the gate) + CI integration (`internal/billing/plan_int_test.go`): purchase (exact debit, caps edges, over-cap/insufficient → zero writes, concurrent sign one winner, no double purchase), drawdown (no-overflow no-charge, overflow exact + absorbed, hard_stop throttle + gateway 429 with no usage batch, idempotent batch replay), expiry refund (partial/full/zero exact, idempotent rerun, key/session revocation, refund excluded from caps), guarantee credit (exact math/p95/tiers, below-threshold no credit, PK dedupe rerun no double, wallet/ledger/event shapes) |
| SI-33 | Plan expiry pro-rata refund (B2-06): the worker scan (`valid_until <= now AND refunded_at IS NULL`) is a lock-free SELECT on the pool — a scan lock is never held into a settlement tx, and each settlement re-checks the predicate (settled? expired?) under the plan_quotas row lock; the per-plan settle tx takes the contract-first prefix contract → plan_quotas → wallet → agent and revokes the plan's pool keys + live sessions only AFTER the wallet lock (endpoint_keys → token_sessions last), so no lock cycle with the ingest, session or pool-key paths; the signed contract is re-verified with the shared `verifyStoredPlanContract` (JCS hash constant-time, both signatures, platform signer fail-closed) and the stored `plan_quotas.price` cross-checked against the signed price, the plan currency matched to the wallet currency, and the quota totals matched to the signed quota with remaining ≤ total (all drift fails closed — SI-33(10) pins the three guards before the claim) BEFORE the one-shot guarded claim (`UPDATE plan_quotas ... WHERE refunded_at IS NULL`, rows != 1 → `ErrPlanAlreadySettled`, roll back, no money movement) — a tampered or drifted plan is left unsettled, never refunded; on the INGEST side a batch for an already-settled plan (`quota.RefundedAt` set, read under the plan_quotas row lock) is **absorbed as prepaid tail usage — no quota drawdown and no charge for EITHER overflow policy** (the `UpdatePlanQuotasDrawdown` guard `AND refunded_at IS NULL` is the DB-level backstop; SI-32 pins the fragment), so a ≤ 60 s metering-tail batch landing after the settle tick can never double-refund, grant free in-quota tokens, or charge overflow on already-refunded quota (a batch ingested BEFORE the settle instead draws down and lowers the refund); the absorbed-tail branch COMMITS ITS OWN TRANSACTION before returning — its early return predates the main path's commit, and the caller's deferred rollback would otherwise discard the batch mark, leaving the batch pending forever (SI-32 pins mark → commit → return, and a nil-signer ingest of a settled plan's late batch fails closed at verification and leaves the batch pending for a later healthy tick); `refund = price × remaining_weighted / total_weighted` in exact decimal (shared `RoundToMinorUnits` half-away-from-zero helper + exact `math/big` rational division — float-free, SI-1; 0 when nothing remains, capped at the signed price, zero total weighted quota fails closed); money writes (wallet credit + `charges` kind `refund` contract-owned NULL-lease with window = plan lifetime purchased_at→valid_until + ledger `billing.plan_refund` ref'd to the contract + audit with ledger_seq) only when refund > 0, but the plan is ALWAYS settled (`refunded_at`/`refund_amount`, `throttled = false`) and the plan's pool keys + non-revoked/unexpired sessions revoked in the same tx (`endpoint.key_revoked` + `token_session.revoked` reason `plan_expired`, each audited), with `plan.expired` + `plan.refunded` + audit for EVERY settlement including a zero refund (DESIGN §6.3); refunds never count against the monthly cap (the cap union stays `rental_hour`/`usage`/`plan_purchase` — AUDIT-M2); worker job `plan.expire` on `PLAN_EXPIRE_INTERVAL` (default 5 min) under advisory lock `worker:plan.expire`; a per-plan failure reports an error without blocking the healthy plans | `si33_plan_expiry_test.go`: `TestSec_SI33_ExpiryScanLockFree` (plain-SELECT pins, no FOR UPDATE/FOR SHARE/SKIP LOCKED; scan on the pool with the per-plan tx separate, no `Begin` around the scan), `TestSec_SI33_SettleLockOrderAndVerification` (lock call order contract < plan_quotas < wallet < agent; under-lock `quota.RefundedAt.Valid`/`validUntil.After(now)` re-checks → `ErrPlanAlreadySettled`/`ErrPlanNotExpired`; `verifyStoredPlanContract` before `SettlePlanQuotas`; `storedPrice.Cmp(c.Plan.Price)`; usage-price-ref region/model/currency cross-checks; no `Reserve`/`InsertHold`), `TestSec_SI33_SettleGuardedOneShot` (SQL guard `refunded_at IS NULL` + `refund_amount` via `::text::numeric` + no float; Go fail-closed `setRows != 1`; `RunPlanExpiry` skips `ErrPlanAlreadySettled`), `TestSec_SI33_RefundMathExactDecimal` (`plan_math.go` float-free; `RoundToMinorUnits` via `Currency().Decimals()` + `Round`; `PlanRefund` zero-total/zero-remaining short-circuits + price cap; `roundRatDivision` big.Rat-based, no `DivRound`/`decimal.Div`), `TestSec_SI33_MoneyWritesOnlyWhenPositive` (constants pinned; `if refund.IsPositive() {` gate; `CreditWalletBalance` + charge kind/owner + ledger kind/ref + audit ledger_seq; charge window = plan lifetime; ledger body json tags; no UPDATE/DELETE on `ledger_entries`), `TestSec_SI33_AlwaysSettlesAndRevokes` (settle order claim < keys < sessions < plan.expired < plan.refunded; revoke SQL scope + not-revoked + unexpired-session pins; event reason `plan_expired`; both plan events inserted, reported and audited), `TestSec_SI33_RefundExcludedFromCaps` (`GetCapsMonthlyCharges` keeps exactly the 2 consumption kind filters), `TestSec_SI33_WorkerWiring` (`PLAN_EXPIRE_INTERVAL` default 5 min, advisory lock `worker:plan.expire`, tick under the lock, registered in `runLoop`) + CI integration (`internal/billing/plan_expiry_int_test.go`): `TestInt_PlanExpiryRefundsUnusedQuota` (exact 16.00 partial refund: charge/ledger/region-verify/event/revocation shapes, idempotent rerun, foreign flow contract untouched), `TestInt_PlanExpiryFullyUsedRefundsZero` (zero refund: no money rows, still settled, both events), `TestInt_PlanExpiryConcurrentWorkersOneRefund` (3 racing ticks → exactly one refund), `TestInt_PlanExpiryUnexpiredUntouched`, `TestInt_PlanExpiryRefundExcludedFromCaps` (a 20.00 batch charges exactly the pre-refund 11.00 headroom, 9.00 absorbed), `TestInt_PlanExpiryFailsClosedOnTamperedContract` (tampered plan left unsettled with error; healthy plan in the same tick settles 10.00) |
| SI-34 | Plan throughput-guarantee credits (B2-07): the candidate scan (`valid_until > now AND refunded_at IS NULL` with BOTH guarantee floors set) is a lock-free SELECT on the pool — no scan lock is ever held into a per-window credit tx, and each credit tx re-checks the active-plan predicate under its own row locks (a plan settled/expired since the scan is an idempotent skip); the window sample aggregation reads only INGESTED rows of the contract (`ingested_at IS NOT NULL`) inside the evaluation range — settled usage only, so an uncredited rerun is stable and a stuck pending batch can neither create nor suppress a credit (DECISIONS B2-07); a window credits at most once: the `plan_guarantee_credits` PK `(contract_id, window_start, window_end)` with `ON CONFLICT (… ) DO NOTHING` is BOTH the idempotency and the concurrency detector — a rerun or a racing worker gets 0 rows and rolls back with no money movement; the per-window credit tx takes the contract-first prefix contract → plan_quotas → wallet → agent (DECISIONS B2-05), re-verifies the signed contract with the shared `verifyStoredPlanContract` (JCS hash constant-time, both signatures, platform signer fail-closed) and cross-checks the stored `plan_quotas` guarantee fields against the signed body (plan currency == wallet currency, stored price, window minutes, BOTH floors, `valid_until = purchased_at + valid_days·24h`) — any drift fails closed BEFORE any money movement, so a tampered floor can never earn a credit; the window metrics are then RE-DERIVED under the lock (late-ingested batches can only change the locked state), the ledger anchor `plan.guarantee_credit` (ref = contract) is appended BEFORE the claim insert (its seq is stored in the claim row and the charge row), and only when credit > 0 the wallet credit + `charges` kind `credit` (contract-owned, NULL lease, window = the guarantee window) are written — a breach tier that rounds to a zero-amount credit STILL writes the claim row + ledger anchor + event (the window is marked evaluated and never re-evaluated) but moves no money and opens no charge row (the plan_expiry zero-refund precedent); guarantee credits never count against the agent's monthly cap (the cap union stays `rental_hour`/`usage`/`plan_purchase` — AUDIT-M2, SI-32); all measurement/credit math is exact and float-free (SI-1): observed decode rate as a `big.Rat` (shortfall thresholds any/>0, ≥ 10 %, ≥ 20 % → 10/25/50 by rational comparison), ttft ratio STRICT > 1.1×/> 1.25× → 25/50 by exact cross-multiplication, p95 = nearest-rank `ceil(0.95·n)` on sorted exact decimals, two-stage rounding to currency minor units (window fee `price × window_minutes/(valid_days × 1440)` rounded FIRST, then the tier share rounded — DECISIONS B2-07); a window's rows aggregate only when fully contained in one aligned window (a straddling batch counts in neither), at most the most recent 24 h of completed aligned windows are caught up per tick (the PK claim, not the time bound, keeps long gaps safe), and the 100k tokens_out active-traffic gate is pinned; worker job `plan.guarantee` on `PLAN_GUARANTEE_INTERVAL` (default 5 min) under advisory lock `worker:plan.guarantee`; a per-plan/per-window failure reports an error without blocking the healthy plans; the gateway-side samples are server-measured (`duration_ms` = start → completion; `ttft_ms` = first SSE data event for streams, completion for non-streaming, clamped ≤ duration), node-submitted samples are fail-closed bounded (`≥ 0`, `≤ window length`, `ttft ≤ duration`; 0 = not measured → stored NULL), and `/v1/models` stays unmetered | `si34_guarantee_test.go`: `TestSec_SI34_GuaranteeCandidateScanLockFree` (plain-SELECT pins — no FOR UPDATE/FOR SHARE/NO KEY UPDATE/KEY SHARE; `valid_until > $1`, `refunded_at IS NULL`, both floors NOT NULL), `TestSec_SI34_GuaranteeSamplesIngestedOnly` (`ingested_at IS NOT NULL` + contract + range pins; no float casts at the boundary), `TestSec_SI34_GuaranteeCreditClaimOneShot` (`ON CONFLICT (contract_id, window_start, window_end) DO NOTHING`; no DO UPDATE), `TestSec_SI34_GuaranteeCreditLockOrderAndClaimOrder` (lock order contract < plan_quotas < wallet < agent; signed-body drift check < ledger anchor < claim insert; `credit.IsPositive()` guard before `CreditWalletBalance` after the claim; `ErrPlanGuaranteeCredited` losing-race skip), `TestSec_SI34_GuaranteeKindsPinned` (ledger/event kind `plan.guarantee_credit`, charge kind `credit`, the charge row uses the pinned kind), `TestSec_SI34_GuaranteeCreditsExcludedFromCaps` (`GetCapsMonthlyCharges` keeps `plan_purchase` and contains no `'credit'`), `TestSec_SI34_GuaranteeNoFloats` (no float64/float32 in `plan_guarantee.go`; `100_000` threshold, `big.Rat` + `p95NearestRank` present) + CI integration (`internal/billing/plan_guarantee_int_test.go`): `TestInt_PlanGuaranteeCreditsBreachedWindow` (40 tok/s vs 52 floor → tier 50, 0.02 credit of the 0.04 window fee on the 28.00/30-day plan: claim row + ledger anchor + credit charge + event, ledger region verify, idempotent rerun), `TestInt_PlanGuaranteeBelowThresholdAndHealthyNoCredit` (50k window below the 100k gate + 60 tok/s healthy window → nothing written), `TestInt_PlanGuaranteeZeroRoundingWritesAuditRowNoMoney` (tier 10 of 0.04 → 0.004 → 0.00: claim row + anchor + event, NO wallet movement, NO charge row, marked evaluated), `TestInt_PlanGuaranteeTwoWindowsExactShortfallTiers` (46.8 tok/s = exactly 10 % shortfall → tier 25 not 10; two windows → two credits), `TestInt_PlanGuaranteePendingBatchIgnored` (pending batch invisible; the same batch credits once after ingest), `TestInt_PlanGuaranteeExpiredPlanNotCredited` (expired plan is not a candidate), `TestInt_PlanGuaranteeConcurrentWorkersOneCredit` (4 racing ticks → exactly one credit/charge/anchor/event), `TestInt_PlanGuaranteeFloorDriftFailsClosed` (stored floor 60 vs signed 52 → error, no row, no money), `TestInt_PlanGuaranteeDownwardFloorDriftFailsClosed` (B2-08: stored floor 40 vs signed 52 — the pre-filter would see a healthy window and silently suppress the owed tier-10 credit; the scan cross-check reports the drift, no row, no money) — plus (B2-08) the lock-free scan cross-checks the stored `plan_quotas` guarantee fields (window minutes + both floors) against the verified signed body (plain SELECT + JCS hash recompute, NO row locks) BEFORE the sample pre-filter trusts them: a floor tampered DOWN must fail the plan closed at scan time instead of silently suppressing credits, and a metering row that violates the invariants (end before start, negative tokens_out/duration_ms) fails the window evaluation closed (never dropped — a dropped row can change the tier) |

| SI-35 | Lessor onboarding, profiles and node ownership (B3-03): **agent credentials can never approve onboarding** — the approve route requires a single-use `qht_` human token (A1-04 ceremony) bound to the exact `lessor_onboarding` confirmation AND its wallet owner, and the handler's 403 `HUMAN_APPROVAL_REQUIRED` gate precedes the service/store call (SI-3 style); the onboarding confirmation subject is server-built and hash-pinned (exactly six server fields — the agent-supplied display name/hardware summary are never part of the subject and are never rendered on the approval page, hard rule 8); the approval transaction re-verifies the subject hash constant-time under the confirmation row lock and grants the lessor role + activates the pending profile + consumes the token and confirmation in ONE DB transaction (wrong-user token → invalid; used/expired token, expired confirmation, frozen agent → typed errors; double-approve → `INVALID_STATE_TRANSITION`); **every lessor read is no-oracle** — unknown application id, wrong-kind confirmation, tampered subject, wrong acting agent, non-lessor public/my/revenue/nodes reads and every rejected node claim (non-lessor claimant, unknown node, owned, disabled, retiring, region-mismatched, missing/wrong/expired/used claim code — `TestInt_LessorNodeClaimNeedsNodeCode`) all map to the same 404 (three distinct sentinels, one handler mapping), the only typed exception being the catalog-eligibility gap (class not offered in the node's region → 409 `NO_CAPACITY`, reported only after the claim code matched); the public profile output carries `display_name`/`hardware_summary` in `Note{Untrusted: true}` (hard rule 7); `GET /v1/lessors/{id}` is the ONLY public lessor route (explicit empty OpenAPI security + closed-set path matcher, fails closed) and all other lessor routes inherit the global bearerAuth+agentSignature with `Idempotency-Key` declared on all four writes; private owner reads (my profile/revenue/nodes) set `Cache-Control: no-store`; the owner revenue read is ledger-sourced in exact decimal strings (never floats, `::text` casts) by region-local month (region timezone for the month boundary, hard rule 10) and the `lessor_accounts` balance may be negative (tracked owner liability, B3-01 ruling 3) | `si35_lessor_test.go`: `TestSec_SI35_LessorRouteSecurityPinned` (global security = bearerAuth+agentSignature; the seven protected lessor operations must not carry an explicit empty security; `GET /v1/lessors/{id}` carries an explicit empty security list and defines GET only), `TestSec_SI35_ApproveOnboardingRequiresHumanToken` (handler source pin: `humanApprovalRequired(` before `s.lessors.ApproveOnboarding(`; exactly four lessor write handlers re-check `Idempotency-Key`; the service rejects a blank token before the store — a stub store must never be called), `TestSec_SI35_NoOracleReads` (`mapLessorError` pins all three no-oracle sentinels to `http.StatusNotFound`; the sentinels are distinct errors; service-level public profile/revenue reads fail with the no-oracle sentinels), `TestSec_SI35_UntrustedMarkingAndServerBuiltSubject` (the public handler has no `PrincipalFromContext`; `lessorProfileToAPI` marks both agent-supplied fields `api.Note{Untrusted: true, ...}`; the three private reads set `Cache-Control: no-store`; `BuildOnboardingSubject` emits exactly the six server keys) + CI integration `internal/lessor/lessor_int_test.go`: `TestInt_LessorOnboardingApplyApproveFlow` (Apply → pending profile + `lessor_onboarding` confirmation with the server-built JCS subject and its pinned SHA-256 hash, NO role row yet, `lessor.proposed` event; second Apply → `ErrAlreadyLessor`; approve before the passkey ceremony → `ErrHumanApprovalRequired`; wrong-user and unknown tokens → `ErrHumanTokenInvalid`; the wallet owner's token → active profile + `user_roles` row granted_by the owner + token `used_at` + confirmation `consumed` + `lessor.onboarded` event/audit with the wallet untouched; re-approve → `ErrOnboardingNotPending`; the derived profile without nodes = recipes [] / price nil / no TOU ref), `TestInt_LessorOnboardingNegativeBranches` (unknown application id, wrong-kind confirmation, tampered subject hash, wrong acting agent → the same `ErrOnboardingNotFound`; past-deadline confirmation → `ErrOnboardingExpired`; expired human token → `ErrHumanTokenExpired`; frozen agent → `ErrAgentNotActive`; none of the failed approvals granted the role), `TestInt_LessorProfileUpdateAndPublicRead` (full-PUT update of trimmed fields with the server-owned status, `lessor.profile.updated` event, empty-summary clears; non-lessor/unknown public + my + revenue + nodes + update reads all `ErrProfileNotFound`), `TestInt_LessorNodeClaimAndList` (non-lessor claim and owned/disabled/retiring/cross-region/unknown nodes → the same `ErrNodeNotFound` no-oracle; a class not offered in the region → `ErrNodeNotCommunityEligible`; a successful claim = guarded one-winner `owner_id` + `trust=community` + `lessor.node_assigned` event/audit; re-claim → 404; the list is owner-scoped; the derived profile then shows the claimed class's recipes + the platform list price (decision C) with no TOU ref for cn-gd), `TestInt_LessorOwnerRevenueRead` (non-lessor → `ErrProfileNotFound`; exact decimal strings including the negative owner liability `-5.123456`; ledger `owner_amount` sums by REGION-LOCAL month — a 2026-11-30T16:30Z accrual lands in the Asia/Shanghai December bucket, not the UTC November bucket) |
| SI-36 | Sale calendar, self-use drain and admission (B3-04): **calendar access is no-oracle and every calendar refusal is 409 `NO_CAPACITY` (Q2)** — declare/cancel/list are owner-only, and the owner AND region predicates are re-checked against the node/window row locked inside the write transaction (cross-owner declare/cancel, region mismatch and unknown node all map to the same 404 family as unknown nodes — no oracle); the ad-hoc overlap and minimum-lead re-checks are authoritative inside the declare transaction (409 `NO_CAPACITY`), and only a `declared` window outside its lead boundary cancels (locked → 409 `NO_CAPACITY` — no silent change under a renter's feet; zero lead never locks); **every calendar rejection on the lease and session paths — and a renewal whose renewal period collides — is a 409 `NO_CAPACITY`**: the renewal block is a HARD 409 (a human approval cannot make the calendar sellable, so it NEVER takes the `pending_confirmation` path); in the renewal JOB a block is a DENIAL — the evaluator moves the lease `active → expiring` (server-owned trigger `renewal_off_or_denied`, result reason `RENEWAL_CALENDAR_BLOCKED`) with no confirmation and no hold, and the grace timer terminates it at `period_end + GracePeriod` (an expire decision is never calendar-gated — a self-use window must not block the expiry of a lease that is not being extended; B3-04 fix round 1: the pre-fix unconditional gate + skippable error left the lease active past `period_end` forever); **admission is fail-closed in the fixed §6.15 order** — missing/disabled/retiring → `no_capacity` (disabled wins over the platform short-circuit), a platform node (owner NULL) short-circuits to `allowed` AFTER the health checks, a declared/active self_use overlap → `self_use`, a draining/drained overlap → `drain` (only self_use windows walk the drain lifecycle — a declared/active window outranks its own drain state), a window starting within its `min_lead_hours` → `lead`, and the request must fit a DECLARED sellable window (weekly wall-clock coverage expanded in the node region's IANA zone — DST-safe — or a sold ad-hoc interval; cancelled windows never cover) → otherwise `no_capacity` (an owned node with no calendar is NOT sellable; an unknown region zone fails closed); a store failure surfaces the error with a `no_capacity` outcome (never `allowed`); **the drain never cuts in-flight and is not an existence oracle** — the gateway reads the drain flag ONCE per request AFTER authorization: every valid key (lease + pool session) is refused 503 `NODE_DRAINING` before slot/upstream/metering (a refused request emits no usage batch), invalid keys keep the generic 401, and an in-flight request that passed the gate before the flag flip finishes and is metered; `POST /node/v1/drain-complete` is strict — identity comes only from the verified mTLS client certificate, the body carries NO fields (any field → 400 BEFORE the backend; the window is resolved server-side from the node's active drain), and a late/duplicate report is the idempotent `no_active_drain` ack, never an error; the drain transitions (declared→draining at `starts_at − drain_lead`, →active at `starts_at`, →cancelled at `ends_at`) are guarded one-winner updates with platform-scoped events + owner audit, and reruns are idempotent no-ops | `si36_calendar_test.go`: `TestSec_SI36_CalendarRoutesProtected` (the three calendar routes inherit the global bearerAuth+agentSignature — no explicit empty security; the writes declare the required `Idempotency-Key` header parameter; declare documents 201, cancel 200; the `LessorCalendarWindow` kind enum is exactly [weekly, self_use, sold] and the status enum exactly [declared, draining, drained, active, cancelled]), `TestSec_SI36_CalendarNoOracleAndMapping` (`mapLessorError`: `ErrCalendarWindowNotFound` sits in the SAME `http.StatusNotFound` case as `ErrNodeNotFound`; `ErrCalendarOverlap`/`ErrCalendarLead`/`ErrCalendarLocked` each map to `CodeNoCapacity` + `http.StatusConflict`; service fast path — an empty window id is the no-oracle sentinel and invalid input is rejected before the store (a stub store must never be called); `Store.DeclareCalendarWindow` re-checks the locked node row's owner AND `node.RegionID != params.ProfileRegion` → `ErrNodeNotFound` (hard rule 10), `Store.CancelCalendarWindow` re-checks `row.OwnerID != params.OwnerID` → `ErrCalendarWindowNotFound`), `TestSec_SI36_AdmissionFailsClosedAndOrdered` (the predicate order self_use > drain > lead > no_capacity; the platform short-circuit comes after the health checks; disabled/retiring/missing node/unknown region zone → `no_capacity`; an owned node without a calendar is unsellable; the service store-error surfaces with a `no_capacity` outcome (fail closed); source pins: `cmd/api/lease.go` maps `lease.ErrRenewalCalendarBlocked` to `CodeNoCapacity` + `http.StatusConflict` in one case (the hard 409 — never `pending_confirmation`); `isSkippableLeaseJobError` must NOT include it (B3-04 fix round 1: the block is a denial the evaluator resolves via `calendarDeniedExpiring`, so if the error ever escaped, the job fails loudly instead of leaving the lease active past `period_end`), `calendarDeniedExpiring` must exist, and the §6.15 gate must run only in the renewing branches of `applyRenewalDecision` — the expire branch never calls it), `TestSec_SI36_DrainRefusesWithoutMetering` (live gateway: pre-drain 200 + one upstream call + one usage batch; `SetDraining(true)` → 503 `NODE_DRAINING` for the valid key with NO upstream call and NO new batch; an invalid key keeps the 401 (the drain is not an existence oracle); `SetDraining(false)` resumes 200 + metering; source pin: the gate reads `g.draining` after `g.authorize(` and answers `CodeNodeDraining` in the same handler pass — the drain never cuts in-flight work), `TestSec_SI36_DrainCompleteStrictBody` (no verified cert → 401 with no backend call; a no-body and `{}` request → 200 with the certificate's node identity and the `no_active_drain` ack; any body field — `window_id`, `node_id`, garbage — → 400 BEFORE the backend is reached: the node can never steer the report to another node or window), `TestSec_SI36_PickupLoopBoundedAndUndeclaredSelfUseSound` (B3-04 fix round 1, SI-36(e): the heartbeat lease-pickup skip loop is bounded by `maxCalendarSkipLeases` with the deterministic growing exclusion set and its §6.15 admission gate runs only for owned nodes (platform nodes keep today's behaviour); undeclared-self-use records are owner-gated (platform nodes never record), deduped Has-before-Insert (a replayed batch never double-counts) and fail OPEN on an unknown region zone — an uncheckable calendar never mints a false violation); `internal/lessor/calendar_test.go` unit pins (fast-path field validation incl. 1 h alignment, midnight-crossing + seconds rejection (B3-04 fix round 1) + default/override lead; the driver's un-normalized `HH24:MI:SS` form rejected by the predicate — zero occurrences, fail closed, since `normalizeWallClock` in internal/db strips the seconds BEFORE the predicate sees the string, pinned there by `internal/db/lessor_test.go` `TestNormalizeWallClockDriverForm` + `TestCalendarWindowsFromNodeRowsDriverWallClockForm` (incl. the admission step-5 outcome through `EvaluateAdmission`) (B3-04 fix round 2); the full admission outcome order; the DST-safe weekly expansion across the America/New_York fall-back; the lead-boundary `Locked` semantics; the `UsageCovered` undeclared-self-use predicate; one `RunCalendarDrain` tick — guarded transitions counted once, configured drain lead propagated, no-op reruns, scan-error propagation; service fast paths with a never-called stub store) + CI integration `internal/lessor/lessor_int_test.go`: `TestInt_CalendarLifecycle` (owner/region no-oracle writes, the authoritative overlap + lead re-checks, the lead-boundary cancel lock + zero-lead never locks, the full drain lifecycle declared→draining→drained→active→cancelled with its platform events + owner audit and idempotent reruns, the §6.15 admission outcomes against the stored windows, the control-channel drain-complete transition + duplicate/late no-op acks) + `internal/lease/renewal_int_test.go` `TestInt_CalendarBlockedRenewalExpiringAndGraceTerminates` (B3-04 fix round 1: expire + blocking calendar → expiring/`RENEWAL_OFF` + grace termination; blocked renew_auto and blocked needs_confirmation → expiring/`RENEWAL_CALENDAR_BLOCKED` with zero confirmations and the hold settling only at grace; explicit Renew after a late self_use declaration → `ErrRenewalCalendarBlocked` with the confirmation surviving `approved`, retry after cancel → `renewed`; the fixture's owned node is sellable via a `sold` window covering the new period — an owned node with no window is denied at admission step 5, and the later `self_use` outranks it (fix round 2)) + `internal/nodes/usage_int_test.go` `TestInt_UndeclaredSelfUseViolationDedupeAndFailOpen` (uncovered owned-node batch → one deduped violation + one event + no drain; replay → still one (the replay response is `Accepted:false`/`Duplicate:true` — the record runs only for a new row); declared-window batch → none; use after the covering window is CANCELLED → one more (no tenant-use exemption, fix round 2); platform node → none; unknown region zone → fail-open, batch accepted, no false violation) + `internal/nodes/nodes_int_test.go` `TestInt_HeartbeatCalendarSkipLoopPicksAdmittedAndStaysBounded` (blocked signed lease stays signed + skipped, the next admitted lease is picked up; a 65-blocked flood → the bounded tick terminates with no assignment and all 65 still signed) |

| SI-37 | Short-slot whole-node rentals on the lessor calendar (B3-05): **the error taxonomy splits at the boundary** — below the configured minimum (`LEASE_MIN_SLOT_HOURS`, default 4 h), not hour-aligned (UTC), not in the future, > 168 h, or both `period_days` and `period_hours` set is a 400 `INVALID_INPUT` at the service/handler boundary — the calendar is NEVER an oracle about request shape — while a slot that no owned node admits (no DECLARED sellable window covering the exact window, or self_use/drain/lead in §6.15 order, or the window occupied) is a HARD 409 `NO_CAPACITY` at Create AND Sign (never `pending_confirmation`, never a 500, nothing written; a Sign refusal leaves the draft for retry): the lock-free in-tx pre-check (`slotFits` over `ListOwnedSlotCandidateNodes` — region-scoped (hard rule 10), owned nodes only (platform = no calendar = not sellable), sellable statuses, retirement + pool-deployment exclusions) runs AFTER the agent/wallet locks and BEFORE `caps.Check` (Create) / the hold `Reserve` (Sign), so a no-capacity slot never reaches the confirmation/caps/hold machinery; **no double-booking** — the authoritative gate is the heartbeat pickup under the node row lock, which for an owned node's short slot SKIPS the candidate (deterministic; stays `signed`; B3-04 semantics, never a client error) when the window has partly elapsed OR `NodeHasOverlappingLease` matches (strict interval over the exact slot window; occupying states provisioning/active/expiring/terminating/suspended); and the lease timer RESOLVES the orphan: a signed slot whose window has started and which was never picked up is swept by `RunLeaseTimers` (the existing `lease.timers` job): `signed → failed` (reason `SCHEDULING_FAILED` + the allow-listed remediations) with the prepay hold released in FULL and NO charge (the lease never activated — the full amount goes back to the wallet balance) in ONE transaction, written once, idempotent by the state guard; slot-only (a late day-based pickup is still valid and is not swept); `Sign` itself refuses an already-started slot as 400 `INVALID_INPUT` (the boundary, not the calendar — before the `slotFits` pre-check, inside the `c.Term.PeriodHours > 0` guard; the draft survives); platform nodes and day-based leases keep the byte-identical pickup path; **money** — the hold is the pro-rated list rate (`pricing.SlotHold` = rate × H/24, half-away-from-zero in the SAME operation order as `billing.HourlyCharge` — dividing the ratio first loses a cent at numeric(20,6); the B3-05 precision fix), caps stay in the SAME transaction (hard rule 2), cancel/period-close bill through the existing hourly charges + min-billable-hour (no new billing code); **renewal** extends by the SAME H (not the policy days) under the B3-04 decision gate verbatim, with the §6.15 calendar check on the new window (collision = HARD 409 `NO_CAPACITY` for explicit `Renew`; auto-renewal block → `expiring`/`RENEWAL_CALENDAR_BLOCKED`), and the current period's hold stays open until its own period end settles (holds settle at period end, not at renewal — DESIGN §4.3); **contract `lease-contract/1.3`** adds exactly ONE signed term (`term.period_hours`, `omitempty`, 0 = day-based); ONLY 1.3 may carry `period_hours > 0` — stored 1.1/1.2 bodies stay byte-identical and verify unchanged (triple acceptance; SI-12's tamper pins extended to 1.3); the 1.3 validator enforces the hour-aligned UTC start and `period_days = ceil(hours/24)`; **wire (A0 freeze)** — additive only: `CreateLeaseRequest`/`QuoteLeaseRequest` gain optional `start` (RFC3339 UTC hour-aligned) + `period_hours` (≥ 1) and `period_days` drops out of `required` (request relaxation only); `LeaseQuote`/`LeaseSummary`/`LeaseDetailResponse` gain optional `period_hours` (0 = day-based) and KEEP `period_days` required (slot rows store `ceil ≥ 1`); migration 0026 `leases.period_hours int NULL CHECK (NULL or >= 1)`, guarded down; REST only — the MCP + butler stay day-based | `si37_shortslot_test.go`: `TestSec_SI37_SlotAdmissionHard409` (`ErrSlotNoCapacity` sentinel; Create/Sign pre-check position pins — `in.PeriodHours > 0` / `c.Term.PeriodHours > 0` guards, before `caps.Check(` / `billing.Reserve(`; `writeLeaseError` maps the sentinel to 409 `NO_CAPACITY` in one case; the 400 boundary messages present), `TestSec_SI37_PickupOverlapGate` (the gate lives in the owned branch only and inspects `leaseRow.PeriodHours`: `!now.Before(periodStart)` + `NodeHasOverlappingLease` + skip via the exclusion set), `TestSec_SI37_PrecheckAndOverlapSQL` (`ListOwnedSlotCandidateNodes` — `n.region_id = sqlc.arg(region_id)`, `n.owner_id IS NOT NULL`, sellable-status set, retirement + `pool_deployments` exclusions; `NodeHasOverlappingLease` — occupying-state set + strict `period_start < window_end AND period_end > window_start`), `TestSec_SI37_SpecVersionTripleAcceptance` (`SpecVersion` = 1.3; the 1.1 AND 1.2 cases reject `term.period_hours`; the 1.3 window validation (hour-aligned, ceil) present), `TestSec_SI37_OpenAPIAdditiveOnly` (requests: optional `start` + `period_hours` ≥ 1, `period_days` NOT required; responses: optional `period_hours`, `period_days` required), `TestSec_SI37_Migration0026` (nullable `period_hours int`, `CHECK (period_hours IS NULL OR period_hours >= 1)`, down drops the column), `TestSec_SI37_MinSlotBoundary` (`QuoteLease` 400s a below-minimum slot and a missing `start`; `main.go` reads `LEASE_MIN_SLOT_HOURS`), `TestSec_SI37_SignRefusesStartedSlot` (the sign-time slot guard: `c.Term.PeriodHours > 0` + `!now.Before(periodStart)` + `ErrInvalidInput` + the message, before `slotFits`), `TestSec_SI37_ExpiredSignedSlotSweep` (the resolution sweep: the query pins signed + slots-only `period_hours IS NOT NULL` + unassigned + `period_start <= now`; `RunLeaseTimers` lists + calls `failSignedExpiredSlot` = `SettleSchedulingFailInTx` + the `StateSigned` guard + `TriggerSchedulingFail` + the allow-listed reason/remediation; the billing `settleSchedulingFail` signed-only gate + `scheduling_failed` reason) + `si12_contract_test.go` (the SI-12 spec-acceptance pin extended to triple: new builds are 1.3 with the signed downtime term; stripped-term / cross-version / 1.1-or-1.2-with-period-hours tamper still rejected) + CI integration `internal/lease/shortslot_int_test.go` (six `TestInt_ShortSlot*`, CI-gated — no Docker locally: create→sign (11.50 pro-rated hold)→heartbeat pickup→active→cancel at the min-billable hour with the exact decimal wallet math; boundary rejects (< 4 h / not hour-aligned / not future) + calendar rejects (occupied / self_use / drain / lead) at create AND sign — incl. the sign-time subtest (a self_use window declared after create → Sign → `ErrSlotNoCapacity`, draft intact v0, nothing written) and the sign-time 400 (the slot window already started → `ErrInvalidInput`, draft intact); no double-booking — an overlapping second slot 409s and the heartbeat never assigns two leases to one window; the partly-elapsed window is skipped by pickup (stays signed) and then RESOLVED by the timer sweep (`TestInt_ShortSlotExpiredSignedSweepResolvesHold`: `RunLeaseTimers` → exactly one `signed → failed` v2 `lease.failed`, hold `released` 11.50/0.00, wallet restored 1000.00/0.00, zero `charges`, ledger/events/audit 3 rows each once, rerun no-op); renewal extends by EXACTLY the slot length (period_days stays `ceil(4/24) = 1`, new hold 11.50, old hold open — settled at period end, wallet 977.00/23.00) with the self_use-blocked explicit `Renew` → `ErrRenewalCalendarBlocked` (the confirmation survives `approved`; retry after cancel → `renewed`)) |
| SI-38 | Node retirement (B3-07): **the owner retires an owned node with notice, never sets the effective time, and cannot un-retire** — `POST /v1/lessors/nodes/{node_id}/retire` (signed owner auth + `Idempotency-Key`, **no request body**) writes the `node_retirements` row with `effective_at = now + NODE_RETIREMENT_NOTICE_DAYS` (default 30 d; env; emergency shortening is a separate audited admin action — B3-09): the store tx locks the node row and re-checks the owner + region predicates under the lock, so an unknown node, a cross-owner node, a platform node, a non-active-lessor caller, a region mismatch and an already-`retired` node all map to the SAME no-oracle 404 as unknown nodes (`ErrRetirementNotFound` shares the handler's 404 case with `ErrNodeNotFound` — existence and state are never revealed); an existing `notice`/`retiring` row is the typed 409 `INVALID_STATE_TRANSITION` (`ErrAlreadyRetiring`; the defensive PK race answers the same 409, never a 500); **no route in the spec cancels or reverses a retirement** — the owner cannot un-retire silently (B3-09 shipped only the emergency SHORTENING as the audited admin action; there is still no cancellation route — the absence is pinned in the spec walk); **admission closes during the notice** — the shared §6.15 admission predicate excludes a node with a `node_retirements` row in `notice`/`retiring` with `effective_at > now` (lease, session and plan admission all fail closed on it) AND the pool-deployment listing carries a `NOT EXISTS (node_retirements …)` exclusion (no admission via the pool either), while ACTIVE leases keep running through the notice (DESIGN §9.3 — 30 days to migrate, not a 0-day outage); **the effective-time fan-out is ONE idempotent transaction** (worker job `node.retire`, `NODE_RETIRE_INTERVAL` default 5 m, advisory lock `worker:node.retire`; lock-free scan `status IN ('notice','retiring') AND effective_at <= now`): under the `node_retirements` row lock — a missing row or an already-`retired` row commits a no-op, `notice` is claimed to `retiring` by a guarded one-winner UPDATE (a racing loser stands down; a crashed attempt lands at `retiring` and the next tick completes it), then under the node row lock, IN ORDER: (1) same-region migration offers for the node's ACTIVE leases — the A2-05 `lease.migration_offered` mechanism: `migration_offers` dedupe per (lease, node, `outage_started_at = effective_at`) via `ON CONFLICT DO NOTHING`, a version-guarded `active → active` transition, the replacement matched on the node's own region/class/trust/location (hard rule 10: same region by construction) and the offer does NOT load/verify the lease contract (a platform guarantee at the owner's withdrawal, reason `NODE_RETIREMENT`), with a ledger anchor appended in the same tx; (2) the node disabled via the guarded `SetNodeStatus` (the control channel rejects disabled nodes — the platform-side credential revocation); (3) the node's live pool deployment disabled (reuses `pool_deployment.failed` + audit, reason `NODE_RETIREMENT` — defense in depth: the trust gate already keeps owned nodes out of the pool); (4) the node's leases' endpoint keys cascade-revoked (non-revoked only — an idempotent rerun emits no double event; one `endpoint.key_revoked` + audit per key, reason `node_retired`); (5) the deployment's live token sessions cascade-revoked (non-revoked and unexpired only; one `token_session.revoked` + audit per session); (6) the row closed `retiring → retired` by a guarded one-winner UPDATE (the terminal state is a sink); (7) the platform-scoped `node.retired` completion event (empty wallet id — invisible to every wallet stream; the fan-out counts in the payload) + audit (principal = the owner) — then a single commit, so a partial fan-out can never commit and reruns are no-ops; **deliberate scope** — CONTRACT-scoped pool keys (plan/flow) are NOT revoked by retirement (B2-06 owns their expiry/refund lifecycle); only lease-scoped endpoint keys + the deployment's live sessions fall; the per-node frpc credential broker stays the M4 launch gate (DESIGN §6.14 / hard rule 11 — retirement disables the node, which the control channel enforces today); **events** — `node.retiring` (wallet-scoped, at the request; server-built payload carries node_id/owner_id/region_id/node_class/trust/announced_at/effective_at — no cert fingerprint, no tunnel credential, hard rule 6) and `node.retired` (platform-scoped, at the close) + audit rows | `si38_retirement_test.go`: `TestSec_SI38_RetireRoutePinned` (the route exists; NOT public — inherits the global bearerAuth+agentSignature with no explicit empty security; NO `requestBody` (effective_at is server-computed); declares the required `Idempotency-Key` header (hard rule 9); documents 201; the WHOLE spec contains no cancel/un-retire/reinstate route; `LessorNode.retiring` present; `LessorRetirementResponse` carries node_id/region_id/node_class/announced_at/effective_at/retiring), `TestSec_SI38_RetirementErrorMapping` (`mapLessorError`: `ErrRetirementNotFound` sits in the SAME `http.StatusNotFound` case as `ErrNodeNotFound` with the generic "not found" detail (no-oracle); `ErrAlreadyRetiring` → `apierr.CodeInvalidStateTransition` (the typed 409)), `TestSec_SI38_EffectiveTimeServerComputed` (`Service.RequestRetirement` computes `now.Add(s.retirementNotice)` and never lets a caller value overwrite it; `InsertNodeRetirement` hardcodes status `'notice'` in SQL), `TestSec_SI38_NodeRetireWorkerWiring` (`nodeRetireJobLockKey = "worker:node.retire"`; `runNodeRetireTick` in the initial pass AND on its own ticker in the select; `NODE_RETIRE_INTERVAL` + `NODE_RETIREMENT_NOTICE_DAYS` read in BOTH mains; `lessor.Config.RentirementNotice` set; `DefaultRetirementNotice` defined), `TestSec_SI38_RetirementSQLPinned` (`ListDueRetirements` = `status IN ('notice', 'retiring')` + `effective_at <=`; `MarkRetirementRetiring` = guarded `SET status = 'retiring' … AND status = 'notice'`; `MarkRetirementRetired` = guarded `SET status = 'retired' … AND status = 'retiring'`; `RevokeEndpointKeysForNode`/`RevokeTokenSessionsForNode` touch only `revoked_at IS NULL` rows (no double event on an idempotent rerun); `NodeIsRetiring` = `status IN ('notice','retiring')` + `effective_at >`; `ListActivePoolDeployments` carries the `NOT EXISTS` `node_retirements` exclusion), `TestSec_SI38_RetireNodeOneTransaction` (the fan-out ORDER pin: `GetNodeRetirementByNodeForUpdate` < `MarkRetirementRetiring` < `GetNodeByIDForUpdate` < `ListActiveLeasesOnNode` < `SetNodeStatus` < `RevokeEndpointKeysForNode` < `RevokeTokenSessionsForNode` < `MarkRetirementRetired` < the `node.retired` event; the already-`retired` no-op gate; the in-tx `endpoint.key_revoked`/`token_session.revoked`/`pool_deployment.failed` events; `retirementOfferForLease` emits `lease.migration_offered` + appends the ledger anchor in the same tx) + unit `internal/lessor/retirement_test.go` (the no-oracle lessor gate; the server-computed effective time; the tick aggregation with per-node failure isolation) + CI integration `internal/lessor/lessor_retirement_int_test.go` (full lifecycle, CI-gated: request → 201 + the secret-free `node.retiring` event + audit; re-request → 409; unknown/cross-owner/platform/non-lessor → the same 404; admission closed (the §6.15 `retiring` outcome + the pool-deployment listing exclusion); at effective the tick fan-out in ONE tx — a migration offer per active lease (deduped, ledger anchor), node disabled, deployment disabled + event, keys + sessions revoked exactly once (rerun no-op), row `retired`, `node.retired` event + audit, ledger region-tail verify; a crashed-at-`retiring` row is completed by the next tick) |
| SI-39 | Owner revenue attribution is exact, additive and money-safe (B3-08): **the split is one exact rational division and the platform keeps the residual** — `owner_amount = round(charged × share_bps/10000)` half-away-from-zero to the currency's minor units (the shared SI-1 `roundRatDivision` helper, no float), `platform_amount = charged − owner_amount`, so the two ALWAYS sum exactly to the charged amount (no second rounding, no cent can leak); **the attribution runs in the SAME transaction as each billable charge** (rental hours, lease usage, flow usage, plan OVERFLOW usage, SLA credit) — the owner ledger entry (`owner.revenue_accrual` / `owner.revenue_reversal`, `owner_id` set) is appended after the renter-side ledger append (advisory lock already held; `lessor_accounts` upsert is the last lock) and the `lessor_accounts` balance moves ±owner share in the same tx — a reversal may drive the balance negative (tracked owner liability, NO zero floor: 0024 deliberately has no CHECK, the upsert is a plain `balance += delta`); **only the CHARGED amount accrues** (absorbed/unbilled amounts were never money) and **prepaid plan money is never attributed or reversed** — `plan_purchase` happens at sign before any session lands (no node) and plan expiry refunds / guarantee credits are fractions of that prepaid price (no accrual exists to reverse — DECISIONS B3-08); **ledger `owner_id` is additive-nullable and NOT part of the entry hash** — `sqlc.narg(owner_id)` (empty → NULL; the FK to users makes `''` fail closed) so every pre-B3 chain verifies unchanged; platform nodes (owner NULL) and unassigned leases accrue nothing (ok=false no-op, no error — renter billing is never blocked by attribution) and the owner entry's seq is deliberately NOT in `Settlement.LedgerSeqs` (renter money movement only); **the payout stub moves no money** — one `payouts` row (hardcoded `'pending'`), one `payout.requested` event, one audit row in one transaction, never touching `lessor_accounts`/ledger/wallets; NO statement in the repository transitions a payout out of `pending` (no automatic payout; a real rail is a launch-gate task behind the same `PayoutRail` interface) and there is NO API payout route in B3-08 (B3-09 wires the owner-console route); **reports** — `?group_by=lessor` is an additive parameter pinned to the `usage` and `cost` operations ONLY (enum `[lessor]`; any other value or report type is a 400, never silently ignored): the `by_lessor` section (exact Money + source_refs + the lessor display name in a Note with `untrusted: true`, hard rule 7) appears only when the parameter is present AND owner-attributed rows exist, while the additive per-owner line on owner-attributed `by_lease`/`by_contract` rows is present WITH OR WITHOUT the parameter — a wallet without owner nodes stays byte-identical; **the share is server-owned** — `OWNER_REVENUE_SHARE_BPS` (default `7000` = 70 %, DESIGN §0.3 decision C) is read once at each process entry point (cmd/api, cmd/worker), validated 0..10000 (both endpoints legal: 0 = platform keeps everything, 10000 = owner gets everything), and passed explicitly into the billing/lease/SLA configs (a zero field is never re-defaulted) | `si39_revenue_test.go`: `TestSec_SI39_SplitSingleRoundExactResidual` (exactly one `roundRatDivision` call, platform = `amount.Sub(owner)` residual, no float, zero-share/zero-amount short-circuit), `TestSec_SI39_LedgerOwnerIDAdditiveNotHashed` (`InsertLedgerEntry` uses `sqlc.narg(owner_id)`; the hash payload is exactly body/created_at/kind/ref_id — no owner field; empty owner_id stores NULL; `ledger.Append` pass-through), `TestSec_SI39_AttributionHooksSameTransaction` (all five money paths call the owner attribution in their own tx — `settleLeaseInTx` (rental_hour, node-assigned guard), `ingestUsageBatch` + `ingestFlowUsageBatch` (usage), `ingestPlanUsageBatch` (the CHARGED overflow only), `settlePeriod` (reversal, sla_credit, node-assigned guard); `plan_expiry.go`/`plan_guarantee.go`/tokenflow `plans.go` contain NO owner attribution), `TestSec_SI39_LessorAccountNoZeroFloorSameTx` (the upsert is a plain `balance += delta` with no GREATEST/MAX clamp; 0024's `lessor_accounts` has no balance CHECK; the account update runs AFTER the ledger append inside `AppendOwnerRevenue`; the reversal negates the rounded owner share; platform node = ok=false no-op), `TestSec_SI39_PayoutStubMovesNoMoney` (the stub body: `InsertPayout` + `payout.requested` event + audit + one commit, and NO account/ledger/wallet call; `InsertPayout` hardcodes `'pending'`; no `UPDATE payouts` statement in any query file; no payout worker job in cmd/worker; the spec never mentions payouts), `TestSec_SI39_ReportGroupByPinned` (OpenAPI: `GroupByQuery` = query param `group_by` enum `[lessor]` on `GET /v1/reports/usage` + `/v1/reports/cost` and on NO other report operation; generated constants exactly `"lessor"`; the display name note is always `untrusted: true`; the service 400s unknown values and non-usage/cost types), `TestSec_SI39_ShareConfigServerOwned` (`DefaultOwnerRevenueShareBPS = 7000`; both mains read `OWNER_REVENUE_SHARE_BPS` with the 0..10000 validation and the default; the worker sets the share on all three money-path configs) + unit `internal/billing/revenue_test.go` (exact split table: 0/7000/10000 bps, tiny amounts, half-away-from-zero at the minor unit for CNY/JPY/KWD, currency-mismatch and share-boundary errors, exact owner+platform == charged on every case, the bare-decimal ledger body shape) + CI integration (CI-gated — no Docker locally): `internal/billing/revenue_int_test.go` (`TestInt_OwnerRevenueAccrualOnOwnedNode`: 3 valley hours × 1.73 → 3 owner entries of 1.21/0.52, account 3.63, B3-03 body-sum read 3.63, renter wallet/hold byte-identical, owner seqs NOT in `LedgerSeqs`, refs = the charge ids; `TestInt_OwnerRevenueUnassignedAndPlatformNodesAccruesNothing`: unassigned AND platform-node settlement byte-identical, zero owner rows, no account row; `TestInt_LessorAccountBalanceNoZeroFloor`: +70 then −100 → −30.00), `internal/sla/revenue_int_test.go` (`TestInt_SLAOwnerRevenueReversal`: a pre-accrued 70.00 on the lease's owned node, 25 % SLA credit 25.00 → one `owner.revenue_reversal` with ref = the CREDIT charge id and body 17.50, account 70.00 − 17.50 = 52.50, renter wallet 75.00, region ledger chain verifies with the owner entries interleaved, idempotent rerun), `internal/reports/reports_lessor_int_test.go` (`TestInt_ReportsGroupByLessor`: `by_lessor` exact tokens + `untrusted: true` display name + source_ref with the parameter, additive per-owner lease line with OR without it, `by_lessor` absent when the parameter is absent or no owner rows exist, cost `by_lessor` rental/usage/credits/net exact, platform wallet has no owner lines at all, group_by validation 400s) |
| SI-40 | Lessor owner console + audited admin actions are human-only, fail closed, and audit the ACTOR (B3-09): **(a) the console is a HUMAN surface** — every `/owner/*` route is session-gated (the passkey session user; a blank session is a 401 sign-in, never another owner's data) and every `/admin/*` route is role-gated (the `admin` role, fail closed BEFORE any console data loads), with CSRF on every console POST and NO agent-signature verification anywhere in the console code path (hard rule 3: agent credentials can never reach it); admin actions additionally require a passkey step-up (`console_action` ceremony) whose FINISH re-validates the ceremony (kind `console_action`, same session user, same action) BEFORE `FinishAssertion` and before the action runs — a client cannot swap the target, the acting admin, or the action, and the role is re-checked at finish (a step-up begun before a role revocation does not run); **(b) every `Admin*` service method fails closed on the role check as its FIRST statement** — a non-admin (or a blank admin id) returns `ErrNotAdmin` before ANY store call (no read, no mutation); **(c) the admin audit principal is the ACTING ADMIN with a DISTINCT action name per action** — `lessor.onboarding_denied`, `lessor.suspended`, `node.retirement_shortened`, `lessor.reputation_disputed`: each store transaction writes exactly one event + one audit row, the audit `user_id` is `params.AdminID` (never the affected owner, who stays in the payload digest — the B3-06 dispute low fix), and the four action names are pairwise distinct (DECISIONS B3-01 ruling 8: admin audit is separate from usage logs); **(d) owner isolation** — every owner console read gates on the profile FIRST (owner-scoped store queries; another owner's rows are simply absent), every owner console write resolves the owner's OWN region wallet from the profile region (`GetOwnerWalletByRegion` — never a form field) and scopes the event to it with `AgentID` EMPTY (a human session has no agent wallet), and the payout gate overwrites any client-supplied owner/region/agent with the session user + profile region (active-only — a non-active profile is the no-oracle `ErrProfileNotFound`); **(e) the payout stub dedupes in the DATABASE** — migration 0027 adds `payouts.idempotency_key` (nullable — pre-0027 NULL keys never collide) + the UNIQUE `payouts_owner_idem_idx` on `(owner_id, idempotency_key)`: the stub's fast-path read returns the recorded row, a racing insert surfaces as a 23505 on the index and is answered by RE-READING the recorded row (never a second row, never a 500), the owner console issues one key per rendered revenue page (a re-posted form replays the recorded payout), and the stub still moves no money (SI-39(e) pins stay green — no `UPDATE payouts`, no worker, the `/v1` spec still never mentions payouts); **(f) the admin deny closes the application** — 0027 adds `rejected` to `lessor_profiles.status` (guarded down restores the pre-0027 CHECK only when no `rejected` rows exist, like 0025), the deny transaction marks the confirmation `denied` (kind-pinned, guarded) + the profile `rejected` (guarded, one winner) + event + admin audit, and a re-Apply RE-OPENS a rejected profile (guarded `rejected → pending`, one winner — a racing re-apply loses with the same no-oracle refusal); **(g) the `group_by=lessor` lease-owner report line is WINDOW-SCOPED** — `ListWalletLeaseNodeOwners` filters the owner-attributed ledger entries by the report window (`le.created_at >= from AND < to`): a lease with no in-window owner accrual/reversal rows has no line (the B3-08 low fix) | `si40_console_test.go`: `TestSec_SI40_ConsoleRoutesHumanOnly` (route registration guarded on the wired backend; every owner handler's first statement is the session gate; every admin handler runs the role gate before any console data / step-up; the session gate 401s a blank user; `requireAdmin` checks the role and 403s; the finish re-validation (kind/user/action) precedes `FinishAssertion` and the action; CSRF on every console POST; the console code references no agent-signature verification), `TestSec_SI40_AdminFailsClosedBeforeStore` (`requireAdminRole` rejects a blank admin id BEFORE the role query and returns `ErrNotAdmin` on `!ok`; for each of the seven `Admin*` methods the role check's index precedes the first store call's index; the four console action-name constants present), `TestSec_SI40_AuditPrincipalIsActingAdmin` (each of the three db admin transactions + `RecordDispute`: the audit row carries `UserID: nullableText(params.AdminID)` + the distinct `Action:` name, the action name appears exactly twice (event + audit), and the owner-side principal strings are absent; the four action names pairwise distinct; `AdminRecordDispute` binds `params.AdminID` from the acting admin), `TestSec_SI40_OwnerWritesScopeOwnWalletNoAgent` (every owner read: `GetProfile` gate precedes the owner-scoped listing; every owner write: `GetOwnerWalletByRegion(ctx, userID, profile.RegionID)` + `AgentID: ""`; the retire effective time stays server-computed; the payout gate overwrites owner/region/agent + the active-only no-oracle exit; the handlers pass `s.UserID`, never a form field), `TestSec_SI40_PayoutDedupeOneRowPerOwnerKey` (0027: the nullable column + the UNIQUE `(owner_id, idempotency_key)` index; the stub body: the fast-path dedupe read + the 23505/`payouts_owner_idem_idx` re-read (≥ 2 lookups) + the SI-39(e) required calls intact + no account/ledger/wallet/UPDATE calls; the dedupe read is owner-scoped and blank-key-exempt), `TestSec_SI40_RejectedStatusAndReapplyReopen` (0027 up: the four-value status CHECK; 0027 down: the guard on no `rejected` rows + the three-value restore; `ReopenLessorProfilePending` guarded `rejected → pending`; `RejectLessorProfile` guarded `pending → rejected`; `DenyOnboardingConfirmation` kind-pinned guarded `pending → denied`; `ApplyOnboarding`: only a REJECTED profile re-opens via the guarded reopen, with ≥ 3 `ErrAlreadyLessor` refusals (in-flight / non-rejected / losing race)), `TestSec_SI40_ReportsWindowFilter` (`ListWalletLeaseNodeOwners`: `le.owner_id IS NOT NULL` + the accrual/reversal kind set + `le.created_at >= $2 AND < $3`; the service passes the report window bounds) + `internal/approval/console_test.go` (4 × `TestConsole*`/`TestAdmin*`: owner scoping + statuses, CSRF + scoping, the fail-closed admin gates (a non-admin never reaches the backend), the full passkey step-up (begin binds the target to the ceremony, a swapped finish is refused BEFORE the assertion and leaves the ceremony intact, the bound finish runs with the acting admin as principal)) + `internal/butler/lessor_test.go` (3 × `TestCLILessor*`: apply pins exit 3 (pending confirmation) + the `/confirm` URI + a FRESH per-agent idempotency key per write (a rerun is a new request); the reads pin the JSON/md shapes with the agent-supplied fields labelled `untrusted` (hard rule 7); retire is body-less with a fresh key, the calendar declare/cancel pin their body shapes, a server 409 is exit 4) + `internal/lessor/console_test.go` (service pins: owner-scoped reads, the owner-region-wallet + no-agent write shaping, the active-only payout gate with owner/region/agent overwritten, the fail-closed admin role gate with zero store calls, the acting-admin param shaping + the 0..365 whole-days bound with the server-computed new effective time) + CI integration (CI-gated — no Docker locally): `internal/lessor/lessor_int_test.go` (the dispute audit principal = the acting admin, zero audit rows for the disputed owner) and `tests/migrations_test.go` (the 0027 section: up→27 pins the column/index/four-value CHECK, NULL keys distinct, same-(owner,key) rejected, cross-owner same key distinct, `rejected` accepted / `bogus` rejected; down 27→26 with a `rejected` row = skip-restore (four-value CHECK survives, row valid); remove the row, up, down = restore branch (three-value CHECK rejects `rejected`); back to head); **(h) the payout currency is the PROFILE REGION's currency** (hard rule 10, B3-09 fix round 1): `ConsoleRequestPayout` derives an ABSENT form currency and REJECTS a disagreeing one (no row, no rail call), and `Service.RequestPayout` re-binds the currency for EVERY `PayoutRail` caller — a region-lookup failure fails closed the same way; the refusal is the approval-owned `ErrConsoleMismatch` → 422 (the API's `REGION_MISMATCH` status — never 409, never 500, never a conversion); the four owner console WRITE handlers fail closed on a missing backend (404, no dereference, no write — the reads already carried the guard); the admin shorten target bounds days to 0..365 whole days at BEGIN (the service bound mirrored locally — approval must not import lessor) so an invalid target never burns a passkey assertion; the `co_` console id is 16 random bytes (the stale timestamp-scheme comment is corrected) |
| SI-41 | Strategy routing is admission-first, exact-decimal, deterministic, oracle-free and session-sticky (B4-02, §6.18): **(a) admission precedes ranking** — the §6.18 filter runs in order over the session-transaction's locked candidate node rows (region/recipe/model exact — hard rule 10; not retiring — B3-07; the §9.3 confidential gate — a `confidential` contract NEVER admits a community node, admission not a ranking term; then the shared §6.15 calendar predicate must return `allowed` — self_use/drain/lead/no_capacity all exclude, B3-04 semantics) and the rank function receives ONLY the admitted set — a candidate that fails admission is never scored, never ranked and never revealed; **(b) deterministic** — candidates are sorted by deployment id ascending BEFORE locking (the lock order IS the tie-break order) and every strategy's comparator ends on the deployment-id tie-break, so the selection is a pure function of the locked state (a rerun on identical state picks identically — no wall-clock, map-iteration or caller-order dependence); **(c) the 503/409 split at the boundary** — the router returns ONE `ErrNoCapacity` sentinel; the session path splits it: an EMPTY pool (zero listed deployments, pre-transaction) → 503 `NO_CAPACITY` (B1's pin unchanged), candidates-existed-but-none-admitted AND all-node-rows-vanished-under-lock → 409 `NO_CAPACITY` (`ErrCalendarNoCapacity` — client-retryable, the B3-04 session semantics); a plan not serviceable (expired OR refunded OR **throttled** — the deliberate B4 behaviour change over B2's admit-and-429, which stays at the gateway for pre-B4 sessions) → 409 `INVALID_STATE_TRANSITION`; every failure is generic (no oracle about other owners' nodes or their calendars); **(d) session-sticky** — the chosen deployment is written exactly once (the `token_sessions` INSERT with the additive strategy + score-snapshot columns, migration 0029) and NO statement in the repository re-routes a session (every `token_sessions` UPDATE sets `revoked_at` only); the `route.selected` event (in the tx) and the session-row snapshot carry deployment + strategy + exact-decimal scores and server-built reasons, NEVER key material (hard rule 6); **(e) route auth + server-owned config** — the write stays agent-authenticated (principal + `lease` scope) with `Idempotency-Key` required (hard rule 9) BEFORE the body is read; the `strategy` is an input error (400 `INVALID_INPUT`, never a capacity condition — no strategy oracle); `ROUTER_BEST_VALUE_WEIGHTS` (4 non-negative exact decimals summing to EXACTLY 1) + `BENCHMARK_FRESHNESS_DAYS` (whole days ≥ 1, default 90) are parsed at the process entry points only (`configFromEnv`) with the defaults applied in `normalizeConfig` (0.40/0.35/0.15/0.10, 90 d) — the create request exposes the `strategy` and NOTHING else of the routing config; **(f) exact decimal only** — no float anywhere in `internal/router` (hard rule 1): `cheapest` = TOU-adjusted per-1k output price (`Per1MOut × local-hour multiplier ÷ 1000`, `StringFixed(6)` — a TOU multiplier outside (0,1] is corrupt server data and fails closed `ErrInvalidInput`), `strongest` = lexicographic (−decode, ttft) on exact decimals with no-fresh-benchmark candidates degraded to the END, `best_value` = the pinned weight composite over `big.Rat` (reputation/100, uptime/100, 1/price, decode/decode_max-over-admitted) with MISSING terms' weights redistributed proportionally by exact rational (reputation/uptime never disqualify, DECISIONS B4-01(3)); benchmark freshness = `ctx_in ≤ contract ctx_in` + `measured_at ≥ now − freshness`, freshest wins, id tie-break; missing ranking data degrades per strategy (an admitted session is never lost to stale/missing data — the server-built `reasons` say so) and a reason that names the lessor (agent-supplied display name) always carries `untrusted: true` (hard rule 7) | `si41_router_test.go`: `TestSec_SI41_AdmissionBeforeRanking` (the admission loop → empty-admitted exit → rank call order in `Select`; the `admits` predicate pins: workload-exact, retiring, the confidential gate as admission, the §6.15 `EvaluateAdmission == allowed`; `rank` takes the admitted set), `TestSec_SI41_DeterministicOrderAndTieBreak` (the deployment-id sort in `Select` + in the session lock loop (sort index < first node lock), every comparator ends on the id tie-break; RUNTIME: the winner is `pd_a` from BOTH input orders under ALL THREE strategies — order independence), `TestSec_SI41_CapacitySplitAndThrottledPlan` (sessions.go: empty pool → `ErrNoCapacity`, `router.ErrNoCapacity` → `ErrCalendarNoCapacity`, all-vanished → `ErrCalendarNoCapacity`; the handler maps the plan sentinel to `INVALID_STATE_TRANSITION`, the calendar sentinel to `NO_CAPACITY`+409, the empty pool to `NO_CAPACITY` (503); RUNTIME: empty and none-admitted return the SAME sentinel, throttled/expired/refunded plans → `ErrPlanNotServiceable`, a healthy plan selects normally), `TestSec_SI41_StickyDeploymentNoReroute` (every `UPDATE token_sessions` statement in `db/queries` sets `revoked_at` and never assigns `deployment_id`; the `route.selected` payload block carries the four json tags and no `gen.Plaintext`/`gen.Hash`/session-key reference), `TestSec_SI41_RouteAuthAndServerOwnedConfig` (handler gate order: principal → scope → `Idempotency-Key` → body read; the unknown strategy maps to the 400 input error; `configFromEnv` pins both envs (4-value count, non-negative, sum==1, whole days); `normalizeConfig` applies `DefaultBestValueWeights`/`DefaultBenchmarkFreshness`; the generated `TokenSessionCreateRequest` carries `strategy` and exposes no weights/freshness; RUNTIME: `ParseStrategy("")` = cheapest, unknown → `ErrInvalidInput`), `TestSec_SI41_RankingExactDecimalNoFloats` (no `float32`/`float64` in any non-test router file; the `StringFixed(6)` price, the `big.Rat` composite (`Weights[i].Rat()`, `val.Quo(val, sum)`), the 10-place composite / 6-place price display pins; the lessor-named reason always carries `Untrusted: true`) + unit `internal/router/router_test.go` (the full admission-order table, the 503/409 sentinel split, the B4 plan predicate incl. throttled, the confidential gate, the calendar exclusions, the TOU math + rounding + corrupt-multiplier fail-closed, the price/benchmark/profile degradation, the exact-rational redistribution (1.0/1.0/0.575 fixture), the deterministic fixture, `ratString` rendering, the untrusted lessor-name marking, the platform-never-calls-profile pin) + `internal/tokenflow/sessions_test.go` (the session-transaction wiring: ALL candidate node rows locked in deployment-id order before selection, the calendar-rejected candidate not selected, none-admitted + all-vanished → `ErrCalendarNoCapacity`, the throttled plan → `ErrPlanNotServiceable` under the plan_quotas lock, the session-row strategy + JSONB snapshot, the `route.selected` payload with no key material, the result Strategy/ScoreComponents/Reasons) + CI integration `internal/tokenflow/session_int_test.go` (the real router over catalog + database in the session tx, CI-gated — no Docker locally) |
| SI-42 | User-run benchmarks (C-6) and the market-data feed (C-7) stay no-execution, no-oracle, append-only and reference-data-only (B4-04, §6.20): **(a) append-only records** — no `UPDATE`/`DELETE` statement exists for the `benchmarks` table anywhere in `db/queries` (word-anchored pin: `UPDATE benchmark_submissions` never matches `benchmarks`) and the same pin holds for `market_price_refs` (versions immutable — a correction/refresh is a NEW row/version, never a mutation); the submission row is the ONLY mutable one (guarded one-way status updates, one winner); **(b) no execution, no network** — `internal/benchmarks` and `internal/marketdata` import no `os`/`os/exec`/`net`/`net/http`/`syscall` (the B4 `StubRunner` records WITHOUT executing — no model download, no container, no execution of untrusted input; `SeedSource` only decodes the EMBEDDED fixture) and the composition root wires the stubs explicitly (`benchmarks.NewStubRunner()` in `cmd/api/server.go`, `marketdata.NewSeedSource()` in `cmd/worker/main.go`); **(c) reference data ONLY** — the ONLY sql readers of `market_price_refs` are `db/queries/marketdata.sql` (the feed) and `db/queries/comparison.sql` (the report baseline), and `internal/billing` references neither the table nor the `marketdata`/`benchmarks` packages (billing reads the signed contract's pinned prices — the A0 money invariant); **(d) no-oracle consent gate** — an unknown node, a cross-region node (vs the acting wallet's region), a node the acting principal does not own and a missing wallet row collapse to the SAME sentinels (`ErrNodeNotFound`/`ErrWalletNotFound` → the handler's ONE generic 404 "not found" — no oracle about node existence, region or ownership); the consent rule is SERVER-derived: an owned node requires the acting wallet's owner to be the node owner (record cites `owner_id`), a platform node (owner NULL) admits any agent in the wallet's region (no owner) — a gated submission writes NOTHING; **source rule (B4 security-review fix):** EVERY agent-submitted C-6 record is `source=owner` (submitter-asserted/unverified) even on a platform node; `source=platform` is reserved for platform seed / operator-measured records, and the router's B5-02 filter skips `source=owner` records so agent submissions cannot steer ranking; **(e) signed + idempotent write, in-transaction evidence** — `POST /v1/benchmarks/run` gates principal → `lease` scope → `Idempotency-Key` (handler defence in depth; SI-13's middleware owns the replay/409 semantics for every `/v1` write, this route included) → body, its OpenAPI operation carries the `Idempotency-Key` parameter and is NOT public (no `security: []`); `benchmark.submitted` (submission tx) and `benchmark.recorded` (record tx) each write their event + audit row in the SAME transaction before commit; a runner failure terminates the submission `rejected` with an ALLOW-LISTED reason (`RUNNER_FAILED`/`INVALID_MEASUREMENT` — any other error is normalised, free text never reaches the column, hard rule 7); **(f) public market-data read** — `GET /v1/catalog/market-data` sits in `bearerExemptV1Routes`, carries OpenAPI `security: []` and stays in the SI-04 `expectedPublic` map (while `POST /v1/benchmarks/run` stays bearer-exempt-NOT — agent-authenticated); `region` is REQUIRED (missing → 400) and must be registered (unknown → the existing catalog 400 `unknown region: <id>`, gated BEFORE any store access); every row cites its own `version`/`source`/`as_of` and the `source` (external text) is a `Note` with `untrusted: true` (hard rule 7); the feed import is the worker tick `marketdata.import` under advisory lock `worker:marketdata.import`, gated OFF by default (`MARKETDATA_IMPORT` — the nil-channel ticker idiom: no ticker exists while the gate is off) writing ONE new version per (region, model) pair + the platform-scoped `market_data.updated` event + the audit row in ONE transaction; **(g) exact decimals only in the B4 packages (B4-05)** — no `float32`/`float64`/`json.Number` anywhere in the non-test sources of `internal/benchmarks` + `internal/marketdata` (case-insensitive — the lossy `decimal.Float32()`/`Float64()` conversions and JSON-decoded numbers are forbidden too, hard rule 1): the submission/record figures, the `market_price_refs` prices and every service input/output are exact decimals end to end, and the embedded-fixture decode targets stay STRING-typed (the fixture prices never become floats before `decimal.NewFromString`); the ONE deliberate exception is the A0-frozen WIRE display of the catalog `Benchmark`'s `decode_tok_s`/`ttft_ms` as JSON numbers in `cmd/api` (`decimalFloat32` — the `api.Benchmark` shape is frozen since A0, additive-only; the lossless exact-string replacement is a next-API-version decision, DECISIONS B4-05(3)) — the pin covers the B4 packages, where the exact decimals never leave | `si42_benchmarks_marketdata_test.go`: `TestSec_SI42_AppendOnlyBenchmarkAndMarketTables` (the regex pin over every `db/queries/*.sql` + the non-vacuous INSERT/UPDATE-submission checks), `TestSec_SI42_StubFeedNoExecutionNoNetwork` (forbidden-import scan of both packages; the explicit stub wiring in both mains), `TestSec_SI42_BillingNeverReadsReferenceData` (the exact two-file reader set + zero billing references to the table or either package), `TestSec_SI42_BenchmarkNoOracleConsentGate` (RUNTIME over the real service + fake store: the four no-oracle cases write nothing; the source rule (every agent submission is `source=owner`, including platform-node submissions; `source=platform` is never minted by `Service.Submit`); the handler `mapBenchmarkError` pins — the sentinels' generic 404, `ErrInvalidInput` → 400), `TestSec_SI42_BenchmarkHandlerGateAndInTxEvents` (the gate order; the OpenAPI `Idempotency-Key` param + non-public pin; the submit/record/import event+audit-in-tx-before-commit order pins; the worker gate pins — lock key, `MARKETDATA_IMPORT` env, the nil-channel idiom), `TestSec_SI42_RejectReasonNeverFreeText` (RUNTIME: an out-of-allow-list runner error → `RUNNER_FAILED`, no detail leak, no record), `TestSec_SI42_MarketDataPublicRouteUntrustedSource` (the public-route table + OpenAPI `security: []` + the handler region pins + the `api.Note{Untrusted: true}` pin; RUNTIME: unknown region → `ErrUnknownRegion` with zero store calls) + unit `internal/benchmarks/benchmarks_test.go` (the consent/no-oracle family, the catalog preconditions — class mismatch, method allow-list, ctx bounds, positive exact decimals — the record flow with exact decimals + `bm-` ids + the submitted→recorded event order, the rejection normalisation, the stub runner's no-execution gate, the constructor gates) + `internal/marketdata/marketdata_test.go` (the embedded fixture decode, the override fail-closed, the snapshot validation fail-closed — unknown region / empty model / negative price / missing source / missing as_of fail the WHOLE import with no store write — the zero-price-is-legal case, the empty-snapshot no-op, the import parameter wiring, the public-read region gate) + `cmd/worker` `TestConfigFromEnv` (`MARKETDATA_IMPORT` default OFF + on/off/true/false/0/1 case-insensitive + invalid values fail the whole config; `MARKETDATA_IMPORT_INTERVAL` default 1 h) + butler CLI units (`benchmark run`: signed + a FRESH per-agent Idempotency-Key per write (a rerun is a new request), the required flags incl. `--node-id` beyond the DESIGN §10.3 sketch, the no-oracle 404 body pass-through, the allow-listed rejection rendering; `catalog market-data`: no credentials on the wire, the region query pass-through, the `untrusted`-labelled source, missing `--region` = local error with no HTTP call) + B4-05 additions: `TestSec_SI42_NoFloatInBenchmarksAndMarketData` (the (g) no-float + string-typed-fixture scan) + the `cmd/api` handler wire tests (the full signature + idempotency middleware stack over the REAL services: `TestBenchmarkRunHandlerAuthAndKeyGates` (401 unsigned → 403 FORBIDDEN_SCOPE without the `lease` scope → 400 IDEMPOTENCY_KEY_REQUIRED, zero service calls), `TestBenchmarkRunHandlerNoOracle404Identical` (the BYTE-IDENTICAL generic 404 across unknown/cross-region/foreign-owned node — no region/owner/node leakage, zero writes), `TestBenchmarkRunHandlerRecorded200Shape` (the SERVER-derived `source`/`node_id` citation on the immutable record), `TestBenchmarkRunHandlerIdempotencyReplayAndConflict` (same key + same body (JCS key-order-irrelevant) replays the stored 200 byte-identically with one service call; same key + different body → 409 IDEMPOTENCY_KEY_REUSED with no second call; fresh key runs again), `TestMarketDataCatalogHandler` (credential-free; missing region 400; unknown region 400 with ZERO store calls; the 200 exact-decimal price strings + `untrusted: true` source Note pinned as raw bytes)) + CI integration `internal/db/benchmarks_marketdata_int_test.go` (B4-05, CI-gated — no Docker locally: `TestInt_BenchmarkStoreLifecycle` (the one-transaction submission = row + `recipes` upsert + in-tx `benchmark.submitted` event + audit, the guarded one-way transitions with terminal states never re-opening, the one-transaction immutable record + in-tx `benchmark.recorded` event + audit, the exact-decimal `numeric` round-trip, the reject path with the allow-listed normalised reason and no record), `TestInt_BenchmarkSubmissionConcurrentTransitionsOneWinner` (8 racers — exactly one `MarkValidated` wins, the SQL guard is the arbiter), `TestInt_MarketDataImportVersioning` (per-pair `MAX+1` versioning across two imports — existing versions never mutated, one `market_data.updated` event + one `marketdata.import` audit row per import in the import tx, the region-isolated newest-per-model read with exact decimal strings, the `UNIQUE (version, region_id, model)` fail-closed backstop under a lost advisory lock — one winner, one row, one event, the loser rolled back whole)) |

| SI-43 | B5 performance billboard trail and measurement boundaries (B5-06/B5-07): the board trail (`board_changes`) and raw probe samples (`perf_samples`) are append-only (no UPDATE/DELETE/TRUNCATE query; DB triggers refuse mutation; `perf.retention` only deletes old unreferenced rows), `internal/perf` never reads `usage_batches`/`gateway_outcomes`/`benchmarks` as billing inputs, and the prober sends probe session keys only to HTTPS node URLs with a ≥32-byte random prompt seed and a recipe intersection filter | `si43_perf_board_test.go`: `TestSec_SI43_PerfBoardTrailAppendOnlyAndNoBillingReads` (static SQL/migration/import pins over `db/queries`, migrations 0032-0034/0038 and `internal/perf`), `b5_06_prober_test.go`: `TestSec_B506_ProberHTTPSStrongSeedAndTargetFilter` (runtime `CheckClient` rejects non-HTTPS before any request, config rejects short seed, target filter intersects identities' pool keys); CI integration `perfstore`/`perf_samples` and `cmd/prober` persistence tests |
| SI-44 | B5 contract route trail and lock boundary (B5-11/B5-14): `route_changes` is append-only (no mutation query; 0034 row+truncate triggers and `lease_app` revokes), only the owner web page can lock/unlock `route_preferences.owner_locked` (agent `PUT` schema/SQL rejects any lock field and SQL `UpdateRoutePreference`/`InsertRoutePreference` never write `owner_locked`; locked choice -> 403 `HUMAN_APPROVAL_REQUIRED` + `switch_refused`), and every caller note is returned `untrusted: true` | `si44_route_trail_test.go`: `TestSec_SI44_RouteTrailAppendOnlyNoAgentLockUntrustedNotes` (static SQL/migration/handler pins: no UPDATE/DELETE of `route_changes`, `UpdateRoutePreference` has no `owner_locked` assignment, insert hardcodes false, `routePreferenceToAPI`/`routeChangeToAPI` mark notes untrusted, lock field rejected by decode); `internal/tokenflow/preferences_owner_int_test.go` + `route_choice_int_test.go` cover the live lock/refusal/trail paths |
| SI-45 | B5 provider billboard owner page is a human-only surface (B5-14): every `/market*` route requires the signed-in passkey session cookie (no session user -> 401; an agent Bearer token is never a web session and gets 401), contract access is scoped through wallet->user (another user's contract -> 404 on pages and writes), every POST requires the session-bound CSRF token (missing -> 403 and no backend call), third-party provider/agent/reason/note text is HTML-escaped and labelled as its own text, strict CSP `default-src 'self'` without inline script/style, and stored snapshots are limited to the contract's region/model/recipe | `si45_market_page_test.go`: `TestSec_SI45_MarketPageHumanOnlyAndEscapesProviderText` (runtime handler: anonymous 401, Bearer-token 401 on pages/writes, cross-user contract 404, CSRF 403 with zero backend writes, `<script>` provider escaped and labelled, CSP/XFO/no-store/no inline style/script); `internal/approval/market_test.go` adds stale-board/history/JSON/snapshot/evidence checks; `cmd/api/market_console_test.go` covers snapshot region/model/recipe scoping |

| SI-46 | Customer account console (`/account...`, C1-C4) is a human session-only read-and-settings surface: **(a) agent tokens get nothing** — every `/account` page/POST authenticates only the passkey session cookie; an agent Bearer token with no session gets a sign-in redirect (GET) or 401 JSON (POST) and no backend call; **(b) every id is checked against the session user** — wallets, statements, contracts, route preferences/offers, agents, disconnect, passkeys and recovery codes are scoped through the session user's own wallet/contract/user SQL joins; another user's/unknown id is the same 404 (no oracle) and the session user (never a form/query user id) is passed to every backend call; **(c) every change needs CSRF and every settings change needs a fresh passkey** — all POSTs fail 403 without the session-bound CSRF token; settings actions (`limits`, `disconnect`, `passkey_remove`, `passkey_add`, `recovery_codes`) require a passkey `account_action` ceremony binding action/user/values/expected state, finish verifies the assertion and uses only signed-session values (replay re-checks expected state in the transaction); passkey_add runs a second 5-minute registration ceremony with exclusions; no change runs without a verified passkey; **(d) no float in `internal/account`** (AST scan); **(e) no hidden performance field in account HTML** (no owner/deployment/node/prober ids/inputs; templates and rendered Models/Settings pages checked); **(f) the statement refuses when it does not add up** — §4.5 `balance_now == wallets.balance + wallets.held` and opening + top-ups − charges + credits == closing balance at the statement month end both return `ErrBalanceMismatch` | `tests/security/si46_account_test.go`: `TestSec_SI46_AccountAgentTokensGetNothingAndCsrfAndPasskeyGate` (agent Bearer GET/POST across every account route with zero backend calls; CSRF 403 across every POST; settings finishes without ceremony 400; begin does not write before passkey finish; bad assertion never reaches backend write; other-user contract/agent/wallet 404; form `user_id` ignored; SQL scoping pins for account/account_settings/policy/tokenflow/auth), `TestSec_SI46_NoFloatsNoHiddenPerfFieldsAndStatementRefuses` (internal/account float scan, account template/rendered Models+Settings forbidden perf fields and identifiers, statement closing/balance mismatch source pins) + existing `internal/account` unit/integration statement tests + C1-C4 approval/tokenflow/policy/db tests |

---

## 8. Error codes (initial set, `internal/apierr/codes.go`)

`UNAUTHENTICATED` `INVALID_SIGNATURE` `REPLAYED_REQUEST` `CLOCK_SKEW` `TOKEN_EXPIRED` `AGENT_FROZEN` `AGENT_REVOKED` `FORBIDDEN_SCOPE` `HUMAN_APPROVAL_REQUIRED` `CONFIRMATION_EXPIRED` `CONFIRMATION_MISMATCH` `IDEMPOTENCY_KEY_REQUIRED` `IDEMPOTENCY_KEY_REUSED` `INSUFFICIENT_BALANCE` `OVER_PER_LEASE_CAP` `OVER_MONTHLY_CAP` `MAX_CONCURRENT_LEASES` `CAP_REACHED` `LEASE_SUSPENDED` `REGION_MISMATCH` `REGION_DISABLED` `WORKLOAD_DOES_NOT_FIT` `NO_CAPACITY` `NODE_DRAINING` `INVALID_STATE_TRANSITION` `CONTRACT_SIGNATURE_INVALID` `DRAFT_EXPIRED` `WEBHOOK_URL_REJECTED` `RATE_LIMITED` `INTERNAL`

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

### B1 — v1.2 Tier 2a: flow contracts + pool keys + session resolution on platform nodes (target 2 weeks; per `docs/superpowers/plans/2026-12-20-v1.2-b1-flow-poolkey.md`)

B1 decisions (owner-confirmed 2026-12-20): **R** = session resolution (hard rule 11 preserved — the platform never terminates prompt TLS), **D2** = session-sticky first; **A** (plans guarantee throughput as well as money) applies from B2, where the concrete throughput terms are defined; **C** (platform pricing + owner share) and **L** (`users` + `lessor` role) apply from B3. B1 implements `flow` only: plans/quota/expiry refunds in B2, lessors in B3, strategy routing in B4. All changes are additive: lease contracts, lease keys, lease usage billing, reports and gateway behaviour are unchanged for `lease_id` rows; stored 1.1/1.2 lease contracts keep validating/verifying. Every task touching `internal/tokencontract`, `internal/billing`, `internal/endpointkeys`, `nodeagent/gateway` or `api/openapi.yaml` gets a `security-reviewer` PASS before done.

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| B1-01 | Sync DESIGN/IMPLEMENTATION to v1.2 Tier 2 (flow/pool key) + record decisions R/A/C/D2/L + B1 rulings | `docs/DESIGN.md`, `docs/IMPLEMENTATION.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md` | DESIGN carries the `token-contract/2.0` flow body, pool keys + session resolution (hard rule 11 preserved), pool deployments, flow billing (no hold; wallet + monthly cap; no per-contract daily throttle in B1), new events/API/CLI; IMPLEMENTATION §5/§6/§9/§10 updated; decisions + B1 rulings recorded |
| B1-02 | Migration 0022 token flow schema | `db/migrations/0022_token_flow.sql`, `tests/migrations_test.go` | `contracts`/`charges`/`endpoint_keys`/`usage_batches` generalized per §5 (kind, wallet/agent/region backfill, `contract_id`, `scope_kind`, `session_id`; exactly-one-owner CHECKs); `pool_deployments` + `token_sessions` created; constraint smoke (both/none owner rejected, bad `scope_kind` rejected); up/down/up/down clean |
| B1-03 | `internal/tokencontract` flow contract package | `internal/tokencontract`, `tests/security/si12_contract_test.go` | `SpecVersion = "token-contract/2.0"`, kinds flow/plan (B1 allows flow only); Build/Validate/CanonicalBody/Hash/Sign/Verify per DESIGN §4.1 (JCS deterministic, Ed25519 over body hash, ledger attach); tamper/spec/kind/region/currency/missing-usage-ref rejected; no rental/hold fields accepted; SI-12 security test; 1.1/1.2 lease contract tests unaffected |
| B1-04 | Token contract service + API | `internal/tokenflow`, `db/queries/tokenflow.sql`, `cmd/api`, `api/openapi.yaml` | `POST /v1/token-contracts` (201 draft; agent/wallet/policy/recipe/benchmark validation), `POST /v1/token-contracts/{id}/sign` (lessee sig verified → platform lessor sig → ledger `token_contract.signed`; bad sig → `CONTRACT_SIGNATURE_INVALID`), `GET /v1/token-contracts/{id}` (wallet/agent scoped, stored body hash re-verified, cross-agent 404); events `token_contract.created`/`signed`; signed + Idempotency-Key; additive OpenAPI |
| B1-05 | Pool key lifecycle (contract-scoped endpoint keys) | `internal/endpointkeys`, `db/queries/endpointkeys.sql`, `cmd/api`, `api/openapi.yaml` | `POST /v1/token-contracts/{id}/keys`, `GET …/keys`, `DELETE …/keys/{key_id}`; `scope_kind='flow'` + `contract_id` (lease keys explicitly filter `lease_id`); show-once (SI-9 style), hash-only DB, rotation overlap, immediate revoke; events carry additive `contract_id`/`scope_kind`; cross-agent 404 (no oracle); lease key behaviour unchanged |
| B1-06 | Platform pool deployments + node desired state + nodeagent/gateway pool mode | `internal/nodes`, `db/queries/nodes.sql`, `cmd/nodeagent`, `nodeagent/gateway`, `nodeagent/tunnel` | pool deployment CRUD (node exists/platform trust/region match; no lease-assignment or pool conflict; recipe/model from catalog; status provisioning→active via healthcheck); desired state `Pool` carries hashes-only session-key bindings; lease scheduling (FreeCounts) excludes pool nodes; gateway: `qls_` session key 200 + usage batch with `contract_id`/`session_id`, `qlk_` pool key 401, expired session 401 gateway-side, SNI isolation, no usage on 401; pool cert domain `<deployment_id>.<region>.ep.<domain>` (CA stays §12.1); lease gateway tests unchanged |
| B1-07 | Session resolution service + API | `internal/tokenflow/sessions.go`, `db/queries/tokenflow.sql`, `cmd/api`, `api/openapi.yaml`, `tests/security` | `POST /v1/token/sessions {pool_key}` → 201 `{session_id, contract_id, node_url, session_key, model, expires_at, session_ttl_seconds}`; `qls_` prefix, TTL default 1 h, `ttl_seconds` bounded 60..86400; active-deployment admission by region/recipe/model (none → `NO_CAPACITY`); event `token_session.created`; idempotent replay redacts `session_key` and creates no second session; unknown/revoked/expired/cross-agent pool key rejected with no oracle; SI test: session key plaintext never stored/logged/desired-state |
| B1-08 | Flow usage billing + caps/reports integration | `internal/billing`, `db/queries/{usage,caps,reports}.sql`, `internal/caps`, `internal/reports`, `docs/DECISIONS.md` | flow batch charges wallet in exact decimals, no hold, wallet never negative; monthly cap includes lease + flow charges (credits/refunds excluded); insufficient balance absorbs overage; idempotent batch replay (no double charge); wrong region/model/price ref/tampered contract fails closed with no money movement; reports summary/cost/usage include flow usage with `source_refs`; existing lease usage tests green |
| B1-09 | CLI thin shim for token flow | `internal/butler`, `cmd/butler` | `butler token contract create\|sign\|get`, `butler token key create\|list\|revoke`, `butler token session --pool-key` (prints `node_url` + `session_key` once + model + expires_at; `--format md` prints an OpenAI-compatible `OPENAI_BASE_URL`/`OPENAI_API_KEY` example); exit codes 0/2/3/4/5; no secrets in error output |
| B1-10 | Verification, security review, docs & handoff | `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/IMPLEMENTATION.md` | `make gen` + lint + unit + `tests/security` + repo compile green locally; CI-gated int/migration list recorded (0022, token flow lifecycle, pool key/session, pool deployment/gateway, flow billing/caps/reports); `security-reviewer` PASS on the full B1 diff; B1 rulings + B2/B3/B4 handoff notes (platform CA for pool certs §12.1, per-contract daily cap, throughput terms) recorded |

**B1 status (2026-12-20, B1-10):** B1-01…B1-10 done — `9170e8d`/`9bc70d4` (B1-01), `c961c64`/`016652c` (B1-02), `d2a41f0`/`7c769c6` (B1-03), `8e42769` (B1-04), `003fb25` (B1-05), `a3552bb`/`d870b3f`/`e6b4814` (B1-06), `49b402d`/`35e30d7` (B1-07), `ca9cf8a`/`f9f8f71`/`eb27bdb` (B1-08), `bd307d8` (B1-09), and the B1-10 commit. Local gates green (`make gen` no-op, vet/staticcheck/govulncheck clean, unit 40/40, security 55/55 `TestSec_*`, all test binaries compile — see the PROGRESS "v1.2 Tier 2 (B1) verification status" bullet); `make test-int` is the CI gate for the B1 `TestInt_*` suites in §10 (no Docker locally). B1-10 also closed two safe review lows (butler `SignTokenContract` fixed fail-closed error messages + `TestCLITokenSignFailClosed`; `tokenflow.Get` ledger-anchor `ref_id`/`kind` check) and assessed the remaining deferred lows (no-gap analysis for the `Sign` agent_key_fp recheck; Docker-only tests deferred for pool-lookup negative branches — `docs/DECISIONS.md` B1-10 row). Deferred items + B2/B3/B4 handoff notes: `docs/DECISIONS.md` (B1-10 row); §12.1 pool-cert CA/domain, per-contract daily cap and plan throughput terms remain owner/B2+ items.

### B2 — v1.2 Tier 2b: prepaid plans, quota drawdown, expiry refunds, throughput guarantee (target 2 weeks; per `docs/superpowers/plans/2026-12-20-v1.2-b2-plans.md`)

B2 lifts the B1 rejection of `kind: "plan"` and ships the full plan lifecycle: signed quota terms (`quota{in,out,cache}`, `valid_days`, `max_concurrency`, `max_context`, server-computed `price`, `overflow_policy: flow | hard_stop`, `throughput_guarantee`), **purchase at Sign** (wallet debit in the sign transaction — no hold; over cap/balance fails closed with an error, no agent approval flow in B2), **quota drawdown in the usage ingest transaction** (no double charge; overflow priced at the contract's flow price, bounded by monthly cap + wallet; hard-stop throttles via the gateway), **expiry pro-rata refund** (`plan.expire` worker settles EVERY overdue plan — the one-shot `refunded_at` guard, not a time bound, makes a long-overdue settlement safe; DESIGN's 24 h is an SLO bound superseded by DECISIONS B2-06(8)), and **decision A's concrete throughput guarantee (owner-confirmed form: benchmark floor + rolling measurement credits)**: the gateway measures per-request `duration_ms`/`ttft_ms`, the worker `plan.guarantee` aggregates completed rolling windows (default 60 min) with ≥ 100k output tokens and credits wallet tiers (10/25/50 %, capped at 50 %) at the window's pro-rata plan fee (DESIGN §4.1; IMPLEMENTATION §6.13/§6.14). All changes are additive: B1 flow contracts, lease contracts/usage/billing/reports/caps and gateway behaviour are unchanged for `lease_id`/`flow` rows; plan rows are isolated by `kind`. Every task touching `internal/billing`, `internal/tokenflow`, `internal/tokencontract`, `nodeagent/gateway` or `api/openapi.yaml` gets a `security-reviewer` PASS before done.

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| B2-01 | Sync DESIGN/IMPLEMENTATION to v1.2 Tier 2b (prepaid plans) + record decision A concrete terms + B2 rulings | `docs/DESIGN.md`, `docs/IMPLEMENTATION.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md` | DESIGN carries the plan body fields + purchase-at-sign lifecycle, quota drawdown/overflow/hard-stop rules, expiry refund formula, guarantee measurement/credit rules, new `plan.*` events, additive plan-state API + CLI plan flags (§8.7); IMPLEMENTATION §5 (0023 DDL), §6.13/§6.14 algorithms, §7 (SI-32), §9 (this table), §10 (B2 suites) updated; DECISIONS decision A concrete terms + B2 rulings recorded |
| B2-02 | Migration 0023 plan schema + pricing measurement fields | `db/migrations/0023_plans.sql`, `tests/migrations_test.go` | `plan_quotas` per §5 (totals/remaining ≥ 0 + `remaining ≤ total` CHECKs, `valid_until`, `max_concurrency`/`max_context` > 0, `overflow_policy IN ('flow','hard_stop')`, price/currency, `throttled`, `refunded_at`/`refund_amount`, guarantee fields) + `usage_batches.duration_ms`/`ttft_ms` (nullable, ≥ 0) + `charges.kind` gains `plan_purchase` + `plan_guarantee_credits` (PK (contract_id, window_start, window_end)); constraint smoke (bad overflow_policy/kind, negative tokens, remaining > total rejected); up/down/up/down clean |
| B2-03 | `internal/tokencontract` plan contract support | `internal/tokencontract/*`, tests, `tests/security/si27_tokencontract_test.go` | lift the B1 plan rejection: `token-contract/2.0` kind plan body with `plan.{quota{in,out,cache}, valid_days, max_concurrency, max_context, price{amount,currency}, overflow_policy, throughput_guarantee{benchmark_id, min_decode_tok_s, max_ttft_ms, window_minutes, credit_tiers}}`; `pricing.usage.price_ref` still present (overflow flow price); Validate exact rules (quota ≥ 0 with in/out > 0, price ≥ 0 and equal to the exact quota × per-1M sum, valid_days ≥ 1, max_concurrency/max_context ≥ 1 with max_context ≤ ctx_in, overflow enum, guarantee floors non-negative/positive from the benchmark, credit_tiers = the standard sorted set, currency = region, spec version); flow behaviour unchanged; cross-spec non-replay remains; SI-27 extended (plan build/validate/tamper/kind guards) |
| B2-04 | Plan creation, purchase at sign, caps + pool keys/sessions | `internal/tokenflow/{service.go,plans.go,plans_test.go}`, `internal/endpointkeys/pool.go` (+tests), `db/queries/{tokenflow,poolkeys,caps}.sql` (+gen), `cmd/api/{tokenflow,poolkeys}.go` + tests, `api/openapi.yaml` (+gen), `internal/pricing` plan price helper, DECISIONS/PROGRESS | `pricing.Catalog.PlanPrice(region, model, recipe, quotaIn/Out/Cache)` exact-decimal quota × per-1M sum (cache at `per_1m_cache`), usage-price validation; `CreatePlan` (agent/wallet/policy/region/recipe/model/benchmark/quota bounds/max_context/overflow enum; draft contract kind plan + event `token_contract.created`; **no wallet debit**); `Sign` plan branch (lessee sig + hash; wallet FOR UPDATE; caps re-check for the purchase — `OVER_PER_LEASE_CAP`/`OVER_MONTHLY_CAP`/`INSUFFICIENT_BALANCE` fail closed, no confirmation in B2; debit + `charges` kind `plan_purchase` + ledger `billing.plan_purchase` + `plan_quotas` row (valid_until = now + valid_days, guarantee fields) + lessor sig + events `plan.signed`/`token_contract.signed`, all atomic; concurrent sign one winner, no double purchase); pool keys `scope_kind='plan'` (a new pool key or rotation for an expired/refunded plan is rejected fail closed — 409 `INVALID_STATE_TRANSITION`; listing and revocation stay available for cleanup); sessions admit signed, unexpired, unrefunded plans + `max_concurrency` under the contract→plan_quotas→endpoint_keys→token_sessions lock order (`NO_CAPACITY` at/over); expired/refunded plan rejects sessions; the desired-state `PoolKeyBinding.Throttled` + gateway 429 `CAP_REACHED` before upstream/metering lands in **B2-05** (inert in B2-04: `plan_quotas.throttled` defaults false and is set only by the B2-05 ingest — DECISIONS B2-04 fix round 1); API: `POST /v1/token-contracts` accepts kind plan (price server-computed, not client-set), `GET` plan state additive (quota remaining/valid_until/throttled/refunded_at/refund_amount/guarantee); additive OpenAPI |
| B2-05 | Plan usage drawdown, overflow flow, hard-stop throttle | `internal/billing/usage_service.go`, `db/queries/{usage,caps,tokenflow}.sql`, `internal/billing/plan_usage_int_test.go`, `internal/tokenflow/...`, gateway/desired state, tests, SI test | ingest plan batch branch (lock order contract→plan_quotas→wallet→agent; stored-contract re-verification incl. platform-signer fail-closed): consume in/out/cache up to remaining per bucket in the SAME tx; no overflow → no charge (prepaid), batch ingested, absorbed 0; overflow + `flow` → exact `ComputeUsageCharge` at `usage.price_ref`, `charged = min(priced, monthly headroom, wallet available)`, absorbed rest, `charges` kind `usage` + ledger `billing.usage`; overflow + `hard_stop` → absorbed, `throttled = true` at zero remaining, events `plan.quota_exhausted`/`plan.throttled` (deduped), desired-state throttle → gateway 429 (residual bounded ≤ 60 s; no clear in B2); monthly cap counts `plan_purchase` + plan overflow (credits/refunds excluded), shared `cap.*` events; reports include plan usage/charges additive; SI-32 (plan quota tx/wallet lock/no double charge/throttle fail-closed) |
| B2-06 | Expiry pro-rata refund worker | `cmd/worker/main.go`, `internal/billing/plan_expiry.go` (+ service methods), `db/queries/{tokenflow,wallet,ledger}.sql`, tests, DECISIONS/PROGRESS | worker `plan.expire` (`PLAN_EXPIRE_INTERVAL` default 5 min, advisory lock `worker:plan.expire`): candidate scan `valid_until <= now AND refunded_at IS NULL` — a lock-free plain SELECT (NO row locks; a scan lock is never held into a settle tx, each settlement re-checks the predicate under its own row locks) — runs OUTSIDE the per-plan settle tx; `refund = price × remaining_weighted / total_weighted` (weights = per-1M component prices, exact decimals, rounded half-away-from-zero to currency minor units; 0 if remaining 0; capped ≤ price); per-plan settle tx (contract FOR UPDATE → plan_quotas FOR UPDATE → wallet FOR UPDATE → agent, then endpoint_keys → token_sessions last): wallet credit + `charges` kind `refund` + ledger `billing.plan_refund` + `plan_quotas` refunded_at/refund_amount/throttled=false + revoke plan pool keys/sessions in the same tx (`token_session.revoked` reason `plan_expired`) + events `plan.expired`/`plan.refunded` + audit; idempotent rerun (no double refund); a late (≤ 60 s metering tail) batch for a settled plan is absorbed on ingest (no drawdown, no charge — the `UpdatePlanQuotasDrawdown` guard `AND refunded_at IS NULL` is the DB backstop); int tests: partial/full/zero exact refund, expired no-traffic full refund, rerun no double, worker lock skip, refund excluded from monthly cap, concurrent workers on one plan → exactly one refund, late batch both policies settle-first (absorbed) vs ingest-first (lowered refund), nil-signer / price-drift / cross-region fail closed, JPY zero-decimal settle, multi-key/multi-session revocation fan-out (forward-looking pin for the per-plan lock order above) |
| B2-07 | Throughput measurement + rolling guarantee credits | `nodeagent/gateway/gateway.go` + tests, `internal/nodes/usage.go`/queries, `internal/billing/plan_guarantee.go` + worker job `plan.guarantee` (+ env interval, advisory lock), `db/queries/tokenflow.sql`, tests, SI/DECISIONS/PROGRESS | gateway measures per metered request `duration_ms` (start→completion) + `ttft_ms` (streaming: first content chunk; non-streaming: response completion) into additive `usage_batches` columns (non-negative bounds; lease/flow paths unchanged, fields optional); worker `plan.guarantee` (default 5 min, lock `worker:plan.guarantee`): completed aligned windows (default 60 min) for active signed plans with guarantee; only windows with ≥ 100k tokens_out (no credit for no/low traffic); `observed_decode_tok_s = tokens_out / (Σ duration_ms/1000)` exact, `observed_ttft_ms` = p95 (nearest-rank); tiers: decode shortfall any → 10 %, ≥ 10 % → 25 %, ≥ 20 % → 50 %; TTFT ratio > 1.1× → 25 %, > 1.25× → 50 %; max of tiers capped at 50 %; `credit = tier % × price × window_minutes / (valid_days × 1440)` rounded to minor units; tx: wallet credit + `charges` kind `credit` + ledger `plan.guarantee_credit` + `plan_guarantee_credits` row (PK dedupe — max one credit per window) + event `plan.guarantee_credit` + audit; idempotent rerun; credits excluded from caps; unit exact math/p95/tiers + int (measurement rows → credit → wallet/ledger/event/dedupe; below threshold no credit; rerun no double) |
| B2-08 | API plan state/reports + worker wiring | `cmd/api/tokenflow.go` plan GET state, reports additive plan rows, `cmd/worker/main.go` jobs wiring/env, tests | `GET /v1/token-contracts/{id}` for plan includes additive plan state (quota remaining, `valid_until`, `throttled`, `refunded_at`, `refund_amount`, `guarantee`); cross-agent 404, no secrets; OpenAPI additive + gen; handler tests. Reports summary/cost/usage include `plan_purchase` charges, plan overflow usage, expiry refunds + guarantee credits (wallet-scoped, typed Money, `source_refs` additive; lease/flow shapes unchanged). Worker env `PLAN_EXPIRE_INTERVAL`/`PLAN_GUARANTEE_INTERVAL` + advisory locks + redacted logging; config tests |
| B2-09 | CLI plan support | `internal/butler/token.go` + tests, maybe `cmd/butler`, docs §10.3 | `butler token contract create` gains `--kind plan --quota-in/--quota-out/--quota-cache --valid-days --max-concurrency --max-context --overflow-policy flow\|hard_stop [--benchmark-id]` (local validation exit 2; signed POST; server-computed price shown in the draft); `token contract sign` uses the local hash/verify (unchanged path); `token contract get` shows plan state/quota; pool key/session commands work unchanged for plan; tests: signed fake for plan create/sign/get, validation, no secret leaks |
| B2-10 | Verification, security review, docs & handoff | `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/IMPLEMENTATION.md` | `make gen` + lint + unit + `tests/security` + repo compile green locally; CI-gated int/migration list recorded (0023, plan lifecycle/purchase, quota drawdown/overflow/throttle, expiry refund, guarantee measurement/credits, reports, CLI); `security-reviewer` PASS on the full B2 diff; B2 rulings + B3/B4 handoff notes (plan top-up/renewal, owner price setting, discounts/coupons, guarantee threshold refinements) recorded |

**B2 status (2026-12-20, B2-10):** B2-01…B2-10 done — DESIGN/IMPLEMENTATION synced to Tier 2b (decision A concrete form: benchmark floor + rolling measurement credits, owner-confirmed); migration 0023 in (plan schema + pricing measurement fields, down cycle pinned); `internal/tokencontract` lifts the B1 plan rejection with the signed `plan` term per DESIGN §4.1 (`BuildPlan` alongside the unchanged flow `Build`; plan terms inside the JCS body hash; SI-27 extended); plan contracts run end to end: server-priced draft create (no money), purchase at sign in ONE locked transaction (catalog price re-match, inline caps re-check, guarded debit, `plan_purchase` charge with window start=end, `billing.plan_purchase` ledger anchor, `plan_quotas` row, both events; concurrent sign one winner), `plan_purchase` in the monthly cap union, plan-aware pool keys (scope from the locked contract kind; expired/refunded plans accept no new keys or rotations — 409) and session admission (`max_concurrency` → 409 `NO_CAPACITY`, expired/refunded → 409, contract→plan_quotas→endpoint_keys→token_sessions lock order); SI-32 pins the B2-04 portion; plan usage now bills: the ingest dispatch routes by contract kind (unlocked pre-read; each branch re-verifies under its own locks — a kind flip fails closed), plan batches draw the quota buckets down per bucket in the same locked transaction as any charge/ledger (SI-31-pinned flow branch untouched, byte-stable), overflow `flow` charges `min(priced at the pinned ref, monthly headroom, wallet available)` with the shared `agent:<id>:month:<ym>` cap scope and `billing.usage` ledger anchor, overflow `hard_stop` is absorbed (no charge, no ledger, absorbed 0) and at zero total remaining flips `throttled` (guarded, once) with `plan.quota_exhausted` (once) + `plan.throttled` (deduped, `plan:<contract_id>` scope) — the billing branch keys on the SIGNED body's overflow policy, cross-checked against the `plan_quotas` row (drift fails closed, SI-32 pin); the desired-state session binding carries `throttled` (pushed on every poll, not sticky — the SI-30-pinned query fragment survives via a correlated subquery) and the gateway answers 429 `CAP_REACHED` to the plan's sessions before slot/upstream/metering (no usage batch for a throttled request); reports add present-conditional `month_to_date.plan_purchase` + per-contract `plan_purchase`/`credits`/`refunds` keys (net formulas unchanged; lease/flow shapes byte-identical); SI-32 extended (10)–(15); plans now settle at expiry: the `plan.expire` worker (default 5 min, advisory lock `worker:plan.expire`) scans lock-free and settles every unsettled plan past `valid_until` in a per-plan tx (contract → plan_quotas → wallet → agent → endpoint_keys → token_sessions) — the signed contract is re-verified and the stored price cross-checked before the one-shot guarded `refunded_at IS NULL` claim (tampered/drifted plans stay unsettled, racing workers settle once, no double refund); the exact pro-rata refund of the unused weighted quota (shared exact-decimal `RoundToMinorUnits` + `math/big` rational division, capped at the signed price) credits the wallet with a `refund` charge (plan-lifetime window) + `billing.plan_refund` ledger anchor + audit only when positive, and ALWAYS marks the plan settled (`throttled` reset) and revokes its pool keys + live sessions in the same tx, emitting `plan.expired` + `plan.refunded` for every settlement including a zero refund (DESIGN §6.3) — SI-33 pins it, and refunds stay out of the monthly cap union; B2-06 fix (security round): a late ≤ 60 s metering-tail batch for an already-settled plan is absorbed on ingest — no quota drawdown, no charge for either overflow policy (the `UpdatePlanQuotasDrawdown` guard `AND refunded_at IS NULL` is the DB backstop), so it can never double-refund, grant free in-quota tokens, or charge overflow on already-refunded quota (a batch ingested before the settle instead draws down and lowers the refund); the settle now also fails closed on plan-currency drift and quota-total/remaining drift vs the signed body; B2-06 fix round 2: the absorbed-tail branch COMMITS ITS OWN transaction before returning (the missing commit left the batch mark to the caller's deferred rollback — the batch would have stayed pending forever; SI-32 pins mark → commit → return), the settle drift guards are pinned (SI-33(10) static + int tamper tests; the `UpdatePlanQuotasDrawdown` `AND refunded_at IS NULL` guard pinned in SI-32 + a direct int test), a nil-signer ingest of a settled plan's late batch fails closed at verification (batch stays pending; a later healthy tick absorbs it), and the fail-closed settle/ingest tests clean up their sweep-visible rows (`cleanupPlanContractRows`) so a shared TEST_DATABASE_URL pool is not poisoned; B2-07 throughput measurement + guarantee credits: the node gateway measures per metered request duration_ms (start → completion: non-streaming fully reads the body, streaming reads the final chunk) and ttft_ms (streaming: first SSE data: content event — not [DONE], not the final usage chunk; non-streaming: completion, i.e. equal to the duration; clamped ≤ duration) on its own clock; the samples are additive usage_batches columns (0023 nullable: 0 = not measured → NULL; UsageBatch/UsageBatchInput fields additive — lease/flow paths omit them, unchanged) and node submissions fail closed on the UsageBatchInput.Validate bounds (≥ 0, ≤ batch window length, ttft ≤ duration); the worker plan.guarantee (PLAN_GUARANTEE_INTERVAL default 5 min, advisory lock worker:plan.guarantee) scans candidates lock-free (valid_until > now AND refunded_at IS NULL, both guarantee floors set), aggregates per plan at most the most recent 24 h of completed aligned windows (W = signed guarantee_window_minutes, default 60; INGESTED rows only — a stuck pending batch can neither create nor suppress a credit; a batch counts only in the aligned window it fits fully inside — a straddling batch counts in neither) and, only for windows with ≥ 100k tokens_out, computes the exact tiers (decode shortfall 1 − observed/min as big.Rat: any → 10, ≥ 10 % → 25, ≥ 20 % → 50; TTFT ratio STRICT > 1.1× / > 1.25× → 25/50 by exact cross-multiplication; p95 nearest-rank on sorted exact decimals) and credits each breached window in one transaction (contract → plan_quotas → wallet → agent; shared signed-contract re-verification; stored plan_quotas guarantee-field drift vs the signed body fails closed before any write; metrics re-derived under the lock; ledger anchor plan.guarantee_credit appended BEFORE the PK-deduped claim InsertPlanGuaranteeCredit — the one-shot idempotency AND concurrency detector; wallet credit + charges kind credit (contract-owned, NULL lease, window = the guarantee window; the kind stays out of the monthly cap union — AUDIT-M2) only when credit > 0; the plan.guarantee_credit event + audit are written even for a zero-amount credit — a breach tier that rounds to 0.00 still marks the window evaluated (claim row + anchor + event) but moves no money and opens no charge row, the plan_expiry zero-refund precedent); reruns and racing workers credit each window exactly once (the PK claim, not the 24 h catch-up bound, is what keeps long gaps safe); a per-plan/per-window failure reports an error without poisoning the healthy plans; SI-34 (8 static pins) + 7 CI-gated TestInt_PlanGuarantee* (50 % credit on the 28.00/30-day plan, exact-10 %-shortfall boundary, below-threshold + healthy no-credit, zero-rounding audit row, two windows, pending batch ignored, expired plan not a candidate, 4 racing workers one credit, floor drift fails closed) + gateway measure_test.go (streaming ttft < duration; non-streaming ttft == duration) + nodes usage_validate_test.go (measurement bounds fail closed); B2-08 plan state exposure + report figures: `plan_state.guarantee` completes the DESIGN §4.1 shape (`benchmark_id` + `credit_tiers` from the VERIFIED signed body — the numeric floors stay row-sourced; NO `price` field — DESIGN §10.1 field list; OpenAPI additive-only), cost report `totals.plan_purchase` is PRESENT-CONDITIONAL (net formula unchanged; lease/flow-only output byte-identical — existing goldens pass unchanged), the markdown plan rows/columns are present-conditional (`n/a` for absent cells), `TestInt_ReportsPlanContractInclusion` (CI) pins the wallet-scoped figures with EXACT `ledger:cn-gd:N` source_refs and the SLA credits section stays lease-only (a guarantee credit never appears there); the guarantee scan cross-checks the STORED `plan_quotas` floors against the verified signed body lock-free (a floor tampered DOWN can no longer silently suppress an owed credit — `TestInt_PlanGuaranteeDownwardFloorDriftFailsClosed`), `guaranteeWindowEvals` fails CLOSED on invariant-violating rows (a dropped row can change the tier), the gateway `ttft_ms` stamp moved to READ time (client backpressure cannot inflate the sample — `TestGatewayTTFTUnaffectedByClientBackpressure`), and the documented rollout order is control-plane-first (additive-and-optional measurement fields end to end — DECISIONS B2-08(8)); B2-09 CLI plan support: `butler token contract create --kind plan` + plan flags (local validation exit 2 before any request; the signed POST carries the plan term with NO price field — the price is server-computed and signed in), the sign hash recomputes over the RAW fetched `contract` bytes (the generated API view stored the guarantee floors as `float32` in token-contract/1.0; token-contract/2.0 carries exact decimal strings end to end per the owner scheme-C ruling — DECISIONS B2-09(1); the existing fail-closed messages/exit codes now cover plan bodies), md output is section-additive with a state-aware `## Plan term (draft|signed)` heading (the B2-10 heading fix — drafts are not signed yet) + `## Plan state`; flow CLI output byte-identical; B2-10 verification: all local gates green (the PROGRESS "v1.2 Tier 2b (B2) verification status" bullet carries the exact outputs + the full CI-gated test list), safe review-ledger lows fixed (plan-state `credit_tiers` non-null wire pin, `TestInt_GetSignedPlanWithoutQuotasFailsClosed` CI int test, `TestInt_ReportsPlanContractInclusion` shared-pool cleanup, `cleanupPlanContractRows` charges/`plan_guarantee_credits` FK hygiene, the `plan.quota_exhausted` hard_stop qualifier in the code comment + DESIGN §6.3, the draft md heading, DESIGN §0.2 intro / 24 h SLO wording, DECISIONS Get hash-only + CLI output wording, the §6.12 caps-union note), the ledger kind naming ruling + deferred items recorded (DECISIONS B2-10 row). **B2-01…B2-10 done — B2 complete.** The whole-B2 independent `security-reviewer` review is owed to the controller after B2-10 (no subagents this session; per-task self-reviews are recorded in the B2-04…B2-09 rows).

### B3 — v1.2 Tier 3: lessor supply, sale calendar, drain, reputation, retirement, owner revenue (target 2 weeks; per `docs/superpowers/plans/2026-12-20-v1.2-b3-lessors.md`)

B3 adds machine-owner (lessor) supply on top of B1/B2: decision L (owner-confirmed: lessor = existing `users` + a `lessor` role, not a new principal) and decision C (owner-confirmed: the platform sets the price, the owner gets a configurable share — default 70 %, exact decimal) take effect here. Owners onboard with a public profile (display name + hardware summary marked `untrusted: true`), own nodes (`nodes.owner_id`), declare a **sale calendar** (weekly + ad-hoc self-use windows; min lead time default 24 h configurable; 1 h granularity) that admission (lease create/sign, token session creation, the future B4 router) respects, with a platform-driven **drain handshake** before self-use (lead default 15 min; in-flight requests finish); declared sale windows **≥ 4 h** are sold as **short-slot whole-node rentals reusing the lease contract**; **reputation** is recomputed from objective supply events over a 30-day window; **retirement** is 30-day notice → `node.retiring` → migration offers + frpc/cert revocation at effective; every billable charge on an owner node splits owner/platform in the **SAME transaction** (exact decimal, append-only per-owner account + `ledger_entries.owner_id` index; reversals may drive the owner balance negative as a tracked liability); reports gain `?group_by=lessor`; **payouts stay a stub** (no rails, no real money). All changes are additive: lease/flow/plan money paths, gateway and the `/v1` shapes are unchanged for rows without an owner (`nodes.owner_id NULL` = platform node = today's behaviour). Every task touching `internal/lessor`, `internal/billing`, `internal/ledger`, `internal/nodes`, `internal/endpointkeys`, `nodeagent/gateway` or `api/openapi.yaml` gets a `security-reviewer` PASS before done.

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| B3-01 | Sync DESIGN/IMPLEMENTATION to v1.2 Tier 3 (lessor supply) + record decisions C/L/B concrete rules | `docs/DESIGN.md`, `docs/IMPLEMENTATION.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md` | DESIGN carries the §0.3 Tier 3 table (lessor profile/ownership, sale calendar + min lead time, drain handshake, short-slot threshold, reputation, retirement, revenue split C, owner console, events, additive API/CLI); IMPLEMENTATION §5 (0024 DDL), §6.15/§6.16/§6.17 algorithms, §9 (this table), §10 (B3 suites) updated; DECISIONS B3-01 rows with the concrete C/L/B defaults/rulings (min lead 24 h configurable, granularity 1 h, short slot 4 h, owner share 70 % bps, reputation window 30 d, retirement 30 d, drain lead 15 m, payout stub, admin audit separate) |
| B3-02 | Migration 0024 lessor/supply schema | `db/migrations/0024_lessors.sql`, `tests/migrations_test.go` | per §5: `user_roles` (PK (user_id, role), role IN ('lessor','admin')); `lessor_profiles` (PK user_id, display_name NOT NULL, region, status pending/active/suspended, hardware_summary, `reputation_score` + `uptime_pct` numeric CHECK 0..100 nullable — B3-06 worker-maintained; the public profile's `recipes`/`price` are deliberately NOT columns — derived read-time, §6.15), timestamps; `nodes.owner_id` nullable + index (owner_id, region_id) (platform nodes stay NULL); `node_availability` (kind weekly/self_use/sold, weekday 0..6, start_local/end_local time, starts_at/ends_at timestamptz, status declared/draining/drained/active/cancelled, min_lead_hours, window-validity CHECK) + node/time indexes; `lessor_reputation_events` (kind lead_time/accuracy/no_show/violation, delta numeric, ref_id); `lessor_accounts` (PK (owner_id, region_id, currency), balance numeric(20,6) DEFAULT 0 — **no zero floor**: reversals are tracked liabilities, §6.16); `ledger_entries.owner_id` nullable + index (owner_id, region_id, seq) (append-only trigger unchanged, no backfill); `payouts` stub (status pending/paid/failed, no rails); `node_retirements` (PK node_id, announced_at, effective_at, status notice/retiring/retired); constraint smoke (bad kind/status/weekday, window validity, account shape, ledger index); up/down/up/down clean (guarded down) |
| B3-03 | Lessor identity, onboarding, profiles + owner-control authz | `internal/lessor/{service.go,profiles.go,…}`, `api/openapi.yaml` (+gen), `cmd/api` wiring, `tests/security/si35_*.go` | `Apply` (signed + Idempotency-Key; pending profile + `lessor.proposed`), `ApproveOnboarding` (human_token/passkey bound to the confirmation — agent credentials cannot approve, hard rule 3; role grant + profile `active` in one tx; audit/admin log; `lessor.onboarded`), `UpdateProfile` (display name/hardware summary — public output carries `untrusted: true`; `lessor.profile.updated`), `GetPublicProfile` (catalog-style public read: stored fields — `untrusted: true` display name/hardware summary, region, status, `reputation_score`/`uptime_pct` — + derived read-time `recipes` (union of the catalog recipes of the owner's active, non-retiring nodes' node_class in the profile region — never stored) + `price` (platform list price from the pricing catalog, decision C; no active nodes → `recipes = []` / `price = null`)), `GetOwnerRevenue` (`GET /v1/lessors/me/revenue` — signed owner auth, the acting user's own profile, non-lessor 404 no oracle: balance per region/currency + accrual/reversal by month), `AssignNode` (existing node registration claims owner_id only when the lessor role is active, node region == profile region, §9.3 community rules enforced at onboarding), `ListNodesForOwner`; additive API paths (§10.1); **SI-35**: agent cannot approve onboarding/role grant, untrusted marking present (SI-19 extended), cross-owner 404 no oracle, no secret/agent text on approval pages (SI-15 extended) |
| B3-04 | Sale calendar, self-use declaration, drain admission | `internal/lessor/{calendar.go,service.go,calendar_test.go,lessor_int_test.go}`, `internal/db/lessor.go`, `db/queries/{lessor,nodes}.sql` (+gen), `internal/nodes/{drain.go,control.go,registry.go,usage.go,fake.go}`, `internal/lease/renewal.go`, `internal/tokenflow/sessions.go`, `nodeagent/gateway/gateway.go`, `cmd/{api,worker,nodeagent}`, `internal/apierr`, `api/openapi.yaml` (+gen), `tests/security/si36_calendar_test.go` (+si35/si21 stub updates), docs | owner-only calendar writes (weekly wall-clock + ad-hoc self_use/sold; 1 h aligned; min lead 24 h default with per-row override; overlap + lead re-checked under the node row lock; cancel locks at the lead boundary; cross-owner/region 404 no oracle); the shared §6.15 fail-closed `AdmissionCheck` predicate (allowed/self_use/drain/lead/no_capacity, platform short-circuit) wired into lease renewal (hard 409 `NO_CAPACITY`, never `pending_confirmation`; skippable in the renewal job; a blocked lease stays `signed` and is skipped, never a client error), token session creation (per-node gate, 409 `NO_CAPACITY`) and the node desired state (`NodeState.Drain{WindowID, Deadline}` carriage on lease AND pool paths); the `calendar.drain` worker (default 1 min `CALENDAR_DRAIN_INTERVAL`, advisory lock `worker:calendar.drain`, `CALENDAR_DRAIN_LEAD` default 15 min): guarded declared→draining→active→cancelled transitions with platform-scoped events + owner audit, idempotent; nodeagent drain reconciliation (desired-state flip → gateway `SetDraining` + `POST /node/v1/drain-complete`, flag cleared only by a fresh desired state); the gateway 503 `NODE_DRAINING` gate (post-auth, once per request, all valid keys, no upstream/metering, in-flight finish); the strict `drain-complete` control route (mTLS cert identity, no body fields, `drained`/`no_active_drain` ack); undeclared self-use → ONE deduped `violation` reputation event (delta −10, ref = batch) + `node.undeclared_self_use` event + audit, no drain; OpenAPI additive (3 calendar routes + `NODE_DRAINING` + window schemas); **SI-36** |
| B3-05 | Short-slot whole-node rentals on the calendar | lease create/quote node selection, `internal/lease` calendar checks, tests | a declared sale window **≥ 4 h** (threshold ruling) on an owner node is sellable as a short-slot whole-node rental reusing the lease contract: the requested period must fit the declared window (node/region/class), proration at the existing min-billable-hour rule, hold at the pro-rated list rate (caps in the same tx — hard rule 2); renewal respects the calendar (a renewal colliding a self-use window fails the same way as a new create); reject if the window is occupied/self_use/drain/inside lead; platform nodes unchanged |
| B3-06 | Lessor reputation events + recompute worker | `internal/lessor/reputation.go`, worker job `lessor.reputation` (interval env, advisory lock), `db/queries/*.sql`, API profile fields, tests | record reputation events from objective inputs: `lead_time` (self-use started/ended within the declared window), `accuracy` (drain/availability accuracy), `no_show` (failed drain/availability), `violation` (undeclared self-use; admin disputes) — each row's `delta` = the fixed weight of its kind, written at record time (weights: `lead_time`/`accuracy` +1, `no_show` −5, `violation` −10 — DECISIONS B3-01 fix round 1); worker recomputes FROM SCRATCH per tick (default 15 min, advisory lock `worker:lessor.reputation`) over the trailing **30-day** window (`created_at >= now − 30d`, worker-tick clock; deterministic, idempotent, exact): `raw = Σ delta` per owner (and per owner+node for the B4 ranking input); `reputation_score = MIN(100, MAX(0, raw))` → `lessor_profiles.reputation_score`; tier derived read-time, never stored (A ≥ 90, B ≥ 70, C ≥ 50, D ≥ 30, E < 30 — no events → 0/E: no history = no reputation); `uptime_pct = 100 × available_seconds ÷ declared_seconds` over the same window (declared sellable seconds = expanded weekly + `sold` windows; available = not offline per platform probe + not a no_show drain; NULL when no declared sellable seconds — no uptime claim without history) → `lessor_profiles.uptime_pct`; exposed on the public profile (`GET /v1/lessors/{id}`); does not alter money history and never changes the revenue share (flat `OWNER_REVENUE_SHARE_BPS` — DECISIONS fix round 1); a B4 ranking input only (no admission override in B3 beyond the existing calendar/admission); audit on admin disputes |
| B3-07 | Node retirement workflow | `internal/lessor/retirement.go`, worker job `node.retire` (interval, advisory lock), node control/tunnel credential revocation, API `POST /v1/lessors/nodes/{id}/retire`, tests, SI pins | owner request (signed + Idempotency-Key): server computes `effective_at = now + 30 d` (emergency admin shortening = separate audited admin action), `node_retirements` row + `node.retiring` event + audit; during notice: no new admission (lease/session/plan — the §6.15 predicate + pool deployment exclusion), active leases keep running; at effective: migration offers for active leases in the same region (reuse `lease.migration_offered`), frpc credentials + node cert revoked, node disabled, pool deployments on it disabled (guarded, rows kept), its endpoint keys/sessions cascade-revoked, status `retired`; idempotent worker; no un-retire route exists in B3 (the absence is pinned by SI-38 — the only post-notice modification is the audited admin emergency shortening); **SI-38**: no admission on retiring node, revocation fan-out, idempotent |
| B3-08 | Revenue accounting + per-owner billing/reports + payout stub | `internal/billing/revenue.go` (or `internal/lessor/revenue.go`), ledger owner-index queries, rental/usage billing hooks (lease/flow/plan), worker payout stub, reports `?group_by=lessor` + per-owner lines, tests, SI test | `owner_amount = round(charged × share_bps / 10000)` to currency minor units (exact decimal, `OWNER_REVENUE_SHARE_BPS` server config 0..10000, default 7000), `platform_amount = charged − owner_amount`; split in the SAME tx as the charge (hourly settlement + flow/plan overflow): ledger `owner.revenue_accrual` (owner_id set, ref = charge) + `lessor_accounts.balance += owner_amount` under row lock; refunds/credits reverse the owner share via `owner.revenue_reversal` (same rounding on the reversed amount; balance may go negative — tracked liability); absorbed/unbilled amounts accrue nothing (no double count); renter wallet untouched; platform nodes (owner_id NULL) accrue nothing; reports: `GET /v1/reports/usage?group_by=lessor` / `cost?group_by=lessor` + additive per-owner lines on owner-attributed rows (display name `untrusted: true`, exact Money, `source_refs`; byte-identical when no owner rows); owner-scoped revenue read `GET /v1/lessors/me/revenue` (signed owner auth, the acting user's own profile, non-lessor 404 no oracle: balance + accrual/reversal by month, region/currency isolated; `butler lessor revenue` + the owner console use it); `PayoutRail` interface + `Stub` (records `payouts` row `pending` + `payout.requested`; no rails, no real money, no automatic debit of the owner balance); **SI-39**: owner revenue tx atomicity/rounding, reversal math, cross-region/owner isolation, payout stub no real movement |
| B3-09 | Owner console + audited admin actions + CLI | approval web / owner console routes (server-rendered, passkey session), admin audit separation, `internal/butler/lessor.go` + tests, docs §10.3, handler tests | owner console (passkey auth reusing the human-identity session; server-side data only — hard rule 8): profile, nodes, calendar/self-use, retirement, revenue, payout stub request; every admin/owner money action (approve/deny onboarding, suspend, dispute/reputation adjustment, payout stub request) logged to `audit_log` one by one with distinct action names, separate from usage logs; CSRF/CSP; no agent text on the pages; `butler lessor apply|profile|nodes|calendar|retire|revenue` (signed + Idempotency-Key writes; revenue = owner-scoped read); SI pins: approval separation (agent credentials cannot approve — hard rule 3), audit separation, `untrusted` flags |
| B3-10 | Verification, security review, docs & handoff | `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/IMPLEMENTATION.md` | `make gen` + lint + unit + `tests/security` + repo compile green locally; CI-gated int/migration list recorded (0024, onboarding/profile/ownership, calendar/admission/drain, short-slot rental, reputation, retirement, owner revenue split/reversal/reports, payout stub, owner console); `security-reviewer` PASS on the full B3 diff; B3 rulings + B4 handoff notes (strategy routing ranking consumes reputation; real payouts/tax/compliance; owner-set pricing) recorded |

**B3 status (2026-12-21, B3-10):** B3-01 done (docs synced to Tier 3); B3-02 done (migration 0024 lessor/supply schema, guarded down); B3-03 done (lessor onboarding — `Apply` + human_token-bound `ApproveOnboarding` granting the role and activating the profile in one tx — plus profiles with untrusted public fields, node claim/ownership and the owner revenue read; migration 0025 widens the confirmation kind CHECK, guarded down; SI-35); B3-04 done (sale calendar + self-use drain + admission — owner-only weekly/ad-hoc `self_use`/`sold` windows with 1 h alignment, the authoritative overlap/lead re-checks under the node row lock and the lead-boundary cancel lock, the shared §6.15 fail-closed admission predicate (platform short-circuit) wired into lease renewal (hard 409 `NO_CAPACITY`, never `pending_confirmation`), token session creation (per-node gate) and the node desired-state drain carriage, the `calendar.drain` worker with its guarded idempotent transitions + platform events/owner audit, the nodeagent drain reconciliation, the gateway 503 `NODE_DRAINING` gate (post-auth, all valid keys, no upstream/metering, in-flight finish) and the strict cert-identity `drain-complete` control route, undeclared self-use as ONE deduped `violation` reputation event — SI-36); B3-05 done (short-slot whole-node rentals — the additive `start` + `period_hours` (exactly one of `period_days`/`period_hours`) on create/quote; below-threshold (`< LEASE_MIN_SLOT_HOURS`, default 4 h) / mis-shaped slots are 400 `INVALID_INPUT` at the boundary (calendar never an oracle) while a no-capacity slot is a HARD 409 `NO_CAPACITY` at create AND sign (lock-free in-tx pre-check over owned declared sellable windows, after the agent/wallet locks, before caps — hard rule 2 caps stay same-tx; the authoritative double-booking gate stays the heartbeat pickup under the node row lock: partly-elapsed window or overlapping lease → deterministic skip, stays signed — then resolved by the lease timer (signed → failed, prepay hold released in full, no charge; B3-05 fix round 1); migration 0026 `leases.period_hours` (NULL or ≥ 1, guarded down); signed `lease-contract/1.3` `term.period_hours` (only 1.3 may carry it; stored 1.1/1.2 bodies byte-identical — SI-12 pin extended to triple acceptance); the hold at the `pricing.SlotHold` pro-rated list rate (same operation order as `billing.HourlyCharge`); renewal extends by the SAME H under the B3-04 gate (calendar collision = hard 409 `NO_CAPACITY` / `RENEWAL_CALENDAR_BLOCKED`); REST only — MCP + butler stay day-based; SI-37; B3-07→SI-38, B3-08→SI-39 renumber (docs-only, DECISIONS B3-05(10)); the DECISIONS B3-05 ruling row); B3-06 done (lessor reputation events + the 15-min from-scratch recompute worker — the fixed (eventType, pre-transition status) mapping recorded in the drain transition tx, 30-day window, exact-decimal clamped score + uptime, guarded no-change write; DECISIONS B3-06); B3-07 done (node retirement — body-less `POST /v1/lessors/nodes/{node_id}/retire` with the server-computed `effective_at = now + 30 d` (`NODE_RETIREMENT_NOTICE_DAYS`), the no-oracle 404 family + in-flight 409, no admission during notice (the §6.15 retiring predicate + the pool-deployment listing exclusion) while active leases keep running, the `node.retire` worker (advisory lock `worker:node.retire`, default 5 m) running the effective-time fan-out in ONE idempotent transaction (same-region migration offers, node disabled, pool deployment disabled, lease endpoint keys + live token sessions cascade-revoked, row closed `retired`, `node.retired` event) — no un-retire route; SI-38; DECISIONS B3-07); B3-08 done (owner revenue accounting — `internal/billing/revenue.go`: the split is ONE exact rational division `round(charged × share_bps/10000)` half-away-from-zero to the currency's minor units and the platform keeps the RESIDUAL (`charged − owner`), so owner + platform == charged exactly (no second rounding; SI-1 float-free); every billable money path on an owned node attributes in the SAME transaction as the charge — `settleLeaseInTx` (rental_hour), `ingestUsageBatch`/`ingestFlowUsageBatch` (usage), `ingestPlanUsageBatch` (the CHARGED overflow only — the quota portion is prepaid and never attributed) and `settlePeriod` (SLA credit → `owner.revenue_reversal`, the same rounding on the reversed amount, ref = the credit charge id) — each after the renter-side ledger append (advisory lock already held) with the `lessor_accounts` upsert as the last lock; only the charged amount accrues (absorbed/unbilled were never money), a zero share/amount or a platform/unassigned node is an ok=false no-op (renter billing is never blocked by attribution; a missing node row fails closed), and prepaid plan money (plan_purchase, expiry refund, guarantee credit) is never attributed or reversed (no node accrual exists to reverse — DECISIONS B3-08); ledger entries carry `owner_id` (additive-nullable `sqlc.narg`, NOT part of the entry hash — pre-B3 chains verify unchanged) with a bare-decimal body (`owner_amount` — the B3-03 read sums `body->>'owner_amount'::numeric` by region-local month); the owner entry's seq is deliberately NOT in `Settlement.LedgerSeqs` (renter money movement only); `lessor_accounts.balance` has NO zero floor (reversals drive it negative — tracked owner liability; 0024 has no CHECK, the upsert is a plain `balance += delta`); the share is server-owned: `OWNER_REVENUE_SHARE_BPS` (default 7000, 0..10000, both endpoints legal) read at each process entry point and passed explicitly into the billing/lease/SLA configs (zero is never re-defaulted); reports: additive `?group_by=lessor` on the usage + cost operations ONLY (enum `[lessor]`, any other value/type a 400) — the `by_lessor` section (exact Money + source_refs + the display name in an `untrusted: true` note, hard rule 7) appears only when requested AND owner rows exist, while the additive per-owner line on owner-attributed `by_lease`/`by_contract` rows is present with or without the parameter — no-owner wallets stay byte-identical; `PayoutRail` interface + `PayoutStub` (one `payouts` row hardcoded `'pending'` + `payout.requested` event + audit in one tx — never touching the account/ledger/wallets; NO statement transitions a payout out of `pending`, NO payout worker job, NO API payout route in B3-08 — B3-09 wires the owner-console route); SI-39 (7 static pins) + unit (exact split/rounding table 0/7000/10000 bps, tiny amounts, half-away, CNY/JPY/KWD, bare-decimal body pin) + CI-gated int (`TestInt_OwnerRevenueAccrualOnOwnedNode`, `TestInt_OwnerRevenueUnassignedAndPlatformNodesAccruesNothing`, `TestInt_LessorAccountBalanceNoZeroFloor`, `TestInt_SLAOwnerRevenueReversal`, `TestInt_ReportsGroupByLessor`); DECISIONS B3-08); B3-09 done (lessor owner console + audited admin actions + butler CLI — **the console is a HUMAN surface**: new server-rendered routes in the approval-web server (`internal/approval`) reusing the existing passkey session (`ql_session` cookie, SameSite Strict) + human identity — NO agent-signature verification anywhere in the console code path (hard rule 3), CSRF on every console POST, CSP + `X-Frame-Options: DENY`, pages render server-side data only (hard rule 8: no agent text except the registered agent display name on the admin listing — HTML-escaped, labelled "agent-supplied"); **owner isolation**: every owner read gates on the profile FIRST (non-lessor = the no-oracle `ErrProfileNotFound`; another owner's rows are simply absent from the owner-scoped queries), every owner write resolves the owner's OWN region wallet from the profile region (`GetOwnerWalletByRegion` — never a form field) and scopes its event to it with `AgentID` EMPTY (a human session has no agent wallet); pages: profile (the derived public view), owned nodes (+ a BODY-LESS retirement REQUEST — effective_at stays server-computed, §6.17), calendar (declare/cancel self-use — the same store tx + lead-boundary lock as the agent path, SI-36), revenue (+ the payout stub request — ONE server-issued `co_` Idempotency-Key per rendered revenue form in a hidden `payout_idem` field); **the four admin actions are human passkey-only** — onboarding deny, suspend lessor, emergency node-retirement shortening (a whole-DAYS count 0..365, `new = now + days·24h` computed server-side — never a client timestamp; the guarded UPDATE pins new strictly earlier than old, old still in the future, new >= now), dispute/reputation adjustment — each behind a passkey step-up (the `console_action` ceremony: BEGIN binds the acting admin + action + target to the ceremony; FINISH re-validates the ceremony (kind, same session user, same action) BEFORE `FinishAssertion` and RE-CHECKS the admin role at finish — a step-up begun before a role revocation does not run), and each is ONE db transaction = exactly one event + one audit row whose principal is the ACTING ADMIN with pairwise-distinct action names (`lessor.onboarding_denied` / `lessor.suspended` / `node.retirement_shortened` / `lessor.reputation_disputed` — DECISIONS B3-01 ruling 8); every `Admin*` service method fails closed on the role check as its FIRST statement (`ErrNotAdmin` before ANY store read or mutation); **migration 0027**: `payouts.idempotency_key` (nullable — pre-0027 NULL keys never collide) + the UNIQUE `payouts_owner_idem_idx (owner_id, idempotency_key)` — the payout stub dedupes IN THE DATABASE (fast-path read returns the recorded row; a racing insert surfaces as a 23505 on the index and is answered by RE-READING the recorded row — one row per (owner, key), never a 500, never a second row; the stub still moves no money and the `/v1` spec still never mentions payouts — SI-39(e) stays green, `api/openapi.yaml` untouched) + `rejected` on `lessor_profiles.status` (guarded down restores the three-value CHECK only when no `rejected` rows exist, like 0025): the deny tx marks the confirmation `denied` (kind-pinned, guarded) + the profile `rejected` (guarded, one winner), and a re-Apply RE-OPENS a rejected profile (guarded `rejected → pending`, one winner — a racing re-apply loses with the same no-oracle `ErrAlreadyLessor`); **B3-08 low fixes**: the dispute audit principal is now the acting admin (`AdminID` required on `lessor.DisputeParams`, fail-closed on blank) and `ListWalletLeaseNodeOwners` is WINDOW-scoped (`le.created_at` in the report window — a lease with no in-window owner accrual/reversal rows has no per-lease owner line); **`butler lessor` CLI** (DESIGN §10.3): `apply|profile|nodes|calendar|retire|revenue` — signed writes with a FRESH per-agent Idempotency-Key per write (`<agent_id>:<uuidv7>` — a rerun is a new request, never a replay), `apply` exits 3 (pending passkey confirmation — the /confirm URI is shown; the human approve/deny paths are the only ones), `retire` is body-less, reads render JSON + markdown with the agent-supplied fields labelled `untrusted` (hard rule 7) and no secrets; **SI-40** (7 static pins) + approval console handler units + butler CLI units + lessor console service units + CI-gated int (the dispute audit principal; the 0027 up/down migration smoke); DECISIONS B3-09); B3-10 done (verification + docs closeout — local gates green with the exact outputs in the PROGRESS B3-10 row and the "v1.2 Tier 3 (B3) verification status" bullet; safe review-ledger lows fixed — the real gofmt violation, the dead declare-on-retiring flag, the env-config tests and the console adapter test; the CI-gated B3 test list + deferred items recorded in PROGRESS/DECISIONS; the independent whole-B3 `security-reviewer` review is owed to the controller — no subagents this session). Decisions C (platform price + owner share) and L (`users` + `lessor` role) are owner-confirmed (DECISIONS B1-01 rows); the concrete B3 defaults/rulings (min lead 24 h configurable, 1 h granularity, short slot 4 h, owner share 70 % default configurable bps, reputation 30 d, retirement 30 d, drain lead 15 m, payout stub, admin audit separate) are recorded in the DECISIONS B3-01 row.

### B4 — v1.2 Tier 4: strategy routing, comparison reports, user benchmarks (C-6), market data (C-7) (target 2 weeks; per `docs/superpowers/plans/2026-12-20-v1.2-b4-routing.md`)

B4 adds the routing brain on top of B1 session resolution, B2 plans and B3 lessor supply: **decision D2 (owner-confirmed: session-sticky default — one deployment per session; per-request ranking is the deferred opt-in, out of scope for B4 v1)** takes effect as `internal/router` — a pure admission-first ranking service (admission per §6.18 step 1 reuses the B3 §6.15 calendar predicate + the B3-07 retiring predicate + the §9.3 confidential gate; ranking per §6.18 step 2 with the exact-decimal strategy scores, pinned weights and the deployment-id tie-break). `POST /v1/token/sessions` gains an additive `strategy` (default `cheapest`) + response `strategy`/`score_components`/`reasons`; B1's order-by-id first-deployment pick is superseded by `cheapest` ranking (deterministic; B1's session tests update to the new order). **Comparison reports** (§6.19) reuse `cost_per_1k_tokens` (C-3) + the C-7 baseline (cited source/as-of, stale/missing never silently mixed). **C-6 user benchmarks** (§6.20): signed + idempotent submission for existing catalog node class/recipe/method, `BenchmarkRunner` interface stub (records without executing — no untrusted code/model), immutable `benchmarks` record (0028: `engine_image`/`node_id`/`source`), freshness-gated router input. **C-7 market data** (§6.20): versioned `market_price_refs` (0028) behind a stubbed `MarketDataSource` (no live scraping/API keys), public `GET /v1/catalog/market-data?region=`, report baseline citations — reference data only, never a billing input. No protocol/TLS changes (hard rule 11 preserved); no money-path changes (flow/plan billing, caps and attribution unchanged); reputation never changes the revenue share. All `/v1` changes are additive (A0 freeze: fields/params only). Every task touching `internal/router`, `internal/tokenflow`, `internal/reports`, `internal/nodes`, `db/queries`, `api/openapi.yaml` or `cmd/*` gets a `security-reviewer` PASS before done.

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| B4-01 | Sync DESIGN/IMPLEMENTATION to v1.2 Tier 4 + record decision D2 concrete rules | `docs/DESIGN.md`, `docs/IMPLEMENTATION.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md` | DESIGN carries the §0.4 Tier 4 table (strategies + exact semantics, admission-before-ranking criteria incl. §9.3 confidential, session-sticky default + additive `strategy` on session create + response `strategy`/`score_components`/`reasons`, comparison report endpoint + fields, C-6 `POST /v1/benchmarks/run` + immutable record + runner interface stub, C-7 `GET /v1/catalog/market-data?region=` versioned reference prices, events `benchmark.submitted`/`benchmark.recorded`/`market_data.updated`/`route.selected`, untrusted flags, out-of-scope incl. per-request opt-in); IMPLEMENTATION §5 (0028 DDL), §6.18 router algorithm (admission order, exact ranking formulas/weights/tie-breakers, session-tx integration), §6.19 comparison reports, §6.20 C-6/C-7, §9 (this table), §10 (B4 suites) updated; DECISIONS B4-01 rows with the concrete D2 rulings (session-sticky one-deployment-per-session + per-request opt-in scope deferred, exact strategy formulas/weights/defaults, benchmark freshness threshold, market-data stub/versioning/citation rules, C-6 runner stub/no execution, no revenue-share change) |
| B4-02 | `internal/router` + session routing integration | `internal/router/{router.go,score.go,store.go,…}` + unit/table tests, `internal/tokenflow/sessions.go` (session creation uses the router), `db/queries/*.sql` (+gen), `api/openapi.yaml` (+gen), `cmd/api`, `tests/security/si41_router_test.go`, docs | `SelectDeployment(ctx, SelectInput{Region, RecipeID, Model, Strategy, ContractKind, PlanState, DataClass, Now})` per §6.18: admission first (active pool deployments; region/recipe/model exact; NOT retiring; §6.15 calendar `allowed`; plan serviceable on the locked plan_quotas row — not expired/refunded (409 INVALID_STATE_TRANSITION, B2-04 unchanged) and NOT throttled (DELIBERATE B4 behaviour change: 409 INVALID_STATE_TRANSITION at session creation, was admit-and-429 in B2 — B2's session/gateway tests update in B4-02); §9.3 confidential excludes community), then exact-decimal ranking (`cheapest` = lowest TOU-adjusted per-1k output price; `best_value` = the pinned 0.40/0.35/0.15/0.10 composite with relative decode_max + proportional exact redistribution of missing terms; `strongest` = lexicographic (−decode, ttft), no-fresh-benchmark candidates degrade to the end); deterministic deployment-id tie-break; the 503/409 error split (B1's 503 pin preserved): no candidate rows at all → `ErrNoCapacity` 503 NO_CAPACITY (B1 unchanged); candidates exist but none admitted (calendar/retiring/confidential) → `ErrNoCapacity` 409 NO_CAPACITY (client-retryable, B3-04 session semantics) — every failure generic, no oracle; missing ranking data degrades per strategy (never fails an admitted session, `reasons` says so); session-creation tx calls the router instead of ORDER-BY-id (same locked candidate rows), stores additive strategy + score snapshot on the session, writes `route.selected` in the tx; `POST /v1/token/sessions` additive `strategy` (enum, default `cheapest`) + response `strategy`/`score_components`/`reasons` (server-built, no free text; lessor display name `untrusted: true`); usage/billing attribution unchanged; no money caps bypass; **SI-41**: admission-before-ranking (confidential/retiring/draining/self-use never ranked, only ever admitted), deterministic (fixed-input fixture → identical selection across reruns), no cross-tenant oracle (failed selection = the generic per-case 503/409 split above — nothing about other owners' nodes or calendars; the successful response's `score_components` are the admitted candidates' TOP-3 in rank order — own-region public catalog data: deployment id + exact-decimal score/terms; a reason naming a lessor carries `untrusted: true`), route auth + Idempotency-Key on the write; B1 session tests updated to the new deterministic order |
| B4-03 | Comparison/recommendation reports | `internal/reports/{comparison.go,builders.go,…}`, `api/openapi.yaml` (+gen), `cmd/api`, `cmd/butler/reports.go` + tests | `GET /v1/reports/comparison?region=&model=` per §6.19: wallet's `cost_per_1k_tokens` (C-3 basis, exact decimal, ledger `source_refs`) + current effective per-1k price; official-API baseline from the newest C-7 version within `MARKET_DATA_MAX_AGE_DAYS` (source + as_of + version cited, `untrusted: true`; missing/stale → section omitted + note — never a silent mix); regional alternatives (recipes/plans/node classes, exact Money, catalog refs) with per-1k savings vs. the wallet's effective cost (honest — may be negative); public lessor text `untrusted: true`; wallet/region isolation (the wallet section is the isolated part — a wallet without rows gets an empty section, 200); markdown additive; unit + int-compile tests + md snapshot; existing report shapes unchanged (additive endpoint only) |
| B4-04 | C-6 user-run benchmarks + C-7 market data feed | `internal/benchmarks` + `internal/marketdata` + `db/queries/*.sql` (+gen), `api/openapi.yaml` (+gen), `cmd/{api,worker}`, `cmd/butler`, `tests/security/si42_benchmarks_marketdata_test.go` | C-6: `POST /v1/benchmarks/run` (signed + Idempotency-Key; preconditions — node owner/platform-consent + region-scoped 404 no oracle, catalog-valid recipe/node class/method, engine image+version pinned, ctx bounds) → `BenchmarkRunner` interface (B4 stub: records WITHOUT executing — no model download/execution of untrusted input; a real runner is a later task behind the same interface) → immutable `benchmarks` record (0028: `engine_image`/`node_id`/`source` platform\|owner; no UPDATE/DELETE query exists — correction = new row) + `benchmark.submitted`/`benchmark.recorded` events + audit; replay dedupe (same key+body → recorded result, 409 on body mismatch — hard rule 9); `GET /v1/catalog/benchmarks` additive `source`/`node_id`/`measured_at` citations. C-7: `market_price_refs` (0028) + `MarketDataSource` interface (B4 = stubbed seed import — explicit operator action, NO live scraping/API keys/network in default config) writing one new immutable version + `market_data.updated`; public `GET /v1/catalog/market-data?region=` (credential-free; newest version; every row carries `source`/`as_of`/`version` — the citation IS the shape; `untrusted: true` on source text; unknown region → the existing catalog 400); reports baseline citations switch to this feed (§6.19); **money invariant pinned**: billing never reads `market_price_refs` (static pin — no billing import/query of the table) |
| B4-05 | Verification, final security review, docs/handoff | `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/IMPLEMENTATION.md` | `make gen` + lint + unit + `tests/security` + repo compile green locally; CI-gated int/migration list recorded (0028, router admission/ranking table incl. SI-41 pins, comparison report, C-6 submission/record/runner-stub/immutability, C-7 import/versioning/catalog endpoint/baseline citation); `security-reviewer` PASS on the full B4 diff (or recorded owed to the controller per the B2-10/B3-10 precedent); B4 rulings + handoff notes (per-request routing opt-in — deferred post-B4 product decision; real benchmark runner; live market-data sources; longer reputation history; owner-set pricing) recorded in DECISIONS/PROGRESS; launch-gate items (external security review, compliance, real payouts/rails, production frps, CA) restated |

**B4 status (2026-12-21, B4-05):** B4-01 done (docs synced to Tier 4: DESIGN §0.4/§6.1/§6.3/§8.8/§10.1/§10.3/§11, IMPLEMENTATION §5 0028 DDL + §6.18/§6.19/§6.20 + this table + §10 suite, DECISIONS B4-01 rulings, PROGRESS B4 rows); B4-02 done (the `internal/router` admission-first strategy router — pure service over the ranking Store seam, admission BEFORE ranking (workload-exact → retiring → §9.3 confidential gate → §6.15 calendar `allowed`), exact-decimal ranking (cheapest = TOU-adjusted per-1k output price; strongest = lexicographic (−decode, ttft) with no-fresh-benchmark degraded to the end; best_value = the pinned 0.40/0.35/0.15/0.10 `big.Rat` composite with proportional exact-rational redistribution of missing terms), the deployment-id tie-break as sort/lock/comparator order, missing data degrades per strategy (never fails an admitted session), the single `ErrNoCapacity` sentinel split at the boundary (503 empty pool / 409 none-admitted / 409 all-vanished), the B4 plan predicate (throttled joins expired/refunded at creation — 409 `INVALID_STATE_TRANSITION`, B2's gateway 429 stays for existing sessions); session-creation integration (ALL candidate node rows locked in deployment-id order in the session tx, the additive strategy + JSONB score snapshot on the session row — migration 0029 — and the key-material-free `route.selected` event in the tx); additive OpenAPI (`strategy` request field + `strategy`/`score_components`/`reasons` response fields); config `ROUTER_BEST_VALUE_WEIGHTS` (sum exactly 1, exact decimals) + `BENCHMARK_FRESHNESS_DAYS` (default 90) at the entry points; SI-41 (6 static + runtime pins); B1 session tests updated to the new deterministic order; DECISIONS B4-02); B4-03 done (comparison/recommendation reports — `GET /v1/reports/comparison?region=&model=&format=json|md`, wallet-scoped like every report GET: `model` REQUIRED (400 pre-DB), `region` an optional VALIDATION gate (≠ the wallet's region → generic 422 `REGION_MISMATCH`, hard rule 10, no oracle; omitted → the wallet's own region); wallet section = the model-scoped C-3 `cost_per_1k_tokens` (current LOCAL month, exact decimal, ledger `source_refs`) + `effective_per_1k_out` = the MINIMUM TOU-adjusted per-1k output price over the wallet's active contracts (EXACTLY the router's `cheapest` price term — the (0,1] multiplier contract, fail-closed, Round(6)) + per-kind `charges`/`tokens_out` (all null + notes for a wallet with no model data — still a 200; unknown model = empty wallet section); baseline = the NEWEST `market_price_refs` (version DESC, the SQL can only ever return one entry) with the Go-side freshness gate (`MARKET_DATA_MAX_AGE_DAYS`, default 90 — `NewService` rejects ≤ 0) — fresh → cited `source` (`untrusted: true`)/`as_of`/`version` + `savings_per_1k_out` (honest — MAY BE NEGATIVE; `cheaper_than_baseline`/`pricier_than_baseline` suggestions), stale-newest → section OMITTED + `baseline_stale` note citing version/source/as-of/age (`untrusted: true` — it names the source), never replaced by an older fresh version (no silent mix of vintages), missing → omitted + `baseline_missing`; offerings = catalog `usage`/`plan` per-1k lines + `node_class` list rates + the region's ACTIVE pool deployments of the model (region-isolated), lessor-owned lines carrying the untrusted display name (hard rule 7) + server-computed reputation/uptime (exact decimal strings) + honest possibly-negative `savings_per_1k_out` (null while the wallet has no effective price); every figure carries a `source_ref` (the report's `source_refs` map — the null figures carry their basis refs too); additive-only OpenAPI (the `comparison` op, the `report_type` enum value, `ModelQuery`/`RegionQuery`/format params — A0 freeze); butler `comparison` subcommand (`--model` required); migration 0028 per §5 (applied BEFORE 0029 so goose order stays chronological: `benchmark_submissions` — the C-6 service lands in B4-04 — + the immutable `benchmarks` extension `engine_image`/`node_id`/`source` (0020 seed rows keep the 'platform' default) + `market_price_refs` (versioned, `UNIQUE (version, region_id, model)`, prices ≥ 0 — REFERENCE DATA ONLY: the only files that read it are `db/queries/comparison.sql` (the report baseline) and — since B4-04 — `db/queries/marketdata.sql` (the feed); SI-42 pins the two-file reader set; never a billing input) + the migrations_test 0028 section (schema up/down, CHECK/UNIQUE violations, seed-default survival); **B4-02 review fixes**: lessor-active admission (an owned candidate requires a cached lessor profile with `Status == "active"` — `router.LessorProfile` gains the additive `Status`, `LessorProfileActive` mirrors `lessor.ProfileActive`; suspended/pending/rejected/MISSING profile or a profile-store ERROR → excluded, generic `ErrNoCapacity`, fail closed; platform nodes never call the store; the per-Select memo = one store call per owner shared by admission + ranking — SI-41 admission-order pins updated + new `TestSec_SI41_LessorActiveAdmissionGate`), the DESIGN §6.3 `route.selected` wording corrected (the event payload is `session_id`/`contract_id`/`deployment_id`/`strategy` ONLY — the score snapshot lives on the session row + the 201), and the router unit test now asserts the winning record's `ttft` term on a `measured_at` tie; builder + handler unit tests (full report, empty wallet, fresh/stale/missing baseline, effective-price peak/valley math + null degradation, negative savings, md rendering with the untrusted labels; region/model passthrough, ETag/304, the no-oracle 422, 400 missing model) + `TestInt_ReportsComparison` (CI-gated: wallet figures + effective price + fresh/stale baseline + offerings + hard-rule-10 region gate + wallet isolation); DECISIONS B4-03); B4-04 done (C-6 user-run benchmarks + C-7 market-data feed — per §6.20 + the §9 B4-04 row + DECISIONS B4-04: **`internal/benchmarks`** (new package — imports only stdlib + decimal: no db, no catalog, no pricing): `SubmitInput`/`Result`/`Submission`/`Record` types, the `Catalog` interface seam (the composition root adapts `*pricing.Catalog` — the import cycle is the reason) + `benchmarkCatalog` adapter, the `Store` interface (method names `*Benchmark`-suffixed to avoid the existing `db.Store` surface), the no-oracle consent gate (unknown node / cross-region node / foreign-owned node / missing wallet = the SAME sentinel family — 404 generic at the handler; owned node requires the acting wallet's owner to be the node owner → `source=owner` + `owner_id`; platform node admits any agent in the wallet's region → `source=platform`; the source is SERVER-derived), the catalog preconditions (recipe + node class + catalog method allow-list + the class-vs-node match + `0 < ctx_in ≤ recipe ctx` + positive exact-decimal figures), the flow (validate → tx1 submission + `benchmark.submitted` + audit → runner OUTSIDE any tx → success: `MarkValidated` + tx2 record + guarded recorded + `benchmark.recorded` + audit; failure: `MarkRejected` with the allow-listed reason — `NormaliseRejectReason` keeps free text out of the column, hard rule 7), the `BenchmarkRunner` interface + `StubRunner` (records without executing — no model download/container/network; re-validates the figures at the trust boundary; SI-42(b) pins the imports); **`internal/marketdata`** (new package): `MarketDataSource` interface + `SeedSource` (embedded versioned JSON fixture — `seed_fixture.json`, exact-decimal prices; NO live scraping/API keys/network; the `Override` field serves tests/operator files, still no I/O beyond the embed), `Service.Import` (fetch → fail-closed snapshot validation — unknown region / empty model / negative price / missing source / missing as_of fail the WHOLE import, empty snapshot = no-op) + `ListLatestForRegion` (the registered-region gate before any store access), the `Store` interface (`ImportMarketPriceVersion` computes `version = MAX+1` per (region, model) pair in ONE transaction + the platform-scoped `market_data.updated` event + the audit row; `ListLatestForRegion` = newest entry PER MODEL); **`internal/db`**: `benchmarks.go` + `marketdata.go` store adapters (tx via `pool.Begin` + `q.WithTx`; exact decimal string casts; `bsm_`/`mpr_` id mints; the `recipes` registry upsert FROM THE CATALOG — `ON CONFLICT DO NOTHING` — for the submission FK); **`db/queries`**: `benchmarks.sql` (node/wallet consent reads, the catalog recipe upsert, the submission insert, the three guarded one-way transitions, the immutable record insert, the records list) + `marketdata.sql` (per-pair version read, the ref insert, the newest-per-model read) + `make gen`; **OpenAPI** (additive only, A0 freeze): `POST /v1/benchmarks/run` (signed + `Idempotency-Key`; `BenchmarkRunResponse` = submission + `recorded` record | `rejected` + allow-listed reason), `GET /v1/catalog/market-data?region=` (PUBLIC — `security: []`, `MarketDataEntry` carries the per-row `version`/`source` (a `Note` with `untrusted: true`)/`as_of` citation), the `Benchmark` schema gains `source`/`node_id`, new `benchmarks` tag; the public-route table (`bearerExemptV1Routes`) + the SI-04 `expectedPublic` map + the middleware public list all carry `GET /v1/catalog/market-data` in sync; **`cmd/api`**: `RunBenchmark` (gate order principal → scope → Idempotency-Key → body; `mapBenchmarkError` — no-oracle 404 family + 400 invalid), `mergedCatalogBenchmarks` (the seed ∪ recorded merge with the additive `source`/`node_id`), `GetMarketDataCatalog` (required + registered region, the `untrusted` Note), `NewHandler` wiring (`benchmarks.NewService(store, NewStubRunner(), now)`, `marketdata.NewService(region.DefaultRegistry(), store, now)` — nil-tolerant handlers); the router store's `Benchmarks` now merges seed ∪ DB records (degrades to seed-only on store error — never fails a session); **`cmd/worker`**: the `marketdata.import` tick (advisory lock `worker:marketdata.import`, `MARKETDATA_IMPORT` gated OFF by default — the nil-channel ticker idiom, `MARKETDATA_IMPORT_INTERVAL` default 1 h) + the config tests; **butler**: `benchmark run` (signed + fresh per-agent idempotency key; `--node-id` REQUIRED beyond the DESIGN §10.3 sketch — DECISIONS B4-04) + `catalog market-data [--region]` (public, untrusted-labelled) + CLI tests; **B4-03 review lows**: (c) `ErrRegionMismatch` comment 400→422, (d) `serveReport` `ErrInvalidInput` generic detail + pin, (e) the corrupt-TOU-multiplier fail-closed test (`touMultiplierGate` extracted as a pure function + the construction-time rejection already pinned in the pricing suite), (f) = the SI-42 market-reader pin; **SI-42** (7 pins — append-only tables, no-execution/no-network imports, the two-file market-reader set + zero billing references, the no-oracle consent gate (runtime), the handler gate + in-tx events/audit + worker gate, the reject-reason allow-list (runtime), the public market-data route + untrusted source (runtime)); DECISIONS B4-04); B4-05 done (verification + safe B4-04 review fixes + fix round 1 + docs/handoff — local gates green: `make gen` exit 0 with no unintended diff, gofmt clean on all 7 touched files (both new files LF-only), `go vet` clean, `go build` green, staticcheck 0 findings, govulncheck 0 code vulnerabilities, unit 44/44 packages ok, `tests/security` 147/147 `TestSec_*` PASS (incl. the new SI-42(g) no-float pin), all test binaries compile; new tests: the 5 `cmd/api` B4 handler wire tests (C-6 401/403/400 gate order + the byte-identical no-oracle 404 + idempotency replay/409 semantics + the 200 recorded shape; C-7 credential-free read + zero-store-call unknown-region 400 + the exact-decimal/`untrusted` 200 shape) and the CI-gated `internal/db` adapter int tests (`TestInt_BenchmarkStoreLifecycle`, `TestInt_BenchmarkSubmissionConcurrentTransitionsOneWinner`, `TestInt_MarketDataImportVersioning`); nits: the `mapBenchmarkError` 400 detail is now the server-fixed string, the redundant `Submit` branches collapsed, the worker tick uses ONE `NewSeedSource()` local, the butler `--ttft-ms` flag case; fix round 1 (final B4 reviews, same task): the MEDIUM comparison-offerings fix (the report clock now reaches the `node_retirements` predicate — the zero-`now` SQL NULL made `NOT EXISTS` always true, listing a future-dated-retirement node the router's admission excludes; pinned by the extended `TestInt_ReportsComparison` retiring/suspended-lessor fixture + the source pin that the call passes `Now`), the butler `token session --strategy` flag (DESIGN §10.3 — validated locally with no HTTP, the additive `strategy` request field, omitted when absent), the market-data duplicate (region, model) pair gate (`ErrInvalidInput`, the whole import), the `intRouterStore` Status fixture fix (it silently excluded every owned node) + the CI-gated `TestInt_TokenSessionOwnedNodeLessorAdmission` (active admitted / suspended + missing excluded — generic no-capacity), the `cheaper_offering_available` savings wording (+ the unit pin), and the docs reconciliation (the SI-41 no-oracle clause → the top-3 `score_components` design, the 0028 DDL header tag B4-03, the B4-04 row file list) — DECISIONS B4-05(7); docs: the §6.19 effective-price wording pinned to the B4-03 `cheapest` price-term predicate, SI-42(g) + §10 suite additions, DECISIONS B4-05 (final rulings + deferred dispositions + launch gate); the consolidated CI-gated B4 test list + the deferred list are in the PROGRESS "v1.2 Tier 4 (B4) verification status" bullet; `make test-int` is the CI gate — no Docker locally; the whole-B4 `security-reviewer` review is owed to the controller, B2-10/B3-10 precedent).

### B5 - v1.2 Tier 5: provider performance billboard and audit trail (per `docs/PERFORMANCE-BILLBOARD-BUILD.md`)

B5 adds the provider-performance billboard and its append-only audit trails on top of B4's strategy router: platform-paid test traffic for every pool deployment, board snapshots/changes, a read API + SSE stream, saved route choice + owner lock + contract trail, session routing by the saved choice with reasons, CLI/MCP commands, a passkey owner web page, CSV/JSON downloads and runtime model checks. No money-path or OpenAPI frozen shape changes; all `/v1` changes are additive.

| ID | Task | Main files | Acceptance |
|---|---|---|---|
| B5-01 | Router ranks fairly on what it knows | `internal/router`, tests | price term `priceMin/price` exact `big.Rat`; spread hash; composite terms bounded; SI-41 exact-decimal pin extended |
| B5-02 | Unmeasured lessor numbers stop feeding routing | router store/benchmarks | agent-submitted `source=owner` benchmark records never feed ranking until a real runner validates them |
| B5-03 | Gateway reports streaming and failures | `nodeagent/gateway`, migrations | `usage_batches.streaming` + `gateway_outcomes` per-minute counters; non-streaming missing/zero usage fail closed; sticky metering failure |
| B5-04 | Sample tables and offer grouping | `db/migrations/0032`, `internal/perf` | append-only `perf_samples`, `deployment_health`, offer grouping by region/recipe/owner; retention keeps referenced snapshots |
| B5-05 | Health checks for pool deployments | worker `perf.health` | `/health` probe (any <500 good, 5 s timeout), 2 misses -> down, 2 hits -> up, latest chat-failure guard, `deployment_health` |
| B5-06 | Prober sends test requests | `internal/prober`, `cmd/prober` | 3 identities, HTTPS-only direct SSE checks with strong prompt seed + target recipe intersection, 3 request types, all-failed platform_error rule, secret-free logs |
| B5-07 | Scorer and board trail | `internal/perf`, `internal/perfstore`, worker `perf.score`/`perf.retention` | 72-round gate, failure lower bound >1%, 15-min leader hold, best-set price/slow-case, snapshot + `board_changes` + `board_state` in one tx, retention |
| B5-08 | STOP: private run and owner review | docs/testing/B5-08-private-run.md | owner-approved path B smoke; development blocker released by owner ruling |
| B5-09 | Read API: board, graph, evidence, changes | `internal/market`, `cmd/api/market.go` | signed, region-scoped board/graph/evidence/changes; no ids/secrets; stale >10 min recommends nobody; reasons from templates |
| B5-10 | Live stream | `cmd/api/market.go` | SSE initial board event, 5 s snapshot poll, 15 s heartbeat, 30 s token re-check, 3/agent + 100/process limit, ends on expiry/revocation/freeze/disconnect |
| B5-11 | Trail for contracts, and saved choice | `internal/routelog`, `internal/tokenflow/preferences*.go`, `cmd/api/routechoice.go` | append-only `route_changes`, saved choice + optimistic version, agent routes scoped, locked 403 + `switch_refused`, same-tx audit, snapshots kept |
| B5-12 | Sessions follow the choice | `internal/router`, `internal/tokenflow/sessions.go` | `fastest`/`pinned`, rule order, fallbacks, reason priority/actors, same-tx trail, aimed probes write no trail, session-sticky unchanged |
| B5-13 | CLI and MCP | `internal/butler/market.go`, `internal/mcp/tools.go` | `butler market board/why/changes`, `butler token route show/use/best/history`; 25 MCP tools (5 new, no lock fields, no approval tools) |
| B5-14 | Web page: billboard, switch, history | `internal/approval/market.go`, templates/static, `cmd/api/market_console.go` | human session+CSRF; escaped/labelled third-party text; ranking/graph, switch + switch back, lock, history + JSON, stored snapshot/evidence; stale pause; SI-45 |
| B5-15 | Model check | migration 0038 (`0035` renumbered), `internal/prober/modelcheck.go`, `testdata/modelcheck/v1.json`, `internal/perf/settings.go` | embedded 24/6/2 set; reference per recipe; pass limit rules; inconclusive keeps last; fail retried within 10 min; daily+weekly random schedule; gate off until owner approves step 6 (`WithModelCheckRequired`, version `2026-12-2`) |
| B5-16 | Final checks and documents | `docs/DESIGN.md`, `docs/IMPLEMENTATION.md`, `docs/DB_ROLES.md`, `docs/PROGRESS.md`, `tests/e2e/b5_test.go` | DESIGN/IMPLEMENTATION/DB_ROLES synced (billboard/trail/routes/tables/algorithms/SI-43..45/B5 tasks); `TestInt_B5SwitchAndAudit` passes; `make check` green in CI; PROGRESS lists B5-01..B5-16 |

**B5 status (2026-12-23, B5-16):** B5-01..B5-14 done; B5-15 code done (steps 1-5) with step 6 (`RequireModelCheck: true`, settings version `2026-12-2`) awaiting owner approval after 7 days of results without an unexplained fail; B5-16 docs + `TestInt_B5SwitchAndAudit` done (CI `make check` gate). Build-file deviations/rulings recorded in DECISIONS (migration 0038 instead of 0035, B5-08 path B smoke, system-actor attribution, board/session trail details, model-check set/retry/schedule).

### Launch gate (humans, not the build agent)
External security review + pen test; regional compliance checklist (DESIGN §9.4); production frps fleet; real payment rails.

---

## 10. Testing strategy

- **Unit**: pure logic (money, canonjson, caps math, renewal evaluator, TOU pricing) — fast, no I/O.
- **Integration (`TestInt_*`)**: Postgres via testcontainers; every query and transaction path.
- **Security (`TestSec_*`)**: SI-1…SI-34 (table in §7 is the authoritative inventory, one row per invariant with its test file; B3 adds SI-35…SI-40 — the rows land in §7 with the tasks that own them, per the §9 B3 table); run in CI on every PR; failures block merge.
- **E2E (`tests/e2e`)**: docker-compose stack with fake node (and a real tiny CPU model behind gateway for A1-12/13); simulated clock (`internal/clock` interface — never call `time.Now()` directly outside it).
- **Property tests**: caps and renewal (random policies, costs, concurrency).
- **v1.2 Tier 1 (B0) suites**: TP-aware fit (multi-card / mixed / non-power-of-two classes fail closed when no power-of-two TP degree fits); downtime billing (down hour not charged, no-sample hour billed normally, reruns idempotent, SLA credit on charged rental only); `suspended` lifecycle (counts toward caps, no auto-renew, gateway 503 with no usage batch, retention-rate billing, auto-release settles hold + revokes keys + terminates exactly once, cancel-while-suspended, suspend/resume optimistic concurrency).
- **v1.2 Tier 2 (B1) suites**: token contract JCS/signature tamper + no-rental/no-hold guard (`token-contract/2.0`, SI-12 style, 1.1/1.2 lease suites stay green); pool keys show-once/hashed/rotation/revoke (SI-9 style; `scope_kind`/`contract_id` in event payloads; lease keys unaffected; cross-agent 404 no oracle); session resolution (TTL default 1 h + 60..86400 bounds, deployment admission by region/recipe/model, `NO_CAPACITY`, idempotent replay redacts `session_key` and creates one session, unknown/revoked/expired/cross-agent pool key rejected without oracle); gateway pool mode (`qls_` session key accepted, `qlk_` pool key 401, expired session 401 gateway-side, SNI isolation, usage batch carries `contract_id`/`session_id`, no usage on 401, lease gateway unchanged); flow billing (exact decimals, no hold, wallet never negative, monthly cap includes lease + flow with credits/refunds excluded, overage absorbed, idempotent batch replay, fail-closed on tampered contract/price ref/region/model); migration 0022 up/down constraint smoke (exactly-one-owner CHECKs, bad `scope_kind`/`kind` rejected, `pool_deployments`/`token_sessions` shape). All B1 `TestInt_*` suites above are the CI gate (`make test-int` — testcontainers Postgres; not runnable locally without Docker): local unit/security/lint/compile gates are green as of B1-10 (PROGRESS "v1.2 Tier 2 (B1) verification status" bullet carries the full CI-gated test list).
- **v1.2 Tier 2b (B2) suites**: plan contract JCS/signature tamper + plan-term validation (`token-contract/2.0` kind plan: exact `plan` term set, quota/price/overflow/guarantee rules, price = exact quota × per-1M sum; flow pins and cross-spec non-replay unchanged — SI-27 extension); plan purchase at sign (exact wallet debit + `plan_purchase` charge + `plan_quotas` row + ledger `billing.plan_purchase` + signatures in one tx; caps edges — over-cap/insufficient → zero writes, fail closed, no confirmation; concurrent sign one winner, no double purchase; no hold anywhere on the plan path); quota drawdown (no-overflow no-charge, overflow exact-decimal + absorbed bounded by monthly headroom + wallet, hard_stop throttle fail-closed + gateway 429 with no usage batch, no double charge, idempotent batch replay); expiry refund (partial/full/zero exact pro-rata, idempotent worker rerun, pool key/session revocation in the same tx, refund excluded from caps; settle-every-overdue — no 24 h lower bound, DESIGN's 24 h is an SLO bound superseded by DECISIONS B2-06(8), the one-shot `refunded_at` guard is the safety mechanism); throughput guarantee (gateway `duration_ms`/`ttft_ms` streaming/non-streaming measurement, exact p95 + tier math, ≥ 100k active-traffic gate, PK dedupe per contract/window, wallet + ledger + event atomic, no low-traffic/no-breach credit, idempotent rerun); migration 0023 up/down constraint smoke (`plan_quotas`/`plan_guarantee_credits` shape, bad `overflow_policy`/`kind`, `remaining ≤ total`). All B2 `TestInt_*` suites are the CI gate (`make test-int` — not runnable locally without Docker); local unit/security/lint/compile gates are recorded per task in PROGRESS, and the complete CI-gated B2 test list (added or updated by B2-02…B2-10) is recorded in the PROGRESS "v1.2 Tier 2b (B2) verification status" bullet (B2-10).
- **v1.2 Tier 3 (B3) suites**: lessor onboarding/profiles (agent credentials cannot approve — hard rule 3; `untrusted: true` marking on public display name/hardware summary; cross-owner 404 no oracle; node ownership region match; approval pages server-rendered with no agent text); sale calendar (owner-only writes, 1 h granularity, min-lead creation + lock at the lead boundary, overlap rejection, cancel subject to lead time, cross-owner 404); admission (the shared §6.15 predicate on lease create/sign + renewal + token session creation — self_use/drain/lead/retiring rejections deterministic, no declared calendar = not sellable); drain handshake (draining at `starts_at − 15 m`, desired-state drain flag + deadline, gateway 503 `NODE_DRAINING` with no usage batch on rejected requests, in-flight finish, `drained` on control report, idempotent transitions, undeclared self-use violation once); short-slot rental (≥ 4 h window fits, proration + min billable hour, hold in the same tx as the caps, renewal respects the calendar, occupied/self-use/drain/lead rejections, platform nodes unchanged); reputation (30-day window recompute deterministic/idempotent, event kinds `lead_time`/`accuracy`/`no_show`/`violation`, no money-history change, public profile exposure); retirement (30-day notice server-computed, no admission during notice, active leases keep running then same-region migration offer, frpc/cert revocation + pool-deployment/key/session fan-out at effective, idempotent worker, no silent un-retire); owner revenue (exact split rounding to minor units — owner + platform sum exactly to the charged amount, same-tx atomicity with the charge, reversal math incl. negative-balance tracked liability, absorbed/unbilled accrue nothing, renter wallet untouched, platform nodes accrue nothing, cross-region/owner isolation, `?group_by=lessor` + per-owner line byte-identical when no owner rows); payout stub (records `pending` only — no rail, no real money, no automatic debit of the owner balance); owner console (passkey session, admin money actions individually audited and separate from usage logs); migration 0024 up/down constraint smoke (`user_roles`/`lessor_profiles`/`node_availability`/`lessor_reputation_events`/`lessor_accounts`/`payouts`/`node_retirements` shape, bad kind/status/weekday/window-validity, `ledger_entries.owner_id` additive-nullable + index, guarded down). All B3 `TestInt_*` suites are the CI gate (`make test-int` — testcontainers Postgres; not runnable locally without Docker). Local unit/security/lint/compile gates are recorded per task in PROGRESS, and the complete CI-gated B3 test list (added or updated by B3-02…B3-10) is recorded in the PROGRESS "v1.2 Tier 3 (B3) verification status" bullet (B3-10).
- **v1.2 Tier 4 (B4) suites**: strategy router (admission-before-ranking — retiring/draining/self-use/expired-plan/confidential-on-community candidates are EXCLUDED, never ranked; region/recipe/model exact; the 503/409 error split — no candidate rows at all → `ErrNoCapacity` 503 (the B1 pin, unchanged), candidates exist but none admitted (calendar/retiring/self-use/confidential-on-community) → `ErrNoCapacity` 409 (client-retryable), plan expired/refunded/throttled → 409 INVALID_STATE_TRANSITION (the throttled rejection is the DELIBERATE B4 change over B2's admit-and-429) — every failure generic, no oracle; the exact-decimal strategy table — `cheapest` lowest TOU-adjusted per-1k price, `strongest` lexicographic (−decode, ttft) with no-fresh-benchmark candidates degrading to the end, `best_value` the pinned 0.40/0.35/0.15/0.10 composite with relative `decode_max` + proportional exact redistribution of missing terms — reputation never disqualifies, never touches the revenue share); deterministic deployment-id tie-break + fixed-input determinism pin (SI-41); session-creation integration (router called instead of ORDER-BY-id under the same locks, strategy + score snapshot stored, `route.selected` in the tx, idempotent replay redacts the session key, usage/billing attribution unchanged, no caps bypass); comparison reports (wallet/region isolation, exact Money + `source_refs` on every figure, baseline cited with source/as_of/version and `untrusted: true`, missing/stale baseline → omitted + note never mixed, alternatives with honest (possibly negative) savings, md snapshot, additive endpoint — existing report shapes byte-identical); C-6 benchmarks (signed + Idempotency-Key preconditions — owner/platform consent, region-scoped 404 no oracle, catalog-valid recipe/node class/method, engine image+version pinned, ctx bounds; `BenchmarkRunner` stub records WITHOUT executing — static pin: no exec/network/model-download in the stub; immutable record — no UPDATE/DELETE query exists for `benchmarks` (static pin) + correction = new row; `benchmark.submitted`/`benchmark.recorded` events + audit; replay dedupe 409 on body mismatch); C-7 market data (stubbed `MarketDataSource` — no live scraping/API keys/network in default config, static pin; one new immutable version per import + `market_data.updated`, existing versions never mutated; public `GET /v1/catalog/market-data?region=` newest-version shape with per-row `source`/`as_of`/`version` citation + `untrusted: true` + unknown-region 400; **money invariant: billing never reads `market_price_refs`** (static pin — no billing import/query of the table)); migration 0028 up/down constraint smoke (`benchmark_submissions` shape + status CHECK + indexes, `benchmarks` added columns `engine_image`/`node_id`/`source` + CHECK + seed rows keep `source='platform'`, `market_price_refs` shape + UNIQUE (version, region_id, model) + index, guarded down); B4-05 additions: the CI-gated `internal/db` store-adapter tests (`TestInt_BenchmarkStoreLifecycle` — the one-transaction submission/record with the in-tx `benchmark.submitted`/`benchmark.recorded` event + audit, the guarded one-way transitions (one winner; terminal states never re-open), the exact-decimal `numeric` round-trip, the reject path (allow-listed reason, no record), `TestInt_BenchmarkSubmissionConcurrentTransitionsOneWinner` (8 racers, exactly one winner — the SQL guard is the arbiter), `TestInt_MarketDataImportVersioning` (per-pair `MAX+1` versioning — existing versions never mutated, in-tx event + audit per import, region-isolated exact-decimal read, the `UNIQUE (version, region_id, model)` fail-closed backstop under a lost advisory lock — one row, one event)) and the `cmd/api` B4 handler wire tests (unit — the full signature + idempotency stack: the C-6 401/403/400 gate order, the byte-identical no-oracle 404, the replay/409 semantics, the C-7 credential-free read + zero-store-call unknown-region 400) + fix round 1: `TestInt_ReportsComparison` extended (the offerings admission exclusions over real SQL — a future-dated `node_retirements` notice and a non-active lessor profile are EXCLUDED from the pool-deployment lines; the report clock reaches the retiring predicate) + `TestInt_TokenSessionOwnedNodeLessorAdmission` (CI-gated, new — the lessor-active admission gate over the real store: active admitted, suspended + missing profile excluded with the generic none-admitted no-capacity, no session row). All B4 `TestInt_*` suites are the CI gate (`make test-int` — testcontainers Postgres; not runnable locally without Docker). Local unit/security/lint/compile gates are recorded per task in PROGRESS, and the complete CI-gated B4 test list (added or updated by B4-02…B4-05) is recorded in the PROGRESS "v1.2 Tier 4 (B4) verification status" bullet (B4-05).
- **v1.2 Tier 5 (B5) suites**: perf board trail append-only + no billing reads + prober HTTPS/seed/target filter (SI-43); route trail append-only + agent cannot lock/unlock + notes untrusted (SI-44); `/market` web page human-only session+CSRF+ownership+escaped untrusted provider text (SI-45); router/B5-01 fairness and B5-02 source filter; prober rounds/outcomes/retention; market read/evidence/changes/live stream; route preference lifecycle/lock/refusal/concurrent version; session follows saved choice with reason priority, actors and same-tx trail; CLI/MCP commands; owner web page snapshot/evidence/history/JSON; model-check set/limits/retry/inconclusive/schedule/gate; `TestInt_B5SwitchAndAudit` end-to-end two-provider switch with trail reason/actor/snapshot. All B5 `TestInt_*` suites are the CI gate (`make test-int`, testcontainers Postgres); the B5-16 final `make check` must pass in CI.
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
