<div align="center">

<img src="docs/assets/readme-hero.svg" alt="Compute Lease — Rent the machine. Keep the receipt." width="100%">

<br>

[![CI](https://github.com/abe87654321/smartLease/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abe87654321/smartLease/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26.12-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![OpenAPI](https://img.shields.io/badge/OpenAPI-3.1-21D4A2?style=for-the-badge&logo=openapiinitiative&logoColor=0B0E0D)
![Status](https://img.shields.io/badge/Progress-A0--A3%20done-FFB000?style=for-the-badge)

**Your agent rents the GPU. The ledger keeps the receipt.**

</div>

> **Bring Your Own Agent (BYOA).** The website is not the front end — your agent is. Compute Lease is a headless service, a machine-readable lease contract, and an append-only trust layer for renting compute from an agent.

---

## Why this feels different

| Most compute platforms | Compute Lease |
|---|---|
| A dashboard for humans to click | A CLI + REST/OpenAPI surface built for agents |
| Price shown in a browser; trust implied | Every quote cites a measured `benchmark_id` |
| “We’ll charge you later” | Exact typed money, caps checked inside the money transaction |
| Terms can change silently | Signed `LeaseContract` JSON with `authorization` linking back to a human-approved policy version |
| Logs are best-effort | Every state transition = ledger record + event + audit |
| “Zero retention” as marketing | `data_residency` and `retention_enforcement` are signed contract terms |

**Priority order:** security > correctness of money > agent experience > everything else.

---

## Architecture

```mermaid
flowchart LR
  subgraph Humans["Humans"]
    Phone["Phone + passkey"]
  end

  subgraph AgentHost["Agent host"]
    Agent["Your agent<br/>Claude Code / Codex / opencode / scripts"]
    CLI["butler CLI<br/>agent key + signed requests"]
    MCPServer["MCP server — cmd/mcp<br/>stdio / streamable HTTP, no approval tool"]
  end

  subgraph Control["Control plane — cmd/api"]
    Auth["auth + nonce + request signatures<br/>tokens, rate limit, idempotency"]
    Approval["passkey /link + /confirm<br/>owner + admin console"]
    Policy["policy versions + proposals<br/>caps enforced in the money tx"]
    Catalog["catalog + quotes<br/>models, machines, recipes, benchmarks, market data"]
    Lease["leases + contracts<br/>state machine, holds, JCS, signatures"]
    Router["strategy router<br/>admission first → cheapest / best_value / strongest"]
    TokenFlow["token flow<br/>sessions, pool keys, plans, quota"]
    Lessor["lessor supply<br/>onboarding, calendar, reputation, retirement"]
    Ledger["wallet + append-only<br/>hash-chained ledger"]
    Reports["reports + comparison<br/>events, SLA, webhooks"]
  end

  subgraph Workers["Background jobs — cmd/worker"]
    Billing["billing / renewal / timers / SLA"]
    PlanJobs["plan expiry / guarantee / settlement"]
    SupplyJobs["calendar drain / retirement / reputation / market import"]
    Delivery["webhooks / notifications"]
  end

  subgraph DataPlane["In-region data plane"]
    FRPS["frps<br/>SNI routing only, TLS passthrough"]
    NodeAgent["cmd/nodeagent<br/>frpc tunnel + supervisor + gateway"]
    Engine["Model engine<br/>recipe image + version"]
  end

  DB[("PostgreSQL 16<br/>migrations 0001–0029")]

  Phone -->|"passkey HTTPS"| Approval
  Agent --> CLI
  Agent -->|"signed REST /v1"| Auth
  CLI -->|"signed REST /v1"| Auth
  MCPServer -->|"same signed client"| Auth
  Approval --> Policy
  Auth --> Policy
  Policy --> Lease
  Catalog --> Lease
  Lease --> TokenFlow
  TokenFlow --> Router
  Lease --> Lessor
  Lease --> Ledger
  TokenFlow --> Ledger
  Ledger --> Reports
  Lease --> Reports
  Control -->|"SQL"| DB
  Workers -->|"SQL"| DB
  NodeAgent -->|"mTLS control channel + usage"| Control
  Agent -->|"HTTPS SNI"| FRPS
  FRPS -->|"TLS passthrough"| NodeAgent
  NodeAgent --> Engine

  classDef app fill:#FFB000,stroke:#0B0E0D,color:#0B0E0D;
  classDef infra fill:#101714,stroke:#8A9891,color:#F4F0E6;
  class Auth,Approval,Policy,Catalog,Lease,Router,TokenFlow,Lessor,Ledger,Reports,CLI,MCPServer,Billing,PlanJobs,SupplyJobs,Delivery app;
  class Phone,Agent,FRPS,NodeAgent,Engine,DB infra;
```

> **Tunnel rule:** frps routes by SNI only; TLS terminates on the node gateway, so the tunnel operator never sees prompt plaintext.
>
> **Current implementation notes:** all control-plane and worker modules above are built; payment rails (dev Fake + payout stub), the C-6 benchmark runner (stub records, no execution), C-7 market data (embedded seed, import worker off by default), production frps, and the platform CA are launch-gate items.

---

## What works today

| Area | Surface | State |
|---|---|---|
| Identity | device flow, Ed25519 agent keys, sender-constrained access tokens, rotating refresh tokens, reuse detection, revoke | ✅ |
| Human approval | passkey `/link` + `/confirm/{id}` pages, CSRF, strict CSP, single-use `qht_` human tokens | ✅ |
| Policy | human-owned policy versions, server-computed diffs, proposals, approval | ✅ |
| Catalog | models, machines, recipes, benchmarks, token-market prices | ✅ |
| Quotes | lease + deploy quotes, memory/context fit check, TOU estimate, benchmark citation | ✅ |
| Contract | DESIGN §4.1 `LeaseContract` JSON, exact decimal numbers, JCS hash, Ed25519 signatures | ✅ |
| Lease | draft create, over-cap `202 pending_confirmation`, approve → retry once, sign + hold + ledger + event | ✅ |
| State machine | full DESIGN §4.2 transition table with optimistic concurrency (`version`) | ✅ |
| Wallet | balance read + dev-only Fake top-up through idempotency middleware | ✅ |
| Billing + renewal | hourly/TOU charges, holds/captures, cancel refunds, renewal off/ask/auto, grace timers | ✅ |
| Nodes + tunnel | mTLS node control, supervisor (dev-cpu/Docker), gateway, frpc SNI tunnel, show-once endpoint keys | ✅ |
| Reports + events + SLA | six wallet reports JSON/MD + ETag/source_refs, SSE/poll/webhooks, SLA probes/credits/maintenance, audit | ✅ |
| MCP + ask | MCP stdio/HTTP 20 tools + resources, `reports/ask` read-only report tools (generated/untrusted, SI-19) | ✅ |
| Integrations | opencode V2 + Claude Code MCP config examples (`docs/integrations/`) | ✅ |

---

## Demo

### 1) 60-second public demo — no passkey needed

Requires Go 1.26+, Docker, and `make` (with `sh`). The catalog endpoints are public; the API still needs PostgreSQL to boot.

```bash
# 1. Start Postgres 16
docker compose up -d postgres

# 2. Build tools + generated code + binaries
export DATABASE_URL='postgres://lease:lease_dev_only@localhost:5432/compute_lease?sslmode=disable'
make tools gen
./bin/goose -dir db/migrations postgres "$DATABASE_URL" up
go build -o bin/api ./cmd/api
go build -o bin/butler ./cmd/butler

# 3. Start the API (dev-only flags: never use these in production)
export APP_BASE_URL='http://localhost:8080'
export SESSION_SECRET='0123456789abcdef0123456789abcdef'
export DEV_FAKE_PAYMENTS=true
export DEV_EPHEMERAL_PLATFORM_SIGNER=true
./bin/api
```

In a second terminal:

```bash
export BUTLER_API_URL='http://localhost:8080'

./bin/butler catalog models --region cn-gd
./bin/butler --format md catalog machines --region cn-gd
./bin/butler --format md catalog benchmarks --region cn-gd
curl -s 'http://localhost:8080/v1/token-market/catalog?region=cn-gd'
```

Expected markdown shape:

```markdown
# Catalog: machines

| Node class | Region | Location | Trust | Memory GB | Free | Description |
|---|---|---|---|---|---|---|
| dgx-spark-128g | cn-gd | same_city | platform | 128 | - | NVIDIA DGX Spark with 128 GB unified memory (whole-node tenancy) |
| l40s-48g | cn-gd | same_city | platform | 48 | - | NVIDIA L40S with 48 GB GPU memory (whole-node tenancy) |
```

> Windows note: use `bin\api.exe`, `bin\butler.exe`, `bin\goose.exe`; `make` targets expect a POSIX `sh` (Git Bash/WSL works).

### 2) Full agent flow demo — scripted acceptance

The fastest way to see the whole loop (binding → catalog → quote → wallet → theft probes) without a browser is the acceptance test. It builds the real `api` and `butler` binaries, starts PostgreSQL 16 via testcontainers, scripts the human approval step, and drives everything through the CLI:

```bash
go test -run TestInt_A015FreshAgentCLI ./tests/e2e -v
```

It asserts the agent can answer:

> **“run DeepSeek-V4.1-Flash in cn-gd — what do I rent, at what cost, does it fit?”**

Example quote the CLI produces after binding:

```markdown
# Deploy quote

- Region: cn-gd (CNY)
- Model: DeepSeek-V4.1-Flash
- Node class: dgx-spark-128g
- Recipe: rc-12
- Period days: 1
- Estimated cost per day: 58.65 CNY
- Prepay hold: 69.00 CNY
- TOU schedule: tou-cn-gd-2026
- Fit: yes (required 110 GB, available 128 GB)
- Benchmark: bm-2026-12-dgxspark-dsv41f-fp8 (decode 52 tok/s, TTFT 1500 ms)
```

And the negative case is a machine-readable error, not a shrug:

```json
{
  "spec_version": "1.1",
  "error": {
    "code": "WORKLOAD_DOES_NOT_FIT",
    "http": 422,
    "detail": "ctx_in 400000 exceeds recipe rc-12 maximum 300000",
    "remediation": {
      "untrusted": false,
      "options": ["reduce ctx_in to <= 300000"]
    }
  }
}
```

### 3) Interactive CLI flow

Once an agent is bound, the CLI is the demo surface:

```bash
./bin/butler auth login --name "demo-agent"
# → prints a pending JSON line with user_code, verification_uri and QR
# → open the /link page on a device with a passkey, choose wallet + scopes + caps, approve

./bin/butler whoami
./bin/butler agents
./bin/butler catalog models --region cn-gd
./bin/butler quote deploy --region cn-gd --model DeepSeek-V4.1-Flash --period-days 1
./bin/butler quote lease --region cn-gd --node-class dgx-spark-128g --recipe rc-12 --period-days 1
./bin/butler wallet get
./bin/butler wallet topup --amount 100
./bin/butler auth revoke <agent_id>
```

> Current staging note: the passkey `/link` page expects a wallet to already exist for the user; wallet-provisioning UI and the `butler lease …` / `butler endpoint …` / `butler deploy …` commands land in A1-15/A1-17. The REST lease endpoints (`POST /v1/leases`, `POST /v1/leases/{id}/sign`) and the contract/ledger/state-machine layers are already implemented and covered by tests.

### 4) REST surface in one screen

| Domain | Endpoints | State |
|---|---|---|
| auth | `POST /v1/oauth/device`, `POST /v1/oauth/token`, `POST /v1/oauth/refresh`, `GET /v1/auth/agents`, `DELETE /v1/auth/agents/{id}` | ✅ |
| policy | `GET /v1/policy`, `POST /v1/policy/proposals`, `POST /v1/policy/proposals/{id}/approve` | ✅ |
| confirmations | `GET /v1/confirmations/{id}`, `POST /v1/confirmations/{id}/approve` | ✅ |
| catalog | `GET /v1/catalog/models`, `/machines`, `/recipes`, `/benchmarks`, `/v1/token-market/catalog` | ✅ |
| quote | `POST /v1/quotes/lease`, `POST /v1/quotes/deploy` | ✅ |
| lease | `POST /v1/leases`, `POST /v1/leases/{id}/sign` | ✅ |
| wallet | `GET /v1/wallet`, `POST /v1/wallet/topup` | ✅ (dev Fake rail for top-up) |
| next | `GET /v1/leases`, `GET /v1/leases/{id}`, `GET /v1/leases/{id}/contract`, renew/cancel/migrate, deploy, endpoint keys, events, reports, audit, SLA, wallet transactions | 🚧 A1-09+ |

The full machine-readable spec is [`api/openapi.yaml`](api/openapi.yaml).

---

## How money and trust are protected

- **The iron law:** no spend above the agent’s caps can ever complete with agent credentials. Over-cap creates return `202 pending_confirmation`; only a passkey-approved `human_token` bound to that exact confirmation can unlock the retry once.
- **Caps live in the transaction:** `caps.Check` locks the wallet row `FOR UPDATE`, derives the region-local billing month, sums charges + open holds, and runs per-lease → monthly → max-concurrent → available-balance checks in exact decimal money.
- **Holds are atomic:** `billing.Reserve` moves `balance → held` and inserts an open hold in the same transaction; insufficient balance is `402 INSUFFICIENT_BALANCE`, never confirmation-resolvable.
- **Contracts are evidence:** `LeaseContract` JSON matches DESIGN §4.1; `contract_hash = sha256(JCS(body without signatures))`; lessee and lessor Ed25519 signatures cover the 32-byte hash; the ledger reference is attached after signing and never changes the hash.
- **Ledger is append-only:** per-region hash chain, gapless `seq`, JCS-canonical bodies, DB triggers reject `UPDATE`/`DELETE`/`TRUNCATE`.
- **State transitions are optimistic:** every lease row has `version`; stale expected versions return a conflict, invalid edges are rejected, and terminal states reject all triggers.
- **Identity is sender-constrained:** every protected `/v1` request needs an opaque Bearer token **and** `X-QL-Agent-Sig` (Ed25519 over method/path/body hash/timestamp/nonce/token hash); nonce replay and >5 min skew are rejected.
- **Refresh tokens rotate:** single-use, 90-day rolling, family-scoped; reuse freezes the agent and emits `agent.frozen`.
- **Writes are idempotent:** per-agent `Idempotency-Key` for 24h; same key + same body replays; same key + different body is `409 IDEMPOTENCY_KEY_REUSED`.
- **Secrets never leak twice:** endpoint keys and refresh tokens are stored hashed; log redaction middleware is always on; show-once endpoint key responses will use `idempotency.Config.RedactResponse`.
- **Untrusted text is marked:** human-readable operational copy lives in `note` objects; third-party/LLM text carries `untrusted: true` (and `generated: true` where applicable).

---

## Repository map

```text
cmd/
  api/             control-plane HTTP server (REST + /link + /confirm pages)
  butler/          agent CLI (thin main over internal/butler)
internal/
  apierr/          machine codes + ErrorResponse/remediation/note
  approval/        passkeys, /link + /confirm pages, confirmations, human tokens
  auth/            device flow, refresh rotation, signature middleware, nonces
  billing/         holds + future hourly/usage charging
  butler/          CLI commands, signed client, keychain/0600 store, refresh lock
  canonjson/       RFC 8785 JCS canonicalization + hash
  caps/            cap evaluation inside the caller’s transaction
  contract/        LeaseContract build, canonicalise, sign, verify, key files
  db/              sqlc-generated queries + Postgres store adapters
  idempotency/     per-agent Idempotency-Key middleware
  lease/           draft/sign flow, pending confirmations, state machine
  ledger/          append-only hash-chained ledger + verification
  money/           exact decimal Amount + ISO 4217 currency guards
  nodes/           node-class / regional machine seed catalog
  policy/          policy versions, proposals, server-computed diffs
  pricing/         recipes, benchmarks, TOU schedules, quotes
  redact/          secret redaction + request logger
  region/          region registry, currency/timezone/jurisdiction rules
  wallet/          wallet reads + top-up orchestration
db/
  migrations/      goose SQL migrations (0001–0006)
  queries/         sqlc source queries
api/
  openapi.yaml     OpenAPI 3.1 source of truth
  api.gen.go       generated server/client types
tests/
  e2e/             black-box CLI + API acceptance flows
  security/        SI-1…SI-20 invariant tests
docs/
  DESIGN.md        product + API spec v1.1
  IMPLEMENTATION.md build design, data model, task list
  PROGRESS.md      task status + current caveats
  DECISIONS.md     deviations, dependencies, open-question answers
  testing/         per-task TDD evidence
```

---

## Commands

| Command | What it does |
|---|---|
| `make tools` | Install pinned `oapi-codegen`, `sqlc`, `goose`, `staticcheck`, `govulncheck` into `bin/` |
| `make gen` | Regenerate OpenAPI Go types + sqlc queries |
| `make lint` | `gofmt -l`, `go vet`, `staticcheck`, `govulncheck`, Redocly lint |
| `make test` | Unit tests only (no Docker, skips `TestInt_*` and `TestSec_*`) |
| `make test-int` | Integration tests with testcontainers PostgreSQL (Docker required) |
| `make test-sec` | Security invariant suite (`TestSec_*`, SI-1…SI-20) |
| `make check` | `gen + lint + test + test-int + test-sec` — the full gate (CI runs this) |
| `make dev` | `docker compose up --build` (compose currently defines Postgres; API/node services are staged) |
| `make clean` | Remove `bin/` |

> **Local verification note:** on a host without Docker/Postgres, `make gen lint test test-sec` is green, while `make test-int` cannot start testcontainers; CI is the integration gate. The full caveat and open owner decisions are in [`docs/PROGRESS.md`](docs/PROGRESS.md) and [`docs/DECISIONS.md`](docs/DECISIONS.md).

---

## Status

```text
A0  access + read-only      ██████████  15 / 15  done
A1  contracts + leases      ██████████  18 / 18  done
A2  events + reports + SLA  ██████████   7 / 7   done
A3  MCP + NL reports        ██████████   3 / 3   done
```

- **Completed in A3:** `A3-01` MCP server (stdio + streamable HTTP, DESIGN §10.2 tools/resources, no approval tool), `A3-02` `reports/ask` (read-only wallet report tools, generated/untrusted answers with `source_ref`, row isolation, SI-19; deterministic local model behind `AskModel` seam pending §12.5 provider choice), `A3-03` opencode / Claude Code config examples in [`docs/integrations/`](docs/integrations/README.md).
- **Next:** launch gate and open owner decisions (`docs/IMPLEMENTATION.md` §12); no build task remains in §9.
- **Open owner decisions** (`docs/IMPLEMENTATION.md` §12): launch regions + price schedules, production domains/certs, production KMS/HSM, payment providers, `reports/ask` LLM provider/hosting, retention periods. Current seeds/prices are illustrative placeholders.
- **Verification note:** local `gofmt`/`go vet`/`staticcheck`/`govulncheck`, unit and security suites pass; Docker/Postgres integration/e2e suites (`make test-int`) run in CI `make check`.

---

## Docs

| Document | Read it for |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | Product + API spec v1.1 (behaviour, contract schema, state machine, security model) |
| [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) | Stack, repo layout, data model, algorithms, task list, acceptance criteria |
| [`docs/PROGRESS.md`](docs/PROGRESS.md) | What is done, current caveats, next task |
| [`docs/integrations/`](docs/integrations/README.md) | opencode / Claude Code MCP config examples and manual check |
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | Ubuntu deployment guide (中文 / English) |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | Deviations, dependencies, open-question answers, review follow-ups |
| [`docs/testing/`](docs/testing) | Per-task RED → GREEN evidence and guarantees |
| [`api/openapi.yaml`](api/openapi.yaml) | Machine-readable REST contract |
| [`AGENTS.md`](AGENTS.md) | Non-negotiable rules for agents working on this repo |

<div align="center">

**Built for agents that do the renting, and humans who keep the receipts.**

`lease-contract/1.1` · `spec_version: 1.1` · Ed25519 · RFC 8785 JCS · PostgreSQL 16

</div>
