<div align="center">

<img src="docs/assets/readme-hero.svg" alt="smartLease: Rent the machine. Keep the receipt." width="100%">

<br>

[![CI](https://github.com/abe87654321/smartLease/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abe87654321/smartLease/actions/workflows/ci.yml)
![Go 1.26](https://img.shields.io/badge/Go-1.26-0F8F86?logo=go&logoColor=white)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-0F8F86?logo=postgresql&logoColor=white)
![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1-0F8F86?logo=openapiinitiative&logoColor=white)
![Status: in development](https://img.shields.io/badge/status-in_development-FFB000)

[Architecture](#architecture) · [Quick start](#quick-start) · [CLI](#using-the-cli) · [REST API](#rest-api) · [Security](#how-money-and-trust-are-protected) · [Status](#status) · [Docs](#docs)

</div>

smartLease lets your own AI agent rent GPU machines for you, within spending limits you set. Every rental has a signed contract, and every charge is recorded in a ledger that can only be added to.

There is no shopping site. Your agent uses a command line tool, an MCP server or a REST API. Web pages exist only for what a person must do, such as approving a request that goes over the limit.

> [!NOTE]
> smartLease is in development and not open to the public. Payments use a test-only stand-in, and all prices and benchmarks are sample data.

**New here?** The illustrated introduction explains the whole idea without code: [English](docs/smartLease-intro.en.html) · [中文](docs/smartLease-intro.zh.html). GitHub shows these pages as source, so download one and open it in a browser.

## What it does

- **Quotes you can check.** A quote says whether the model fits in the machine's memory, and every speed figure names the benchmark it came from.
- **Limits the agent cannot pass.** You set the maximum per rental, per month and at once. Anything above that waits for your passkey.
- **Signed contracts.** The price, the data location and the policy you approved are all in the contract. Changing one character breaks the signature.
- **Three ways to pay.** Rent a whole machine by the hour (lease), pay per token (flow), or buy a token bundle in advance (plan).
- **Machine owners can join.** Owners list a machine, keep their own hours on a calendar and earn a share of what it brings in.

When these goals conflict, the order is security, then correct money, then convenience for agents.

## Architecture

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontSize": "16px", "lineColor": "#4F8F88", "edgeLabelBackground": "#E5F5F2", "tertiaryTextColor": "#0E2B30"}, "flowchart": {"curve": "basis", "nodeSpacing": 28, "rankSpacing": 48}}}%%
flowchart LR
  you(["<b>You</b><br/>phone + passkey"])
  agent(["<b>Your agent</b><br/>CLI, MCP or REST"])

  subgraph control["Control plane"]
    approve["<b>Approval pages</b><br/>set and raise limits"]
    api["<b>API</b><br/>quotes, contracts,<br/>limits, routing"]
    worker["<b>Worker</b><br/>billing, renewals,<br/>uptime checks"]
    db[("<b>PostgreSQL</b><br/>leases, wallets,<br/>ledger")]
  end

  tunnel["<b>Tunnel</b><br/>passes TLS through,<br/>can't read it"]

  subgraph machine["GPU machine"]
    gateway["<b>Node agent</b><br/>checks keys,<br/>counts tokens"]
    engine["<b>Model engine</b><br/>vLLM"]
  end

  you -->|"approves"| approve
  agent -->|"signed<br/>requests"| api
  agent ==>|"encrypted<br/>prompts"| tunnel
  approve --> db
  api --> db
  worker --> db
  tunnel ==> gateway
  gateway ==> engine
  api <-.->|"mTLS"| gateway

  classDef person fill:#FFB000,stroke:#B87400,stroke-width:1.5px,color:#0E2B30
  classDef service fill:#FFFFFF,stroke:#0F8F86,stroke-width:1.5px,color:#0E2B30
  classDef store fill:#0E2B30,stroke:#0F8F86,stroke-width:1.5px,color:#FFFFFF
  class you,agent person
  class approve,api,worker,tunnel,gateway,engine service
  class db store
  style control fill:#E5F5F2,stroke:#B5DAD3,color:#0E2B30
  style machine fill:#E5F5F2,stroke:#B5DAD3,color:#0E2B30
  linkStyle default stroke:#4F8F88,stroke-width:2px
  linkStyle 2,6,7 stroke:#E09A00,stroke-width:3px
```

Amber arrows carry your prompts, and teal arrows carry control traffic. Prompts go through the tunnel to the GPU machine and never pass through the control plane. The tunnel routes by server name only, and TLS ends on the machine itself.

| Part | Code | What it does |
|---|---|---|
| Command line tool | `cmd/butler` | Signs requests with the agent's own key. Answers in JSON or Markdown. |
| MCP server | `cmd/mcp` | 20 tools over stdio or local HTTP. None of them can approve a request. |
| API and approval pages | `cmd/api` | Serves `/v1`, the passkey pages (`/link`, `/confirm`), the owner and admin consoles, and a separate mTLS channel for machines. |
| Worker | `cmd/worker` | Hourly billing, token usage, renewals, plan refunds, uptime credits, owner calendars and webhooks. |
| Node agent | `cmd/nodeagent` | Runs on the GPU machine. Starts the model, opens the tunnel, checks endpoint keys and meters tokens. |
| Database | `db/migrations` | PostgreSQL 16 holds all state, including the ledger. |

## Quick start

You need Go 1.26, Docker, and `make` with a POSIX `sh`. On Windows, Git Bash or WSL works, and the binaries end in `.exe`.

**1. Start the database and the API**

```bash
docker compose up -d postgres
export DATABASE_URL='postgres://lease:lease_dev_only@localhost:5432/compute_lease?sslmode=disable'

make tools
./bin/goose -dir db/migrations postgres "$DATABASE_URL" up
go build -o bin/api ./cmd/api
go build -o bin/butler ./cmd/butler

# Development settings only. Never use these in production.
export APP_BASE_URL='http://localhost:8080'
export SESSION_SECRET='0123456789abcdef0123456789abcdef'
export DEV_FAKE_PAYMENTS=true
export DEV_EPHEMERAL_PLATFORM_SIGNER=true
./bin/api
```

**2. Browse the catalog from a second terminal.** No login is needed.

```bash
export BUTLER_API_URL='http://localhost:8080'
./bin/butler --format md catalog machines --region cn-gd
./bin/butler --format md catalog benchmarks --region cn-gd
```

**3. Watch an agent do the whole job.** This test starts its own database, builds the real API and CLI, connects a new agent and asks for a quote. The human approval is scripted, so you don't need a passkey.

```bash
go test -run TestInt_A015FreshAgentCLI ./tests/e2e -v
```

The agent ends up with a quote like this:

| Quote for DeepSeek-V4.1-Flash in `cn-gd` | |
|---|---|
| Machine | `dgx-spark-128g` |
| Fits in memory | yes, 110 of 128 GB |
| Speed | 52 tokens/s, first token in 1500 ms |
| Benchmark | `bm-2026-12-dgxspark-dsv41f-fp8` |
| Expected cost per day | 58.65 CNY |
| Held at signing | 69.00 CNY |

If the model does not fit, the agent gets an error it can act on:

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

## Using the CLI

Connect an agent once. The command prints a code and a link. Open the link on a device with a passkey, then choose the wallet, permissions and limits.

```bash
./bin/butler auth login --name "my-agent"
```

> [!IMPORTANT]
> There is no page for creating a wallet yet. On a test setup you add one with SQL, as described in section 7 of [`DEPLOYMENT.md`](DEPLOYMENT.md).

Then ask for a quote, rent and check the bill:

```bash
./bin/butler quote deploy --region cn-gd --model DeepSeek-V4.1-Flash --period-days 1
./bin/butler lease create --region cn-gd --node-class dgx-spark-128g --recipe rc-12 --period-days 1
./bin/butler deploy run <lease_id>
./bin/butler endpoint key create <lease_id>
./bin/butler reports summary
```

`lease create` signs at once when the request is within your limits. Otherwise it returns a confirmation for you to approve.

| Command group | Use it to |
|---|---|
| `auth`, `whoami`, `agents`, `policy` | connect or revoke agents, see the limits, propose a change |
| `catalog`, `quote`, `benchmark` | compare machines and models, get prices, record a benchmark |
| `lease`, `deploy`, `endpoint` | rent, start the model, manage endpoint keys |
| `token` | create flow and plan contracts, pool keys and sessions |
| `wallet`, `reports`, `ask`, `sla`, `audit`, `events` | follow money, usage and uptime |
| `lessor` | apply as an owner, manage machines, calendar and revenue |

To use smartLease from Claude Code or opencode instead, see [`docs/integrations/`](docs/integrations/README.md).

## REST API

The full contract is [`api/openapi.yaml`](api/openapi.yaml). Catalog reads are public. Everything else needs an access token and a request signature.

<details>
<summary><b>Endpoints by area</b></summary>

<br>

| Area | Endpoints under `/v1` |
|---|---|
| Agents | `/oauth/device`, `/oauth/token`, `/oauth/refresh`, `/auth/agents` |
| Policy and approvals | `/policy`, `/policy/proposals`, `/confirmations/{id}` |
| Catalog | `/catalog/models`, `/machines`, `/recipes`, `/benchmarks`, `/market-data`, and `/token-market/catalog` |
| Quotes and benchmarks | `/quotes/lease`, `/quotes/deploy`, `/benchmarks/run` |
| Leases | `/leases`, `/leases/{id}`, and under it `/contract`, `/sign`, `/renew`, `/cancel`, `/suspend`, `/resume`, `/migrate`, `/deploy`, `/endpoint`, `/endpoint/keys` |
| Flow and plans | `/token-contracts`, `/token-contracts/{id}/sign`, `/token-contracts/{id}/keys`, `/token/sessions` |
| Wallet | `/wallet`, `/wallet/topup`, `/wallet/transactions` |
| Reports | `/reports/summary`, `/usage`, `/cost`, `/performance`, `/sla`, `/anomalies`, `/comparison`, `/ask` |
| Events and audit | `/events`, `/events/stream`, `/events/subscriptions`, `/sla/probes`, `/audit` |
| Machine owners | `/lessors/applications`, `/lessors/me`, `/lessors/me/revenue`, `/lessors/nodes`, `/lessors/calendar` |

</details>

## How money and trust are protected

**The main rule:** an agent's credentials alone can never complete spending above its limits. The server returns `202 pending_confirmation`, and only a passkey approval for that exact request unlocks it, once.

| Risk | Protection |
|---|---|
| Two requests race past a limit | Limits are checked inside the money transaction, with the wallet row locked. |
| The wallet can't cover a rental | The hold is taken in the same transaction. Too little balance returns `402 INSUFFICIENT_BALANCE`, which approval can't override. |
| A contract is changed later | Both sides sign its SHA-256 hash with Ed25519, over canonical JSON (RFC 8785). |
| The books are edited | Ledger entries form a hash chain per region, and database triggers reject updates and deletes. |
| An access token is stolen | It is useless without the agent's private key, which signs every request. Replayed or old requests are refused. |
| A refresh token is reused | Refresh tokens work once. Reuse freezes the agent. |
| A request is sent twice | Writes carry an `Idempotency-Key`. The same request replays its first answer for 24 hours. |
| Secrets leak | Endpoint keys are shown once and stored as hashes. Logs are redacted. |
| Text tries to trick an agent | Text from third parties or a language model is marked `untrusted: true`. |

## Status

All planned build phases are finished, but the service is not open yet.

| Phase | Scope | Tasks done |
|---|---|---|
| A0 | Agent login, catalog, quotes | 15 of 15 |
| A1 | Contracts, leases, billing, machines | 18 of 18 |
| A2 | Events, reports, uptime credits | 7 of 7 |
| A3 | MCP server, questions in plain language | 3 of 3 |
| B0 | Pausing a lease, no charge for downtime | 8 of 8 |
| B1 | Pay per token (flow) | 10 of 10 |
| B2 | Prepaid bundles (plans) | 10 of 10 |
| B3 | Machine owners | 10 of 10 |
| B4 | Machine selection, cost comparison, market data | 5 of 5 |

**Still needed before launch**

- Real payment providers. Top-ups use a test stand-in, and owner payouts are recorded but not paid.
- Real price lists and measured benchmarks. Benchmark results are recorded as submitted, not run by the platform.
- Production tunnel servers, domains, certificates and signing key storage.
- An outside security review and penetration test, and a compliance check for each region.
- Pages for sign-up and wallet creation.

Open decisions are listed in section 12 of [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md). Task history and known limits are in [`docs/PROGRESS.md`](docs/PROGRESS.md).

## Development

| Command | What it does |
|---|---|
| `make tools` | Installs the pinned tools into `bin/` |
| `make gen` | Regenerates the OpenAPI types and SQL queries |
| `make lint` | Runs the format, vet, static analysis, vulnerability and API spec checks |
| `make test` | Runs unit tests, without Docker |
| `make test-int` | Runs integration tests against PostgreSQL in Docker |
| `make test-sec` | Runs the security rule tests |
| `make check` | Runs all of the above except `tools`. CI runs this on every push to `main` and every pull request |

<details>
<summary><b>Repository map</b></summary>

<br>

```text
api/                 OpenAPI 3.1 source and generated Go types
cmd/                 the five programs: api, butler, mcp, nodeagent, worker
db/                  migrations and SQL queries
deploy/dev/          tunnel server config for development
docs/                design, decisions, progress, integrations
internal/
  auth, approval, policy, caps          who may do what, and up to how much
  pricing, benchmarks, marketdata       catalog, quotes and price references
  lease, contract                       rentals and signed contracts
  tokenflow, tokencontract, router      flow, plans and machine selection
  billing, wallet, ledger, money        charges, holds and the hash chain
  nodes, endpointkeys, sla              machines, keys and uptime
  lessor                                machine owners, calendar, revenue
  events, reports, audit                what happened, and what it cost
  butler, mcp                           shared agent client and MCP tools
nodeagent/           gateway, supervisor and tunnel for the GPU machine
tests/               end-to-end and security tests
```

</details>

## Docs

| Document | Read it for |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | How the product and API behave |
| [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) | Data model, algorithms and task list |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | Why things are the way they are |
| [`docs/PROGRESS.md`](docs/PROGRESS.md) | What is done and what to watch out for |
| [`docs/integrations/`](docs/integrations/README.md) | Setup for Claude Code and opencode |
| [`docs/testing/`](docs/testing) | Test evidence for each A-phase task |
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | Deploying on Ubuntu (中文 / English) |
| [`AGENTS.md`](AGENTS.md) | Rules for agents that work on this code |
