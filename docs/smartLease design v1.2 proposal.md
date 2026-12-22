# smartLease design v1.2 proposal

2026年12月20日 · @abe

## Summary

The research moves smartLease from “rent a whole node” toward “sell tokens from many owners’ idle machines”, and that is a new product line, not a patch to v1.1. I recommend doing it in three tiers, each shippable on its own, and editing DESIGN.md / IMPLEMENTATION.md tier by tier after you approve.

| Tier | What it is | Size | Touches the money path? |
| --- | --- | --- | --- |
| 1. Harden the lease product | C-1 to C-5: accelerator inventory, honest downtime billing, cost per token, engine versions, `suspended` state | about 2 weeks, all additive | Yes (C-1, C-5) |
| 2. Token flow and plans | Pool key, flow (spot) contracts, plan (prepaid quota) contracts, routing | about 4 to 5 weeks | Yes, new contract kinds |
| 3. Supply side (lessors) | Owner profiles, sale calendar (declaration system), drain, reputation, retirement, revenue ledger | about 4 weeks + compliance gate | Yes, payouts |

What stays the same: every v1.1 hard rule (Money type, caps in one transaction, human-only approval, signed requests, append-only ledger, show-once keys), the A0 to A3 code, and the `/v1` response shapes. Everything below is additive.

Two things the research does not resolve and I need your call on: how a pool key routes traffic without breaking the “no plaintext through the tunnel” rule (Tier 2), and whether to sell per accelerator card instead of per node (Tier 1).

## Tier 1: harden the lease product

Tier 1 fixes real gaps in what was built yesterday, with no change to the product’s shape. Recommended order: C-2, C-5, C-3, C-4, then C-1.

| # | Change | Why (research) | Code impact |
| --- | --- | --- | --- |
| C-2 | Structured accelerator inventory per node class: model, count, VRAM per card, power, interconnect. Quote fit-check sizes per card and tensor-parallel degree, not one memory number | Node classes are a Go seed with a single `MemoryGB` (`internal/nodes/catalog.go`); a Gaudi 2 box is 8 x 96 GB over RoCE, not 768 GB unified, so today’s fit-check would pass workloads that don’t fit | New migration `node_accelerators`; `NodeClass` gains accelerators; `pricing/quote.go evaluateFit`; `GET /catalog/machines` adds fields (additive) |
| C-5 | Billing tick does not charge `rental_hour` for windows the platform probe marks down; `sla_breach` still fires | 1CatDL bills only confirmed-running time; cleaner than charging then crediting | `billing.Service.RunHourly` joins `sla_samples`; SLA credit then applies to the smaller charged base (no double compensation); contract adds `billing.downtime: "not_billed"`; security review required |
| C-3 | `cost_per_1k_tokens` = (rental + usage − credits) ÷ tokens out, in `reports/summary` and `reports/performance` | The number users actually compare against official APIs | `internal/reports` + OpenAPI (additive); the “vs buying hardware” column waits for a price source (C-7) |
| C-4 | Recipe engine becomes image + version (for community forks like 1Cat-vLLM-Gaudi); every benchmark pins that engine version and its method | Gaudi 2 speed depends on a specific fork; an unpinned benchmark misleads | `pricing.Recipe` / `Benchmark`, `recipes` and `benchmarks` columns, contract `workload.engine_version` (additive) |
| C-1 | New lease state `suspended`: `active → suspended → active`, auto-release after `release_after_hours` (default 48h). Contract `pricing.retention` sets the suspended rate | Re-pulling tens of GB of weights takes tens of minutes; 1CatDL proves the demand | Migration widens `leases.state` CHECK; `lease/state.go` edges; billing tick bills retention rate; renewal evaluator skips suspended; caps count suspended leases; node agent stops runtime but keeps weights; endpoint returns 503 while suspended; new `POST /leases/{id}/suspend` and `/resume` |

Contract version: C-1, C-4 and C-5 add signed terms, so new contracts become `lease-contract/1.2`. Existing 1.1 contracts keep their signed meaning; `contract.Verify` must accept both.

Decision inside Tier 1: 1CatDL sells one card per customer, which it argues is where the revenue is. Design §4.5 keeps whole-node tenancy for isolation. I recommend keeping whole-node, but allowing a node class to be a single-card passthrough VM with its own node certificate. That gives per-card sales with VM-level isolation and no tenancy change.

## Tier 2: token flow and plans

Tier 2 adds two new contract kinds next to the lease, reusing the existing trust layer (contracts, signatures, ledger, caps, confirmations, show-once keys). Start it on platform nodes only, so it ships before any community supply exists.

| Piece | Design | Code impact |
| --- | --- | --- |
| Contract kinds | `contract.kind`: `lease` (today) · `flow` (pay per token, no rental) · `plan` (prepaid quota: recipe, region, in/out/cache tokens, valid days, max concurrency, max context, price, `overflow_policy: flow \| hard_stop`) | `internal/contract` new body variants; `contracts.lease_id` becomes nullable with a `kind` column; new `POST /v1/token-contracts`, `GET /v1/token-contracts/{id}` |
| Pool key | Endpoint key bound to a flow or plan contract instead of one lease; caps and wallet balance bound the worst-case loss | `endpoint_keys` gains `contract_id` + `scope_kind`; lease keys unchanged; hard rule 6 unchanged |
| Metering | Reuse `usage_batches` + `usage_prices` + TOU. Plans draw down a quota counter first, then overflow to flow price or 429 | New `plan_quota` table updated in the same transaction as the usage charge |
| Per-request pre-charge (N-1) | Not needed at first: today’s rule (throttle at cap, platform absorbs at most 60 s of overage) already bounds exposure. Add a DB-transaction hold per request only if abuse shows up; never the Redis path | None now |
| Plan expiry | Unused quota refunded pro rata within 24h; v1 guarantees money, not throughput (decision A) | Worker job `plan.expire` + ledger entries |
| Strategy routing | `cheapest` / `best_value` / `strongest`, session-sticky by default (D2). Admission first (data class, region, sale calendar), ranking second | New `internal/router`; needs benchmark freshness (C-4) and capability scores (C-6) before `best_value` / `strongest` work |

### Conflict: pool keys vs “no plaintext through the tunnel”

Hard rule 11 says frps routes by SNI only and TLS ends on the node. A pool key has no fixed node, so something must read the request to pick one, which means terminating TLS on a platform router. Two ways out:

1. **Session resolution (recommended).** The client calls `POST /v1/token/sessions` with the pool key; the platform picks an owner by strategy and returns a per-session node URL + short-lived session key. Traffic still goes SNI-passthrough to the node. Keeps rule 11 and gives session stickiness for free. Cost: plain OpenAI clients need a thin shim (butler / MCP / SDK) instead of a single `base_url`.
2. **Platform router terminates TLS.** One `base_url`, any OpenAI client works. Cost: rule 11 is relaxed for flow/plan traffic; the platform can see prompts, which must be stated in `data_terms` and is a harder sell for `internal` data.

## Tier 3: supply side (lessors)

Tier 3 is the genuinely new surface: machine owners as a second party. It pulls community nodes forward from the A4+ roadmap row, under the existing §9.3 rules (no `confidential` data, platform image, disk encryption, frp only).

| Piece | Design | Code impact |
| --- | --- | --- |
| Lessor identity | Existing `users` + a `lessor` role and a public `lessor_profiles` row (display name marked untrusted, hardware summary, recipes, price, reputation, uptime) | New tables; `nodes.owner_id`; approval pages for onboarding |
| Sale calendar (decision B, made) | Weekly schedule + ad-hoc self-use windows with a minimum lead time. Before a self-use window the platform stops new routing and lets in-flight requests finish. Undeclared self-use inside a sold window is a violation | New `node_availability` table; router admission reads it; node agent reports drain complete |
| Short-slot rentals | Long sold windows (threshold such as 4h, to decide) can be sold as whole-node slots, reusing the lease contract | Lease create checks the window fits the calendar |
| Reputation | Lead time, accuracy, no-shows, violations; affects ranking and revenue share | `lessor_reputation` events, recomputed by a worker |
| Retirement | 30-day notice, plans stop drawing on that node, leases get the existing same-region migration offer, frpc credentials revoked | Reuses `lease.migration_offered`; new `node.retiring` event |
| Revenue and per-owner billing | One wallet pays; bills show a line per owner. Ledger entries gain an owner index; owner revenue is a separate append-only account (N-2) | `usage_batches.node_id` → owner; new `lessor_accounts`; `reports/usage?group_by=lessor`; payouts stubbed behind an interface |
| Owner console | Passkey login (already built), admin money actions logged one by one, audit kept separate from usage logs (N-5) | Mostly reuse of `internal/approval` |

Gated, per AGENTS.md: real payouts to owners need a payment-rail task you approve, and CN tax treatment of individual income (plus the N-7 compliance list: filing, content safety, real-name, log retention) needs counsel before launch.

## Decisions needed

| # | Question | Recommended |
| --- | --- | --- |
| R | How pool keys route without breaking hard rule 11 | Session resolution (Tier 2, option 1) |
| T | Per-card sales vs whole-node tenancy | Keep whole-node; allow single-card passthrough VMs as their own node class |
| A | Plans guarantee throughput or only money | Money only in v1.2; throughput tier later on platform nodes |
| C | Who sets owner prices | Platform sets price, owner gets a share; owner pricing later |
| D2 | Routing granularity | Session-sticky; per-request as an opt-in mode |
| S | Price while `suspended` | Reduced retention rate with a 48h release (cheaper than 1CatDL’s full rate) |
| L | Lessor identity | `users` + `lessor` role, not a new principal |

## Not adopting

SSH / whole-VM delivery, top-up codes and sign-up bonuses, operator-set prices, plain HTTP (from 1CatDL); in-process JS plugins, float price ratios, cache-first pre-charge as the default path, consumer features like check-ins and fines, and any AGPL code from new-api. Token resale from official APIs (C-8) stays out of scope as a business decision.

## Proposed roadmap

1. **B0, Tier 1 (about 2 weeks):** C-2, C-5, C-3, C-4, C-1; DESIGN and IMPLEMENTATION updated to v1.2 first, then tasks B0-01… in IMPLEMENTATION §9.
2. **B1, flow contracts + pool key on platform nodes (about 2 weeks):** needs decision R.
3. **B2, plans + quota + expiry refunds (about 2 weeks).**
4. **B3, lessors + calendar + drain + retirement + revenue ledger, payouts stubbed (about 4 weeks):** needs decisions C and L.
5. **B4, strategy routing, comparison reports, user-run benchmarks (C-6), market data feed (C-7).**
6. **Gate:** external security review and regional compliance checklist before community supply or payouts go live.

The security review rule in AGENTS.md applies to every tier: each touches `internal/billing`, `internal/endpointkeys` or `api/openapi.yaml`.
