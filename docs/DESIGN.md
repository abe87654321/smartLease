# smartLease API Design — v1.2

> Core thesis: **Bring Your Own Agent (BYOA).** The user's home agent (Claude Code / Codex / Devin / OpenClaw / opencode / pi / hermes / workbuddy…) **is** the front end. The website is demoted from "experience entrance" to a **headless service + trustworthy contract ledger + reporting surface**. The customer account console (`/account`) is a read-and-settings human surface for wallet owners; it does not change this thesis — renting stays with the agent.
> What we build is four things: **an MCP server, a CLI, a machine-readable lease contract, and a reporting + trust layer.**
> Design priority order: **security > correctness of money > agent experience > everything else.**
> Version v1.2 · 2026-12-19 (Tier 1) + 2026-12-20 (Tier 2: token flow and plans; Tier 3: lessor supply) + 2026-12-21 (Tier 4: strategy routing, comparison reports, user benchmarks, market data) · Supersedes v1.1 · Prereading: "Compute Butler — Conversational Design", "qlsoulmate Feature Inventory", "smartLease design v1.2 proposal"

---

## 0. Changes from v1.0

| # | Area | v1.0 | v1.1 decision |
|---|---|---|---|
| 1 | Auto-renew | renewal could extend up to 30 days silently, conflicting with caps | Renewal is **explicitly chosen by the user** (mode, period, budget). Every renewal counts against caps; anything over cap → `pending_confirmation` (§5.3) |
| 2 | Renewal source of truth | rules in both contract and policy | **Policy is the source of truth**; contract stores a signed snapshot + `policy_ref`. At renewal time the **stricter** of snapshot and current policy wins; "off" always wins (§5.4) |
| 3 | Price condition | "price per day" undefined with peak/valley | `last_period_actual_cost_per_day` = actual rental charged in the last period ÷ days (§5.4) |
| 4 | Usage vs caps | token charges outside caps | Caps cover **rental + usage**. Real-time metering, `cap.warning` at 80%, endpoint throttled at 100% (§5.5) |
| 5 | `sla_breach` | a dead-end state | Now an **event + `sla_status` flag** on the lease (§4.2) |
| 6 | Endpoint keys | retrievable any time | **Shown once**, stored hashed, rotatable, revocable (§3.5) |
| 7 | `commit_amount` | undefined | Replaced by `prepay_hold` + `min_billable_hours` (§4.3) |
| 8 | Phishing on device/confirm flows | not addressed | Server-rendered approval pages with agent identity + full action details (§3.2, §5.3) |
| 9 | Token type | 90-day JWT | Opaque, sender-constrained access tokens (1h) + rotating refresh tokens (§3.3) |
| 10 | Untrusted text | UGC only | Also `reports/ask` answers, `contract.proposed` terms, `note` fields (§7) |
| 11 | Idempotency | turn id + index | Scoped per agent; body mismatch → 409 (§7) |
| 12 | Agent signatures | legal basis unclear | Contract carries `authorization` linking to the human-approved policy version (§4.1) |
| 13 | Region / currency | USD with CN schedule & Feishu | **Region-native**: CN → CNY, US → USD, others → local ISO 4217 currency (§2.2) |
| 14 | Data location | absent | `data_residency` is a signed contract term (§4.1) |
| 15 | Community nodes | "zero retention" claimed | Restricted to non-sensitive workloads; honesty about enforcement (§9.3) |
| 16 | SLA | uptime only | Local latency targets, maintenance windows, site outages, dual measurement, credit tiers (§4.4) |
| 17 | Network | tailnet | **frp** tunnels to in-region frps, TLS passthrough (§2.3) |
| 18 | Events delivery | webhooks primary | `butler watch` (SSE) + polling primary; webhooks optional (§6.2) |
| 19 | Jargon | `gongfa_id` | Renamed `recipe_id` (deployment recipe: model + quant + engine + params) |
| 20 | Hardware claims | unverified throughput | Quotes must cite a measured `benchmark_id`; v1 = whole-node tenancy (§4.5) |

### 0.1 Changes from v1.1 (v1.2 — Tier 1: harden the lease product)

All v1.2 Tier 1 changes are additive: every v1.1 hard rule, the A0–A3 code and the `/v1` response shapes are unchanged. The contract spec advances to `lease-contract/1.2`; existing 1.1 contracts keep their signed meaning and `contract.Verify` accepts both versions.

| # | Area | v1.1 | v1.2 decision |
|---|---|---|---|
| C-1 | Lease state machine | no suspended state | New `suspended` state: `active → suspended → active` (events `lease.suspended` / `lease.resumed`), auto-release `suspended → terminated` after the signed `pricing.retention.release_after_hours` (default 48h), lessee cancel while suspended → `terminating` (§4.2) |
| C-2 | Accelerator inventory / fit | single `MemoryGB` number per node class | Structured accelerators per node class (`model`, `count`, `vram_gb_per_card`, `power_w`, `interconnect`); the fit check sizes per-card memory by tensor-parallel degree and fails closed when no TP degree fits (§4.5) |
| C-3 | Cost per token | no cost-per-token metric | `cost_per_1k_tokens` = (rental + usage − credits) ÷ (tokens_out / 1000), added to `reports/summary` and per-lease `reports/performance` (§6.1) |
| C-4 | Recipe engine | engine family name only | Recipes are image + version (`engine_image`, `engine_version`); every benchmark pins the recipe's engine version and measurement `method`; contracts record `workload.engine_version` (§4.1) |
| C-5 | Downtime billing | charge the hour, then SLA-credit it | a completed hour marked down by the platform probe is not billed (`pricing.billing.downtime: "not_billed"`); SLA credits apply to the smaller charged-rental base, never both (§4.3) |
| T | Tenancy granularity | whole node per lease (implicit) | whole-node tenancy kept (decision T); a single-card passthrough VM is allowed as its own node class with its own node certificate — per-card sales with VM-level isolation, no tenancy change (§4.5) |
| S | Pricing while suspended | unspecified | suspended retention rate = 20% of the daily list rate, auto-release after 48 hours (decision S); the signed `pricing.retention` term is authoritative (§4.1, §4.3) |

### 0.2 Changes from v1.1 (v1.2 — Tier 2: token flow and plans)

Tier 2 adds two new contract kinds next to the lease — `flow` (pay per token, no rental) and `plan` (prepaid quota) — reusing the existing trust layer (contracts, signatures, ledger, caps, confirmations, show-once keys). Every v1.1 / v1.2-Tier-1 hard rule, the A0–A3 code and the `/v1` response shapes are unchanged; everything below is additive. Tier 2 ships in stages: **B1 = `flow` contracts + pool keys + session resolution on platform nodes only**, **B2 = `plan` prepaid quota (shipped — the `plan` terms marked "B2" below are implemented per §4.1/§6.1/§8.7)**; lessors in B3; strategy routing in B4.

| # | Area | v1.1 | v1.2 decision |
|---|---|---|---|
| Contract kinds | only `lease` contracts | `contract.kind`: `lease` (today) · `flow` (pay per token, no rental, no hold) · `plan` (prepaid quota: recipe, region, in/out/cache tokens, valid days, max concurrency, max context, price, `overflow_policy: flow \| hard_stop`); flow/plan use a new signed spec `token-contract/2.0` with its own body; B1 implements `flow` only, `plan` shipped in B2 (§4.1) |
| Pool keys | endpoint key bound to one lease | **Pool key**: endpoint key bound to a signed `flow`/`plan` contract instead of one lease (`endpoint_keys` gains `contract_id` + `scope_kind`); caps and wallet balance bound the worst-case loss; lease keys and hard rule 6 unchanged (§3.5) |
| Routing (decision R) | fixed per-lease endpoint URL | **Session resolution (owner-confirmed):** the client calls `POST /v1/token/sessions` with the pool key; the platform picks a node and returns a per-session node URL + short-lived `qls_` session key. Traffic stays SNI-passthrough to the node gateway — **hard rule 11 preserved** (the platform never terminates prompt TLS); plain OpenAI clients use a thin shim (butler / MCP / SDK) instead of a single `base_url` (§2.3, §3.5) |
| Pool nodes | platform nodes serve leases | **Platform pool deployments**: dedicated platform nodes (a node with a lease assignment never serves a pool deployment) pinned to a recipe/model from the catalog serve pool sessions (§4.1) |
| Flow billing | prepay hold for rental; usage charged daily | **No hold on flow**: usage is charged directly against wallet balance at the contract's pinned `usage_prices` ref (`per_1M_tokens`); the agent's **monthly spend cap includes lease + flow usage** (credits/refunds excluded); overage above cap/balance is absorbed by the platform (same ≤ 60 s metering rule as lease usage); **no per-contract daily throttle in B1** — the monthly cap + wallet bound exposure (§4.3, §5.5) |
| Plans (B2) | — | `plan` = prepaid quota: server-computed price (exact sum of quota × per-1M catalog usage prices, no discount in B2), **purchased at Sign** (wallet debit + caps in the sign transaction, no hold); usage **draws down the in/out/cache quota counters first** (same transaction as the usage charge, no double charge), then overflows at the contract's flow `usage.price_ref` or 429 (`overflow_policy: flow \| hard_stop`); unused quota refunded pro-rata at expiry (24 h SLO bound — the worker settles every overdue plan; `price × remaining_weighted / total_weighted`, weights = per-1M component prices); **decision A (owner-confirmed, concrete form): plans guarantee throughput as well as money in v1.2 — benchmark floor + rolling measurement credits**: floors pinned from a `benchmark_id`, per-request `duration_ms`/`ttft_ms` measured at the gateway, wallet credit tiers (10/25/50 %, capped) on completed rolling windows (default 60 min) with ≥ 100k output tokens (§4.1) |
| Routing (decision D2) | — | strategy routing (`cheapest` / `best_value` / `strongest`) is **session-sticky by default** (decision D2, owner-confirmed; per-request ranking opt-in); B1 routes deterministically (admission by the contract's region + recipe/model, then first active pool deployment) until B4 adds strategy ranking (§8.8) |
| Lessor supply (B3) | platform-only supply | lessor identity = existing `users` + a `lessor` role, not a new principal (decision L, owner-confirmed, applies from B3); pricing: the **platform sets the price and the owner gets a share** (decision C, owner-confirmed, applies from B3; owner-set pricing later); sale calendar, drain, reputation, retirement, revenue ledger — B3 (§9.3) |
| Events | lease/endpoint/… catalog | new events `token_contract.created / token_contract.signed`, `token_session.created / token_session.revoked`; `endpoint.issued / endpoint.key_rotated / endpoint.key_revoked` payloads gain additive `contract_id` + `scope_kind` for pool keys (§6.3) |
| API | lease endpoint keys | new paths `POST /v1/token-contracts`, `POST /v1/token-contracts/{id}/sign`, `GET /v1/token-contracts/{id}`, `POST /v1/token-contracts/{id}/keys`, `GET /v1/token-contracts/{id}/keys`, `DELETE /v1/token-contracts/{id}/keys/{key_id}`, `POST /v1/token/sessions` (§10.1) |
| CLI | lease/endpoint commands | `butler token contract create\|sign\|get`, `butler token key create\|list\|revoke`, `butler token session --pool-key qlk_…` (§10.3) |

### 0.3 Changes from v1.1 (v1.2 — Tier 3: lessor supply and owner revenue)

Tier 3 adds machine-owner (lessor) supply next to platform supply: owners onboard on the existing identity (**decision L, owner-confirmed: `users` + a `lessor` role — not a new principal**), own nodes, declare a **sale calendar** the platform's admission respects (**decision B, owner-confirmed: declared windows with a minimum lead time**), and receive a configured share of what their nodes earn (**decision C, owner-confirmed: the platform sets the price, the owner gets a share**). Every v1.1 / v1.2 hard rule, the A0–A3 code and the `/v1` response shapes are unchanged; everything below is additive (A0 freeze: fields/params only). B3 ships in one stage; strategy routing (B4) later consumes the reputation data.

| # | Area | v1.1 | v1.2 decision |
|---|---|---|---|
| Lessor identity (decision L) | no owner principal | lessor = existing `users` + a `lessor` role (onboarding is a **human-approved application** — no agent credential can approve, hard rule 3); a public `lessor_profiles` row carries `display_name` + `hardware_summary` (both returned with `"untrusted": true`, hard rule 7), region, status (`pending`/`active`/`suspended`/`rejected` — the public read exposes `active` only; the owner's `/me` read returns the real status), `reputation_score`/`uptime_pct` (30-day worker recompute, tier derived); the public profile additionally exposes **`recipes`** (the catalog recipes of the owner's active, non-retiring nodes' node class — derived read-time, never stored) and **`price`** (the platform list price for the owner's node classes in the profile region — read-time from the pricing catalog, decision C platform-set) (§10.1) |
| Node ownership | platform-only nodes | `nodes.owner_id` links a node to its lessor (platform nodes keep it NULL — today's behaviour); a lessor-owned node is a community node: the §9.3 constraints apply unchanged (`node_trust: "community"`, `retention_enforcement: "owner_agreement"`, no `confidential` data, platform image + disk encryption + frp-only); ownership is region-scoped (hard rule 10) |
| Sale calendar (decision B) | — | the owner declares availability: **weekly recurring windows** (weekday + node-local start/end) and **ad-hoc windows** (self-use or one-shot sale, exact UTC); **minimum lead time default 24 h** (configurable per window — a window locks at the lead boundary, no silent change under a renter's feet) and **1 h granularity**; admission (lease create/sign + renewal, token session creation, the B4 router) checks the node's calendar deterministically; **undeclared self-use is a reputation `violation`** (§9.3) |
| Drain | — | ahead of a declared self-use window the platform **drains** the node (lead default 15 min, configurable): the node stops accepting new sessions/requests (gateway `503 NODE_DRAINING`; rejected requests are not metered), in-flight requests finish, the node reports completion; events `node.self_use_draining`/`node.drain_completed`, `node.self_use_started/ended` (§6.3) |
| Short slots | day-based lease periods | a declared sale window **≥ 4 h** on an owner node is sellable as a **short-slot whole-node rental reusing the lease contract** (period aligned to the window, proration at the existing min-billable-hour rule, hold at the pro-rated list rate, caps in the same tx — hard rule 2); renewal respects the calendar (§4.2) |
| Reputation | — | objective supply events — `lead_time` (self-use within the declared window), `accuracy` (drain/availability accuracy), `no_show` (failed drain), `violation` (undeclared self-use, admin disputes) — are recorded with fixed weights (`lead_time`/`accuracy` +1, `no_show` −5, `violation` −10 — DECISIONS B3-01 fix round 1) and a worker recomputes a rolling **30-day** score (`clamp(raw, 0..100)` + derived tier) + uptime per owner/node; exposed on the public profile; a **B4 ranking input only — it never overrides the calendar/admission gate, never alters money history, and never changes the revenue share** (flat platform-configured owner share) (§9.3) |
| Retirement | — | the owner retires a node with **30-day notice** (server-computed `effective_at`; emergency shortening is a separate audited admin action): `node.retiring` event, **no new admission** (leases/sessions/plans) during the notice, active leases keep running and receive a same-region migration offer (`lease.migration_offered`); at effective the node's frpc credentials + cert are revoked and the node disabled; the owner cannot un-retire silently (§9.3) |
| Revenue split (decision C) | platform keeps all revenue | the **platform sets the price and the owner gets a share** — default **70 %**, configurable server-side as exact-decimal basis points (`OWNER_REVENUE_SHARE_BPS`, 0..10000); every billable amount attributed to an owner node splits in the **same transaction** as the charge: `owner_amount = round(charged × share)` to currency minor units, platform keeps the residual; refunds/credits reverse the owner share (`owner.revenue_reversal`) — the owner account may go **negative as a tracked liability**; **one renter wallet pays** and is never mutated by owner revenue; per-owner append-only account + `ledger_entries.owner_id` index (the ledger stays append-only, hard rule 5); absorbed/unbilled amounts accrue nothing; **payouts are a stub** (no rails, no real money — launch-gate item) (§6.1) |
| Reports / owner console | wallet-scoped reports | renter reports gain additive `?group_by=lessor` (`usage`/`cost`) + a per-owner line on owner-attributed rows (display name `untrusted: true`); the **owner console** is a passkey-authenticated web session (profile, nodes, calendar, revenue, payout stub request) rendering server-side data only (hard rule 8); **every admin money action is individually audited, kept separate from usage logs** (§6.1, §10.1) |
| Events | lease/endpoint/… catalog | new events `lessor.proposed / lessor.onboarded / lessor.profile.updated`, `node.self_use_draining / node.drain_completed`, `node.self_use_started / node.self_use_ended`, `node.retiring / node.retired`, `owner.revenue_accrual / owner.revenue_reversal`, `payout.requested` (stub) (§6.3) |
| API / CLI | lease/endpoint/token commands | additive `/v1` lessor paths (application, public profile, calendar, owner nodes, retirement) + `reports?group_by=lessor` (§10.1); minimal `butler lessor` CLI (§10.3) |
| Compliance | §9.4 gates | unchanged — the regional compliance gates apply as before; no payment-rail, tax or production frps deployment in B3 (stubbed behind an interface) |

### 0.4 Changes from v1.1 (v1.2 — Tier 4: strategy routing, comparison, benchmarks, market data)

Tier 4 adds **strategy routing** for pool sessions (**decision D2, owner-confirmed: session-sticky by default — one session resolves to exactly one deployment; per-request re-routing is deferred, out of scope for B4 v1 — it may return as an explicit opt-in later**), **comparison/recommendation reports**, **user-run benchmarks (C-6)** and a **market-data catalog feed (C-7)**. Every v1.1 / v1.2 hard rule, the A0–B3 code and the `/v1` response shapes are unchanged; everything below is additive (A0 freeze: fields/params only). No protocol or TLS changes — **hard rule 11 is preserved** (session traffic stays SNI-passthrough to the node gateway; the platform only picks the deployment, it never terminates prompt TLS); **admission precedes ranking** on the platform, and flow/plan usage attribution is unchanged. B4 executes per `docs/superpowers/plans/2026-12-20-v1.2-b4-routing.md`; out of scope for B4: real payouts/tax/compliance, production frps/CA, live market-data scraping or live API keys, external LLM providers for `reports/ask`, and the per-request routing mode (deferred opt-in).

| # | Area | v1.1 | v1.2 decision |
|---|---|---|---|
| Strategy routing (decision D2) | B1 session resolution: deterministic "first active pool deployment" (admission by the contract's region + recipe/model, then first deployment by id) | Three routing strategies for `POST /v1/token/sessions`: **`cheapest`** (lowest effective price — the deployment's pinned usage price per 1k output tokens, TOU-adjusted where the region's schedule applies, exact decimal), **`best_value`** (a documented composite of cost vs. benchmarked performance and lessor reputation/uptime — the exact formula, weights and defaults are pinned in IMPLEMENTATION §6.18 + DECISIONS B4-01, exact decimal), **`strongest`** (highest benchmarked `decode_tok_s`; ties broken by lowest `ttft_ms`). **Admission precedes ranking**: the candidate set is built first — active pool deployments matching the contract's region + recipe/model, excluding retiring nodes (B3-07), draining/self-use windows (B3-04 calendar), expired/refunded/throttled plans, and community nodes for `confidential` data (§9.3) — and only then is the strategy score computed; a deterministic tie-break (deployment id) makes every selection explainable and reproducible. Missing ranking data degrades deterministically per strategy (a stale/absent benchmark or reputation never fails a session that would otherwise be admitted — the candidate stays eligible, just unscored, and the response says so in `reasons`); **reputation never changes the revenue share** (the flat `OWNER_REVENUE_SHARE_BPS` is untouched) |
| Session-sticky default (D2) | — | the strategy is a property of the **session**, not of the request: one deployment per session for its whole TTL; **no per-request re-route in B4 v1** (per-request ranking is the deferred opt-in — post-B4 product decision). `POST /v1/token/sessions` gains an additive optional `strategy` (`cheapest` \| `best_value` \| `strongest`, **default `cheapest`**); the response gains additive `strategy` + `score_components` + `reasons` (server-built, exact decimals, no free text — hard rule 7); B1's deterministic first-deployment behaviour is superseded by `cheapest` ranking with the deployment-id tie-break (still deterministic; B1's session tests are updated in B4-02 to the new order) |
| Comparison reports | wallet-scoped reports only | new **`GET /v1/reports/comparison?region=&model=`** (`?format=json\|md`): for the wallet, compares `cost_per_1k_tokens` (C-3) against the **official-API baseline** (baseline **source + as-of date cited** — read from the C-7 market-data feed where present, `untrusted: true`), with the region's alternative offerings (recipes / plans / node classes) and their per-1k savings; every figure carries `source_refs`; wallet/region isolation (hard rule 10); **no misleading comparison when the baseline is stale or missing** (stale/missing baseline is cited as such, never silently mixed); additive — existing report shapes unchanged (§6.1) |
| User benchmarks (C-6) | platform-measured benchmarks only | new **`POST /v1/benchmarks/run`** (signed + `Idempotency-Key`): a platform or owner submits a **user-run benchmark** for an **existing** node class + recipe + measurement method (no arbitrary benchmark/node injection); the platform validates the submission against the catalog (recipe, engine image/version, ctx, method) and processes it through the **`BenchmarkRunner` interface** (a **stub in B4**: dev records without executing — no model download, no execution of untrusted input, no arbitrary code) and writes an **immutable benchmark record**: `node_class`, `recipe_id`, `engine_image`, `engine_version`, `method`, `ctx_in`, `decode_tok_s`, `ttft_ms`, `source` (`platform` \| `owner` — **security ruling (B4 review fix): every agent-submitted C-6 record is `owner` (submitter-asserted, unverified) even on a platform node; `platform` is reserved for platform seed / operator-measured records**; owner-submitted records require the platform's validation gate + owner consent), `node_id`, `measured_at`; a correction is a NEW record, never an update (append-only principle). Fresh records feed the router's `best_value`/`strongest` scores, freshness-gated (a record older than the threshold is excluded from scoring and cited as stale — DECISIONS B4-01); **unverified `owner` records are excluded from routing until a real benchmark runner validates measurements (B5-02)**; reports/catalog benchmark citations use the same records (§4.5) |
| Market data (C-7) | illustrative baseline seed (the stubbed seed import + versioning are ruled in DECISIONS B4-01 C-7; a live source is an owner launch-gate decision) | new **`GET /v1/catalog/market-data?region=`** (public catalog read, credential-free like the other catalog GETs): **versioned reference-price entries** — `version`, `source`, `as_of` (the data's as-of date), `region`, `model`, `prices` (per-1k in/out, exact decimal) — imported through a **stubbed source interface** (B4 ships a seed import; **no live scraping, no live API keys**); a new import writes a new `version` (never mutating an existing one) + `market_data.updated`; external source text is `untrusted: true`; the official-API baseline cited by `reports/cost` (C-3) and `reports/comparison` reads from this feed (missing/stale → cited as such, never silently mixed). **Reference data only — never a billing input** (billing keeps reading the signed contract's pinned prices) |
| Events | lease/endpoint/token/lessor catalog | new events **`benchmark.submitted`** (a signed C-6 submission accepted for validation), **`benchmark.recorded`** (the immutable record written — validation/runner completed), **`market_data.updated`** (a new market-data version imported) and additive **`route.selected`** (on session creation: the chosen deployment + strategy — server-built payload, no untrusted text) (§6.3) |
| API / CLI | token session | additive `strategy` request field + `strategy`/`score_components`/`reasons` response fields on `POST /v1/token/sessions`; new `GET /v1/reports/comparison`, `POST /v1/benchmarks/run`, `GET /v1/catalog/market-data?region=` (§10.1); `butler reports comparison`, `butler benchmark run`, `butler catalog market-data` + the `--strategy` flag on `butler token session` (§10.3) |

### 0.5 Changes from v1.2 (Tier 5, B5: provider performance billboard and audit trail)

Additive provider-performance surface on top of strategy routing (Tier 4): the platform measures every pool deployment with its own paid test traffic, publishes a **billboard** per model/variant/region with plain reasons, lets the user save a choice (pin one offer or "always use the best") and lock it on the owner page, routes new sessions by that choice, and records every change in append-only trails. Every earlier hard rule and `/v1` response shape is unchanged (A0 freeze: fields/params only). The public billboard hides deployment IDs, node IDs, owner IDs and prober identities; third-party provider names are `untrusted: true` (hard rule 7); regions are isolated (hard rule 10).

| # | Area | Earlier | B5 decision |
|---|---|---|---|
| Measurement | probe traffic covered leases only | pool deployments get standard `chat`/`coding`/`long_doc` requests (`perf_samples`, gateway `gateway_outcomes`), 99% success gate, 10-minute board freshness; failed/unmeasured lessor numbers never feed routing | `internal/perf`, `perfscore` worker (`perf.health`, `perf.score`, `perf.retention`) |
| Billboard | no read surface | `GET /v1/market/models/{model}/board\|graph\|stream`, `GET /v1/market/offers/{offer_id}/evidence`, `GET /v1/market/models/{model}/changes` (all behind agent bearer+signature); `/market` owner web page (billboard, Ranking/Graph, switch, lock, history, JSON download, stored snapshot and evidence) | read-only views; no deployment/node/owner IDs or prober names leave `internal/market`; stale board recommends nobody |
| Saved choice + trail | no provider preference | `route_preferences` (one row per contract: `auto` or `pinned`, `next_best`/`stop`, `owner_locked`, optimistic version) + append-only `route_changes` (who/when/from/to/reason/params/note/board snapshot), same-tx audit row; `GET/PUT /v1/token-contracts/{id}/route-preference`, `GET /v1/token-contracts/{id}/route-changes`; only the signed-in owner web page can lock/unlock; agents cannot change a locked choice (403 `HUMAN_APPROVAL_REQUIRED`) | `internal/routelog`, `internal/tokenflow`; notes always untrusted |
| Sessions | strategy only (`cheapest`/`best_value`/`strongest`) | strategies `fastest` (board-aware) and `pinned`; session rule order `offer_id` > `strategy` > saved choice > `cheapest`; auto stays on previous provider while it remains in the best set and moves only when needed; provider changes log the server-built reason with actor `agent`/`system` and snapshot | session-sticky (decision D2) unchanged: one deployment per session TTL, never re-routed |
| Board trail | — | append-only `board_changes` per ranking change (`leader_changed`, `rank_changed`, `status_changed`, `offer_added/removed/gated/ungated`, `settings_changed`) with both snapshot ids and strict template reasons | `perf.DiffBoards` + `routelog.RecordBoardChange`; no UPDATE/DELETE |
| Model check | — | daily + weekly randomized fixed test set (24 short answers, 6 tool calls with JSON schemas, 2 long 1..400 sequences) run against an owner-named reference per recipe; pass = reference−3 correct / reference−1 tool calls / reference-complete long outputs; failed/unfinished requests are `inconclusive`; first fail retried within 10 min, `fail` only if both fail; append-only `model_checks`; gate active only when Settings `RequireModelCheck=true` (new settings version, owner-approved) | page copy says "Model check passed", never "Verified model" |
| CLI / MCP | token and lease commands | `butler market board\|why\|changes`, `butler token route show\|use\|best\|history`; MCP tools `market.board`, `market.changes`, `route.get`, `route.history`, `route.set` (no tool locks/unlocks) | DESIGN §10.2/§10.3 |

Deliberate limits: no per-request routing, no lessor-set prices, no automatic contract changes, no AI-written reason text, no production payment-rail/CA/frps changes. B5-15 step 6 (`RequireModelCheck: true`, settings version `2026-12-2`) requires owner approval after 7 days without an unexplained fail.

---

## 1. The Paradigm Shift

| Dimension | Conversational site (previous doc) | Agent-native (this design) |
|---|---|---|
| User touchpoint | The site's chat box | The user's own agent |
| Site's role | Entrance + experience + execution | Headless service + contract ledger + reporting surface |
| Front-end cost | Self-built | ≈ 0; only the approval pages (§3.2, §5.3) |
| Our product | A conversational product | **API + contract + trust layer** |
| Moat | UI experience | API quality, contract trustworthiness, security, agent-ecosystem fit |

---

## 2. Integration Surfaces, Regions, Network

### 2.1 Three surfaces (one backend)

| Surface | Form | Serves | Priority |
|---|---|---|---|
| **CLI** `butler` | single binary (Go/Rust), JSON by default, `--md` for humans | any agent with shell access | P0 |
| **REST + OpenAPI** | `/v1/*`, OpenAPI 3.1 | Devin / bespoke agents / scripts | P0 (the CLI is its client) |
| **MCP server** `compute-lease` | tools + resources + prompts | Claude Code / opencode / pi / any MCP client | P1 |

An agent needs any **one** of {shell, HTTP, MCP}. CLI and MCP are clients of REST; there is one authorization path.

### 2.2 Regions and currency

Every wallet, node, price schedule and contract belongs to exactly one **region**.

| Field | Rule |
|---|---|
| `region` | e.g. `cn-gd`, `cn-bj`, `us-east`, `us-west`, `sg` |
| currency | derived from region: CN → **CNY**, US → **USD**, others → the region's own ISO 4217 currency (SGD, EUR, JPY…) |
| wallet | single-currency; a user wanting two regions holds two wallets. **No cross-currency settlement in v1** → `REGION_MISMATCH` error |
| price schedules | per region, tied to the local electricity time-of-use tariff, e.g. `tou-cn-gd-2026`, `tou-us-east-2026` |
| billing day / month | boundaries in the region's local timezone; monthly caps reset at local month start |
| payment rails | per region (CN: WeChat Pay / Alipay / bank transfer + fapiao; US: card / ACH + sales-tax handling) — to be confirmed with finance/legal |
| notification channels | per region defaults (CN: Feishu / DingTalk / WeCom; elsewhere: Slack / Telegram / email) |

Amounts in this document's examples are illustrative and in the lease's local currency.

### 2.3 Network: frp tunnels

Nodes are often behind NAT (on-prem, home, small data rooms). Every node connects **outbound** to platform-operated frp servers in its own region.

```
user's agent / app ──HTTPS──▶ <lease>.<region>.ep.ql.example (frps, in-region, ×2)
                                     │  routed by SNI, TLS NOT terminated here
                                     ▼
                              frpc on node ──▶ node gateway (TLS terminates, API key checked) ──▶ vLLM
```

Rules:
- **TLS passthrough (SNI routing).** TLS terminates on the node gateway, not on frps, so the tunnel operator never sees prompts in plaintext. Node certificates are issued by the platform per lease.
- frpc ↔ frps link: TLS on, per-node credentials (not a shared token), credentials revoked when a node is retired.
- frps runs **in the same region/city as its nodes** to keep latency low; at least **2 frps per region** behind DNS failover — the tunnel must not be a single point of failure.
- Only the node's inference port is exposed; no SSH or admin ports through frp.
- `location_class: onprem` may use `lan_direct` (no tunnel) when the user and node share a LAN.
- **Pool sessions (v1.2 Tier 2).** A platform node that serves a pool deployment exposes the endpoint domain `<deployment_id>.<region>.ep.ql.example`; the `node_url` returned by `POST /v1/token/sessions` uses it. frps still routes by SNI only and TLS terminates on the node gateway — **hard rule 11 unchanged for pool traffic** (the tunnel operator and the platform both never see prompts; the platform only ever picks the node, it never terminates the session).

Contract field: `"network": { "mode": "frp", "tunnel_region": "cn-gd", "tls": "passthrough_sni" }` or `{ "mode": "lan_direct" }`.

### 2.4 Why the CLI is P0

- the shell is the greatest common denominator of agent ecosystems;
- natural for unattended operation (cron);
- self-documenting `--help`;
- device-flow login is at home in a CLI (proven by gh/gcloud).

---

## 3. Identity & Credentials

### 3.1 The problem

An unattended agent has no browser, and "agent identity" must be separate from "human identity" (different capabilities, lifecycles, revocation).

### 3.2 Binding: RFC 8628 device authorization + agent key

```
① agent:     generates an ed25519 keypair locally (private key never leaves the agent host)
② agent:     POST /v1/oauth/device { agent_name, agent_pubkey }
③ platform:  { device_code, user_code: "ABCD-1234", verification_uri, qr, interval: 5, expires_in: 600 }
④ agent tells user: "scan the QR / open the link and enter ABCD-1234"
⑤ phone:     login (passkey/biometric) → server-rendered approval page (below) → pick wallet → set scopes, caps, renewal policy → confirm
⑥ agent:     polls POST /v1/oauth/token { device_code } (signed with agent key)
             → 202 pending / 200 { access_token, refresh_token, scopes, caps, policy_version }
```

**Anti-phishing on the approval page** (all content rendered by the server, never from text the agent supplied):
- agent display name, **key fingerprint** (last 8 hex), requesting IP's approximate city, request time;
- warning banner: "Only continue if *you* asked an agent to connect in the last 10 minutes";
- user_code is typed or scanned, never pre-filled from a link the agent sent;
- user_codes are single-use, expire in 10 minutes, and are rate-limited per IP and per account.

### 3.3 Credential model

| Credential | Holder | Nature | Lifetime | Revocation |
|---|---|---|---|---|
| **agent key** | agent host | ed25519 keypair; public key registered at binding | until revoked | revoking the agent invalidates it |
| **access_token** | agent | **opaque** (server-side lookup), **sender-constrained**: every request also carries `X-QL-Agent-Sig` = signature over (method, path, body hash, timestamp, nonce) with the agent key | 1 hour | immediate (server lookup) |
| **refresh_token** | agent | opaque, **single-use, rotated on every refresh**; reuse of an old refresh token → agent frozen + `agent.frozen` event | 90-day rolling | immediate |
| **human_token** | user's phone | minted after passkey/biometric; **bound to one action** (one confirmation_id or one policy change) | 15 min, single-use | n/a |

A stolen access token is useless without the agent's private key; a stolen refresh token is detected on first reuse.

> Iron law: **no spend above the agent's caps can ever be completed with agent credentials.** The API returns `pending_confirmation`; only a human_token bound to that confirmation can approve. Enforced server-side.

Storage guidance for agents (published in docs): private key and refresh token in the OS keychain where available, otherwise a 0600 file; never in `.env`, logs, or chat transcripts.

### 3.4 Multi-agent management

One wallet can bind N agents, each with its own key, scopes, caps, renewal policy and revocation. `butler auth agents` / `butler auth revoke <id>`. Revoking from the phone is always available and needs no agent cooperation.

### 3.5 Endpoint API keys (inference access)

| Rule | Detail |
|---|---|
| shown once | the key is returned only in the response to `POST /leases/{id}/endpoint/keys` — never in event payloads, logs or audit (`endpoint.issued` carries `key_id` + last 4 only). Never retrievable again |
| stored hashed | server keeps only a hash + last 4 chars |
| scoped | one key = one lease; optional IP allow-list; optional expiry |
| rotation | `POST /leases/{id}/endpoint/keys` creates a new key; old key stays valid for an overlap window (default 1h, configurable 0–24h), then dies → `endpoint.key_rotated` |
| revocation | `DELETE /leases/{id}/endpoint/keys/{key_id}` — immediate |
| on lease end | all keys revoked automatically |
| `GET /leases/{id}/endpoint` | returns URL, model, status, key ids and last-4 — **no secrets** |

Lost key → rotate. The agent writes the key into the user's secret store / `.env` once, at creation time.

**Pool keys (v1.2 Tier 2, contract-scoped).** A pool key is an endpoint key bound to a signed `flow` (later `plan`) token contract instead of one lease: same `qlk_` prefix, shown once, stored hashed, rotatable with overlap, revocable — but it never names a node.

| Rule | Detail |
|---|---|
| shown once / stored hashed | same rules as lease keys: the plaintext exists only in the `POST /v1/token-contracts/{id}/keys` response — never in event payloads, logs or audit (event payloads carry `key_id` + last 4 only); the server keeps only a hash + last 4 chars (hard rule 6 unchanged) |
| scoped | one key = one token contract (`scope_kind: "flow"`, `contract_id` set, `lease_id` null); `endpoint.issued / endpoint.key_rotated / endpoint.key_revoked` event payloads gain additive `contract_id` + `scope_kind` for pool keys |
| rotation / revocation | `POST /v1/token-contracts/{id}/keys` rotates (overlap window default 1 h, 0–24 h); `DELETE /v1/token-contracts/{id}/keys/{key_id}` revokes immediately; `GET /v1/token-contracts/{id}/keys` returns metadata only — **no secrets** |
| not an inference URL | a pool key is **never accepted by a node gateway** (401 at the node) — it only authorizes `POST /v1/token/sessions`, which returns a per-session node URL + session key |
| on contract end / key revoke | revoking a pool key (`DELETE /v1/token-contracts/{id}/keys/{key_id}`) marks all non-revoked, unexpired `token_sessions` of that `pool_key_id` revoked **in the same transaction** (sets `revoked_at`, emits `token_session.revoked` + audit) so live sessions fail closed immediately; key rotation only shortens the old keys' `expires_at` — sessions issued under them remain valid until their TTL/expiry, enforced gateway-side. No new sessions resolve once a key is revoked or expired (session lookup matches active keys only). The control plane does not push revocations to kill inference — the gateway enforces `expires_at`/`revoked_at` (hard rule 11 preserved) |

**Session keys (v1.2 Tier 2, per-session).** `POST /v1/token/sessions {pool_key}` returns `{session_id, contract_id, node_url, session_key, model, expires_at, session_ttl_seconds}`:

| Rule | Detail |
|---|---|
| prefix / lifetime | `qls_`-prefixed opaque keys; TTL default **1 hour** (`session_ttl_seconds`), request-bounded 60 s–86400 s |
| shown once | the plaintext session key exists only in the response; the DB stores the SHA-256 hash + last 4 (`token_sessions.session_key_hash`); node desired state carries hashes only; idempotent replays return the redacted stored response (same pattern as endpoint keys) |
| routing | the platform selects an active `pool_deployments` row in the contract's region matching the contract's recipe + model (B1: deterministic first; strategy ranking in B4, session-sticky by construction — decision D2) and returns its `node_url` (`<deployment_id>.<region>.ep.<domain>`, §2.3); no active deployment → `NO_CAPACITY`, no session |
| gateway | the node gateway in pool mode accepts `qls_` session keys only (pool keys `qlk_` are rejected 401 at the node); an expired/revoked session fails closed 401 at `expires_at` gateway-side even if control-plane push lags; SNI domain enforced |
| metering | usage batches carry `contract_id` + `session_id` (no `lease_id`); billed per the flow contract's pinned usage price (§4.3); events `token_session.created / token_session.revoked` |

---

## 4. Machine-Readable Lease Contracts

### 4.1 Contract

Every rental mints a **LeaseContract JSON**, signed by both parties and appended to the region's ledger. Reports, events and disputes all reference it.

```json
{
  "contract_id": "ct-0199",
  "spec_version": "lease-contract/1.2",
  "region": "cn-gd",
  "currency": "CNY",
  "parties": {
    "lessee": { "wallet": "w_8a3f", "agent": "ag_c3d2", "agent_key_fp": "ed25519:ab12…" },
    "lessor": { "platform": "ql", "node_class": "dgx-spark-128g", "node_trust": "platform" }
  },
  "authorization": {
    "policy_ref": "pol-ag_c3d2",
    "policy_version": 3,
    "policy_hash": "sha256:…",
    "approved_by": "human_token (passkey) 2026-12-15T21:02:11+08:00"
  },
  "node": {
    "location_class": "same_city",
    "sla_profile": "standard",
    "network": { "mode": "frp", "tunnel_region": "cn-gd", "tls": "passthrough_sni" },
    "tenancy": "whole_node"
  },
  "workload": {
    "model": "DeepSeek-V4.1-Flash",
    "quant": "fp8", "engine": "vllm", "recipe_id": "rc-12",
    "engine_image": "vllm/vllm-openai", "engine_version": "0.11.0",
    "ctx_in": 300000, "ctx_out": 32768,
    "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8"
  },
  "term": {
    "start": "2026-12-18T00:00:00+08:00",
    "period_days": 1,
    "renewal": {
      "mode": "auto",
      "renew_period_days": 1,
      "max_cost_per_renewal": 80,
      "if_last_period_actual_cost_per_day_le": 69,
      "if_sla_rolling_7d_ge": 0.99,
      "stop_after": "2027-01-31",
      "notice_hours_before_expiry": 24
    }
  },
  "pricing": {
    "rental": { "rate_per_day_list": 69, "time_of_use": { "enabled": true, "schedule_ref": "tou-cn-gd-2026" } },
    "usage": { "enabled": true, "price_ref": "usage-cn-gd-2026-12", "unit": "per_1M_tokens" },
    "billing": { "prepay_hold": 69, "proration": "per_hour", "min_billable_hours": 1, "downtime": "not_billed" },
    "retention": { "rate_per_day": 13.80, "release_after_hours": 48 }
  },
  "sla": {
    "uptime_target": 0.99,
    "latency": { "network_rtt_p95_ms": 20, "measured_from": "in-region probe" },
    "measurement": { "platform_probe_interval_s": 60, "client_probe": "optional" },
    "maintenance": { "notice_hours": 72, "window_local": "02:00-05:00", "max_hours_per_month": 4 },
    "site_outage": { "migrate_offer_after_min": 60, "same_region_only": true },
    "credits": [ { "below": 0.99, "credit": 0.10 }, { "below": 0.98, "credit": 0.25 }, { "below": 0.95, "credit": 0.50 } ],
    "endpoint_degradation_notice_min": 30
  },
  "data_terms": {
    "data_residency": { "region": "cn-gd", "jurisdiction": "CN", "cross_border_transfer": false },
    "prompt_retention": "zero",
    "retention_enforcement": "platform_node_controls",
    "data_class_allowed": ["public", "internal", "confidential"]
  },
  "termination": {
    "by_lessee": "anytime; unused prepay_hold refunded pro-rata (per hour, min 1 billable hour) within 24h",
    "by_lessor": ">=24h notice; full refund of unused period; emergency (security/legal) may be immediate with full refund"
  },
  "signatures": {
    "lessee_agent": { "alg": "ed25519", "sig": "…", "ts": "…" },
    "lessor":       { "alg": "ed25519", "sig": "…", "ts": "…" },
    "ledger": { "hash": "sha256:…", "seq": 417 }
  }
}
```

Key points:
- **`authorization` links every agent signature to a human-approved policy version.** The user terms of service state that approving a policy authorizes the bound agent to sign contracts within it. This makes the signed contract usable as evidence.
- **Pricing references versioned schedules** (`schedule_ref`, `price_ref`); price changes never rewrite historical contracts.
- **`data_residency` is a signed term**, not marketing copy.
- **`lease-contract/1.2` (v1.2)** adds signed terms: `pricing.billing.downtime` (C-5), `workload.engine_version` + `engine_image` (C-4) and `pricing.retention` (C-1). Existing 1.1 contracts keep their signed meaning; validation and verification accept both versions, and a 1.2 body is rejected without its new terms.

**Token contracts (v1.2 Tier 2).** Flow and plan rentals mint a **TokenContract JSON** under their own signed spec `token-contract/2.0` — distinct from `lease-contract/1.x` (a token contract has no `term`, no `node`, no `sla`, no `data_terms`, and no rental and no `prepay_hold`). `contract.kind` is `lease` (existing body shape), `flow` (B1) or `plan` (B2):

```json
{
  "contract_id": "ct-4f21",
  "spec_version": "token-contract/2.0",
  "kind": "flow",
  "region": "cn-gd",
  "currency": "CNY",
  "parties": {
    "wallet": "w_8a3f",
    "agent": "ag_c3d2",
    "agent_key_fp": "ed25519:ab12…",
    "platform": "ql"
  },
  "authorization": {
    "policy_ref": "pol-ag_c3d2",
    "policy_version": 3,
    "policy_hash": "sha256:…",
    "approved_by": "human_token (passkey) 2026-12-20T09:00:00+08:00"
  },
  "workload": {
    "model": "DeepSeek-V4.1-Flash",
    "quant": "fp8", "engine": "vllm", "recipe_id": "rc-12",
    "engine_image": "vllm/vllm-openai", "engine_version": "0.11.0",
    "ctx_in": 300000, "ctx_out": 32768,
    "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8"
  },
  "pricing": {
    "usage": { "enabled": true, "price_ref": "usage-cn-gd-2026-12", "unit": "per_1M_tokens" }
  },
  "signatures": {
    "lessee_agent": { "alg": "ed25519", "sig": "…", "ts": "…" },
    "lessor":       { "alg": "ed25519", "sig": "…", "ts": "…" },
    "ledger": { "hash": "sha256:…", "seq": 512 }
  }
}
```

The same spec carries `kind: "plan"` (B2) with an added signed `plan` term (all other keys as above; `price` shows the signed server-computed value):

```json
{
  "contract_id": "ct-7e19",
  "spec_version": "token-contract/2.0",
  "kind": "plan",
  "region": "cn-gd",
  "currency": "CNY",
  "parties": {
    "wallet": "w_8a3f",
    "agent": "ag_c3d2",
    "agent_key_fp": "ed25519:ab12…",
    "platform": "ql"
  },
  "authorization": {
    "policy_ref": "pol-ag_c3d2",
    "policy_version": 3,
    "policy_hash": "sha256:…",
    "approved_by": "human_token (passkey) 2026-12-20T14:00:00+08:00"
  },
  "workload": {
    "model": "DeepSeek-V4.1-Flash",
    "quant": "fp8", "engine": "vllm", "recipe_id": "rc-12",
    "engine_image": "vllm/vllm-openai", "engine_version": "0.11.0",
    "ctx_in": 300000, "ctx_out": 32768,
    "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8"
  },
  "pricing": {
    "usage": { "enabled": true, "price_ref": "usage-cn-gd-2026-12", "unit": "per_1M_tokens" }
  },
  "plan": {
    "quota": { "in": 200000000, "out": 10000000, "cache": 40000000 },
    "valid_days": 30,
    "max_concurrency": 4,
    "max_context": 32768,
    "price": { "amount": "130.00", "currency": "CNY" },
    "overflow_policy": "flow",
    "throughput_guarantee": {
      "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8",
      "min_decode_tok_s": "45",
      "max_ttft_ms": "1800",
      "window_minutes": 60,
      "credit_tiers": [
        { "metric": "decode_shortfall_pct", "threshold": "0", "credit_pct": 10 },
        { "metric": "decode_shortfall_pct", "threshold": "10", "credit_pct": 25 },
        { "metric": "decode_shortfall_pct", "threshold": "20", "credit_pct": 50 },
        { "metric": "ttft_ratio", "threshold": "1.1", "credit_pct": 25 },
        { "metric": "ttft_ratio", "threshold": "1.25", "credit_pct": 50 }
      ]
    }
  },
  "signatures": {
    "lessee_agent": { "alg": "ed25519", "sig": "…", "ts": "…" },
    "lessor":       { "alg": "ed25519", "sig": "…", "ts": "…" },
    "ledger": { "hash": "sha256:…", "seq": 517 }
  }
}
```

Token-contract key points:
- **Spec version 2.0 (owner ruling 2026-12-22, scheme C)**: the signed throughput-guarantee floors (`min_decode_tok_s`, `max_ttft_ms`) and credit-tier thresholds (`credit_tiers[].threshold`) are **exact decimal strings**, never JSON numbers, so no generated float32 client can round them; the OpenAPI and generated Go types match (`string`). `token-contract/1.0` is intentionally not accepted (pre-launch clean break with no customers; the A0 response-shape freeze is waived for these three fields). All other TokenContract fields are unchanged from 1.0.
- **Same trust layer**: JCS-canonical body (signatures excluded), Ed25519 lessee/lessor signatures over the 32-byte body hash, appended to the region ledger; `authorization` links the agent's signature to a human-approved policy version exactly as for leases.
- **Flow (B1)**: pay per token — **no rental, no hold, no term**. `pricing.usage` pins a versioned `usage_prices` ref (`unit: per_1M_tokens`). The workload (model, recipe, engine image + version, context) and region are signed in, so a session can never drift to another model/region/price. B1 implemented `flow` only (a `token-contract/2.0` body with `kind: "plan"` was rejected at that stage; B2 lifts the rejection with the full `plan` term below).
- **Plan (B2)**: a `token-contract/2.0` body with `kind: "plan"` adds the signed `plan` term: `quota: {in, out, cache}` (token counts, ≥ 0 each, in/out > 0), `valid_days` (≥ 1), `max_concurrency` (≥ 1), `max_context` (≥ 1, ≤ the workload's `ctx_in`), `price: {amount, currency}` typed Money — **computed by the server** as the exact sum `quota_in/1M × per_1m_in + quota_out/1M × per_1m_out + quota_cache/1M × per_1m_cache` from the contract's `usage.price_ref` (the client can never set the price; it is signed in, so tampering fails verification), no discount in B2, `overflow_policy: "flow" | "hard_stop"`, and `throughput_guarantee: {benchmark_id, min_decode_tok_s, max_ttft_ms, window_minutes (default 60), credit_tiers}` with the floors and tier thresholds encoded as exact decimal strings and copied from the pinned benchmark (the same benchmark cited by `workload.benchmark_id`, so the floor never exceeds quoted performance — §4.5). `pricing.usage.price_ref` stays in the body: it is the price at which **overflow** tokens are charged under `overflow_policy: "flow"`.
  - **Purchase at Sign, no hold**: `draft ──sign──▶ signed` atomically with the wallet locked — the policy caps are re-checked for the purchase (the price counts against `spend_per_lease_max` and the agent's monthly spend cap, which includes plan purchases), the wallet is debited by `price`, a `plan_purchase` charge + ledger `billing.plan_purchase` are written, the `plan_quotas` row is inserted (totals = quota, `valid_until = sign time + valid_days`, guarantee fields from the signed term) and the contract signatures + ledger anchor are attached (events `plan.signed` + `token_contract.signed`). Over cap or insufficient balance **fails closed with an error** (`OVER_PER_LEASE_CAP` / `OVER_MONTHLY_CAP` / `INSUFFICIENT_BALANCE`) — no `pending_confirmation` in B2; caps are never silently exceeded (§5.2).
  - **Quota drawdown**: every metered usage batch of the plan is ingested in the **same transaction** — the in/out/cache counters are drawn down up to the remaining per bucket, and **tokens within the quota are never charged** (prepaid; no double charge). Overflow under `flow` is priced at `usage.price_ref` with exact decimals and charged `min(priced, monthly headroom, wallet available)` (overage above cap/balance absorbed, same ≤ 60 s rule; the wallet never goes negative). Overflow under `hard_stop` is **absorbed, not charged**; when the total remaining quota reaches zero the plan is marked `throttled` (events `plan.quota_exhausted` / `plan.throttled`, deduped) and the gateway serves `429 { code: "CAP_REACHED" }` to the plan's sessions from the pushed desired state, before upstream and metering; the throttle does not clear in B2 (no top-up — the plan ends at expiry, which settles it).
  - **Expiry + pro-rata refund**: the worker `plan.expire` settles every plan past `valid_until` (24 h is the SLO bound; the worker settles EVERY overdue plan — the one-shot `refunded_at` guard, not a time bound, is what makes a long-overdue settlement safe — DECISIONS B2-06(8)): `refund = price × remaining_weighted / total_weighted`, where the weights are the per-1M usage prices per bucket (in/out/cache) from the contract's `usage.price_ref` — exact decimals, rounded half-away-from-zero to currency minor units, 0 when nothing remains, capped at `price`. The refund is credited to the wallet balance with a `refund` charge row + ledger `billing.plan_refund`; the plan gets `refunded_at` / `refund_amount`; the plan's pool keys and live sessions are revoked in the same transaction (events `plan.expired`, `plan.refunded`, `token_session.revoked` reason `plan_expired`). Idempotent — no double refund; a fully used plan refunds 0.00 but is still settled.
  - **Throughput guarantee (decision A, B2 concrete form — benchmark floor + rolling measurement credits)**: the node gateway measures, per metered request, `duration_ms` (upstream start → completion) and `ttft_ms` (streaming: time to first content chunk; non-streaming: response completion) into additive `usage_batches` columns. The worker `plan.guarantee` evaluates **completed aligned rolling windows** (`window_minutes`, default 60) of active signed plans, and **only when the window produced ≥ 100k output tokens** (active-traffic threshold — no credit for idle or low-traffic windows): `observed_decode_tok_s = total tokens_out ÷ (Σ duration_ms / 1000)` (exact decimals, over the window's metered batches) and `observed_ttft_ms` = p95 (nearest-rank) of the window's ttft samples. Breach tiers — the max of the applicable tiers, capped at 50 %: decode shortfall `(1 − observed ÷ min_decode_tok_s) × 100`: any breach → 10 %, ≥ 10 % → 25 %, ≥ 20 % → 50 %; TTFT ratio `observed ÷ max_ttft_ms`: > 1.1× → 25 %, > 1.25× → 50 %. Credit = tier % × `price × window_minutes ÷ (valid_days × 1440)` (the window's pro-rata plan fee, rounded to currency minor units), credited to the wallet balance in a locked transaction with a `credit` charge row, ledger `plan.guarantee_credit`, one `plan_guarantee_credits` row per (contract, window) — primary-key dedupe, **at most one credit per window** — and event `plan.guarantee_credit`. Guarantee credits, like credits/refunds, never count against the agent's caps; a healthy or low-traffic window earns no credit.
  - **Sessions / limits**: a signed plan serves sessions like a flow contract (B1) once signed, but session creation enforces `max_concurrency` (count of the plan's active unexpired sessions in the session transaction — `NO_CAPACITY` at/over) and the plan's lifetime: an expired or refunded plan rejects new sessions, and its pool keys/sessions are revoked at settlement. `max_context` is a signed per-request context bound (create-time validation; request-level capping reuses the workload ctx fields).
- **Pool nodes**: a signed flow contract serves sessions on **platform pool deployments** — dedicated platform nodes (a node with a lease assignment never serves a pool deployment, and vice versa) pinned to the contract's recipe/model/region. Pool-node certificate issuance for the per-deployment SNI domain is the open §12.1 CA/domain decision.

### 4.2 Lease state machine

```
draft ──agent + platform sign──▶ signed ──scheduling ok──▶ provisioning ──healthcheck pass──▶ active
  │                               │ scheduling fail          │ weights pull fail
  └───────────────────────────────┴──────────────────────────┴──────────▶ failed (reason + remediation)
active ──expiry & renewal allowed (§5.4)──▶ active (new period appended to ledger; event lease.renewed)
active ──expiry & renewal needs approval──▶ expiring (pending_confirmation issued)
active ──expiry, renewal off/denied──▶ expiring (24h grace, event) ──▶ terminated
active ──lessee cancels──▶ terminating ──▶ terminated (pro-rata refund)
active ──site outage > 60 min──▶ active (migration offered; event lease.migration_offered)
active ──suspend──▶ suspended ──resume──▶ active (events lease.suspended / lease.resumed)
suspended ──release_after_hours elapse──▶ terminated (auto-release: all open holds closed and released, ledger `billing.released` reason `suspend_release`, endpoint keys revoked; also before period end)
suspended ──lessee cancels──▶ terminating
```

**While `suspended` (v1.2, C-1):** the node agent stops the inference runtime but keeps the weights (fast resume); the endpoint returns 503 `LEASE_SUSPENDED`; each completed hour bills at the signed `pricing.retention` rate (§4.3); the lease still counts against `max_concurrent_leases`; automatic renewal is skipped while suspended; cancel while suspended settles through the normal cancel path. The `suspended` state and the `pricing.retention` term are lease-contract/1.2 concepts: a lease whose stored contract is `lease-contract/1.1` (no signed retention term) **cannot be suspended** — `POST /leases/{id}/suspend` is rejected (409) with zero state change, and no platform-invented release hours are used anywhere in the suspend/settle/release paths.

**SLA is not a state.** Each lease carries `sla_status: ok | degraded | breached` (per current period). Changes emit `sla_breach` / `sla_recovered` events; credits are applied automatically. The lease keeps running.

Every transition = one ledger record + one event (§6.3).

**Flow/plan contract lifecycle (v1.2 Tier 2):** token contracts have no node state machine. `draft ──agent signs (lessee_sig) + platform signs (lessor)──▶ signed`; every transition = one ledger record + one event (`token_contract.created`, `token_contract.signed`). A `signed` flow contract serves sessions on demand (`POST /v1/token/sessions` → `token_session.created`); there is no `provisioning`/`active`/`suspended` lease state, no hold and no renewal. B1 flow contracts have no expiry term: revoking a contract's pool key ends session resolution for that key — all of its non-revoked, unexpired sessions are revoked in the same transaction (`token_session.revoked`, `revoked_at` set), while live `qls_` session keys otherwise die at their TTL (≤ 24 h); the gateway fails closed on expired **or** revoked sessions (enforced gateway-side even if control-plane push lags). `plan` (B2) adds an expiry term with pro-rata quota refund: a signed plan **purchases its quota at Sign** (wallet debit in the sign transaction — no hold, §4.1) and then serves sessions until `valid_until`; at expiry the `plan.expire` worker settles the plan (24 h SLO bound — the worker settles every overdue plan, DECISIONS B2-06(8)) — pro-rata refund of the unused weighted quota credited to the wallet (formula in §4.1), pool keys and live sessions revoked in the same transaction, events `plan.expired` + `plan.refunded`; a `hard_stop` plan whose total remaining quota reaches zero is marked `throttled` (gateway `429 CAP_REACHED`, event `plan.throttled`) until the plan is settled. An expired or refunded plan rejects new sessions, and its keys/sessions stop resolving (gateway fails closed on expired or revoked sessions as for flow).

### 4.3 Billing model (replaces `commit_amount`)

- **`prepay_hold`**: amount reserved from the wallet at signing = list rate × period (upper bound of time-of-use price). Not yet charged.
- **Actual charge**: computed per hour using the time-of-use schedule; minimum **1 billable hour**.
- **Downtime not billed (v1.2, C-5)**: a completed hour in which a platform probe marked the lease down is **not charged** — no `rental_hour` line, no ledger entry. Hours with no platform samples are billed normally. Signed as `pricing.billing.downtime: "not_billed"`.
- **Suspended hours (v1.2, C-1)**: while the lease is `suspended`, each completed hour bills at `pricing.retention.rate_per_day / 24`, rounded half-away-from-zero to currency minor units, recorded as a `rental_hour` charge with no time-of-use multiplier. The retention rate is a signed contract term (default per decision S: 20% of the daily list rate; auto-release after 48h).
- **At period end**: actual charge captured from the hold; remainder released.
- **On cancel**: hours used (min 1) charged; remainder released within 24h. A down-only hour counts as not used for the minimum-hour rule.
- **Usage (tokens)** is metered separately and charged daily against the wallet, never against the hold.
- **SLA credits** are issued as wallet credit in the lease's currency, **computed on the rental actually charged** — a down hour that was not billed cannot also earn a credit (no double compensation).
- **Flow usage (v1.2 Tier 2, B1)**: flow-contract usage is metered per usage batch (`contract_id` + `session_id`, no `lease_id`) and charged daily against the **wallet balance** at the contract's pinned `usage_prices` ref — **no hold** (a flow contract never opens one) and the wallet never goes negative. The agent's **monthly spend cap includes lease + flow usage** (credits/refunds excluded, as for AUDIT-M2); overage above the cap or the available balance is **absorbed by the platform** (same rule as lease usage, ≤ 60 s metering window). There is **no per-contract daily usage throttle in B1** — the monthly cap + wallet balance bound exposure; a per-contract daily cap (analogue of `usage_per_lease_per_day_max`) is a later product decision.
- **Plans (v1.2 Tier 2, B2)**: the plan purchase is a **direct wallet debit at Sign** (no hold) — the `plan_purchase` charge counts toward the agent's monthly spend cap like usage does. Tokens **within the quota are never charged** (prepaid); only overflow is priced (at the contract's `usage.price_ref`, exact decimals, charged `min(priced, monthly headroom, wallet available)`, overage absorbed under the ≤ 60 s rule). Expiry refunds and throughput-guarantee credits are wallet **credits** (`refund` / `credit` charge kinds) — they never count against caps and are always ledger-backed (`billing.plan_refund`, `plan.guarantee_credit`).

### 4.4 Local SLA factors

| Factor | Rule |
|---|---|
| Latency targets by `location_class` | `onprem` (LAN): RTT p95 ≤ 5 ms · `same_city`: ≤ 20 ms · `same_region`: ≤ 50 ms · `remote`: best effort, no latency SLA |
| Maintenance | announced ≥ 72h ahead (`maintenance.scheduled` event), inside local valley hours 02:00–05:00, ≤ 4h/month. Excluded from uptime. **Unannounced maintenance counts as downtime** |
| Site power / network outage | counts as downtime. Nodes must have UPS for graceful drain (≥ 15 min). Outage > 60 min → offer migration to another node in the same region at no extra cost (data residency preserved) |
| Force majeure | narrowly defined in terms (regional grid failure declared by the utility, natural disaster, government order); still refunds unused time |
| Measurement | platform probes from inside the region every 60 s **plus** optional client probes (`butler sla probe`) from the user's side. Disputes compare both; when they disagree by > 1 percentage point, the more favourable to the user applies for that period |
| Credits | uptime < 99% → 10%, < 98% → 25%, < 95% → 50% of the period's charged rental (v1.2: a down hour that was not billed earns no credit — §4.3) |
| Local calendar | maintenance blackout on major local holidays (region-configured) |

### 4.5 Hardware honesty

- **Tenancy: whole node per lease (decision T).** No sharing a node between tenants until GPU-level isolation is proven. A **single-card passthrough VM is its own node class** with its own node certificate — this is how per-card sales are offered (VM-level isolation) without changing tenancy.
- **Structured accelerators (v1.2, C-2).** Every node class declares its accelerators: `model`, `count`, `vram_gb_per_card`, `power_w`, `interconnect` (an 8 × 96 GB Gaudi 2 box over RoCE is not "768 GB unified"). `Σ count × vram_gb_per_card` must equal the class's total `MemoryGB`.
- **TP-aware fit check before signing (v1.2, C-2).** The quote engine sizes weights + KV cache for the requested `ctx_in` per card across tensor-parallel degrees `tp ∈ {1, 2, 4, 8, 16, 32}` with `tp ≤ count`, and picks the smallest `tp` with `required / tp ≤ vram_gb_per_card`; otherwise it returns `WORKLOAD_DOES_NOT_FIT` with a smaller context or a different node class as remediation. Mixed or non-power-of-two card classes are never fitted on summed VRAM alone — they fail closed when no TP degree fits.
- **Quotes cite pinned benchmarks (v1.2, C-4).** Every performance figure in a quote (decode tok/s, TTFT, max context) references a `benchmark_id`: measured on that node class, recipe, quant and context length, pinned to the recipe's engine image + version (`engine_version`) and measurement `method`. A benchmark whose `engine_version` differs from its recipe's is rejected at catalog build. No benchmark → no performance claim in the quote.

---

## 5. Authorization, Caps, Renewal

### 5.1 Policy object (human-owned; stored server-side; versioned)

```json
{
  "agent": "ag_c3d2",
  "version": 3,
  "currency": "CNY",
  "caps": {
    "spend_per_lease_max": 200,
    "spend_per_month_max": 3000,
    "usage_per_lease_per_day_max": 50,
    "max_concurrent_leases": 2
  },
  "renewal": {
    "mode": "auto",
    "renew_period_days": 1,
    "max_cost_per_renewal": 80,
    "if_last_period_actual_cost_per_day_le": 69,
    "if_sla_rolling_7d_ge": 0.99,
    "stop_after": "2027-01-31"
  },
  "topup": { "enabled": false, "if_balance_below": 100, "max_topup": 500 },
  "confirm_required": ["create_lease_over_cap", "renew_over_cap", "recharge", "policy_change", "cap_raise"],
  "notify": { "channel_ref": "homebot:feishu-xxx", "events": ["lease.*", "sla_breach", "invoice.*", "cap.*"] }
}
```

- Changing the policy always requires a human_token (agent_token → 403).
- The agent may **draft** a policy from natural language ("auto-renew daily while it stays under 69") → submits as `policy.proposed` → user approves on the phone, which shows the **full diff** rendered by the server.

### 5.2 Autonomy vs. confirmation

| Operation | Agent alone? | Condition |
|---|---|---|
| read catalog / quotes / reports / audit | ✅ | — |
| create lease | ✅ if `prepay_hold` ≤ `spend_per_lease_max` and month-to-date + hold ≤ `spend_per_month_max`; else `pending_confirmation` (a node sale-calendar collision — owner self-use/drain/lead, §9.3, IMPLEMENTATION §6.15 — is a hard 409 `NO_CAPACITY`, never `pending_confirmation`) |
| renew | ✅ if §5.4 conditions pass and within caps; else `pending_confirmation` (same calendar carve-out as create — a renewal collision is a hard 409 `NO_CAPACITY`, never `pending_confirmation`) |
| deploy / cancel | ✅ | cancel always allowed (it only reduces spend) |
| rotate / revoke endpoint keys | ✅ | — |
| create/sign token contract, create pool keys (v1.2 Tier 2) | ✅ flow · ✅ plan **only within caps** | a flow contract opens **no hold**, so nothing is spent at creation time — spend happens at usage time and is bounded then by wallet balance + the monthly spend cap (§4.3). A **plan** purchases its quota **at Sign** (wallet debit in the sign transaction, no hold, §4.1): agent-alone only if `price ≤ spend_per_lease_max`, month-to-date + price ≤ `spend_per_month_max` and balance ≥ price — over cap or balance the sign **fails closed with an error in B2** (`OVER_PER_LEASE_CAP` / `OVER_MONTHLY_CAP` / `INSUFFICIENT_BALANCE`, no `pending_confirmation` — caps are never silently exceeded; an over-cap plan confirmation flow is a later product decision) |
| top-up | ❌ by default | if `topup.enabled`: ≤ `max_topup` autonomous |
| change policy / raise caps / revoke agents | ❌ | always human_token |

### 5.3 `pending_confirmation`

```json
{
  "status": "pending_confirmation",
  "reason_code": "OVER_PER_LEASE_CAP",
  "note": { "untrusted": false, "text": "lease prepay 690 exceeds per-lease cap 200" },
  "confirmation_id": "cf-77",
  "qr": "data-url",
  "verification_uri": "https://app.ql.example/confirm/cf-77",
  "deadline": "2026-12-18T10:00:00+08:00",
  "retry_with": "GET /v1/confirmations/cf-77"
}
```

**The approval page is the security boundary.** It is server-rendered and shows: requesting agent name + key fingerprint, the exact action (create / renew / top-up), node class, model, period, **amount in local currency**, effect on month-to-date spend, and the contract hash. Nothing on it comes from the agent. The human_token minted on approval works only for `cf-77`.

### 5.4 Renewal — explicit, user-decided

The user chooses at binding (and can change any time on the phone):

| `renewal.mode` | Behaviour |
|---|---|
| `off` | lease expires; 24h reminder only |
| `ask` | 24h before expiry the platform issues a `pending_confirmation`; user approves each renewal |
| `auto` | platform renews **one `renew_period_days` at a time** when all conditions pass; otherwise falls back to `ask` |

Conditions for `auto`, all required:
1. `last_period_actual_cost_per_day` ≤ `if_last_period_actual_cost_per_day_le`. Defined as **rental actually charged in the last period (after time-of-use, before SLA credits) ÷ days**. Usage is excluded because it depends on the user's own volume; it is controlled by usage caps instead.
2. rolling 7-day SLA ≥ `if_sla_rolling_7d_ge`.
3. new period's `prepay_hold` ≤ `max_cost_per_renewal` **and** ≤ `spend_per_lease_max` **and** month-to-date + hold ≤ `spend_per_month_max`.
4. now < `stop_after`.
5. no pending `contract.proposed` (price/term change) — a changed contract always needs re-approval.

**Source of truth:** the policy. The contract stores a signed snapshot + `policy_ref`. At renewal time both are evaluated and **the stricter wins**; if the user set `off` or revoked the agent, renewal never happens.

Every renewal (auto or approved) emits `lease.renewed` with the amount held, so the user sees each one.

### 5.5 Usage caps (tokens)

- Usage is metered in real time per lease.
- At 80% of any cap (`usage_per_lease_per_day_max` or monthly) → `cap.warning`.
- At 100% → endpoint returns `429 { code: "CAP_REACHED" }` until the next day/month or until the user raises the cap (human_token). `cap.reached` event.
- Caps never silently overrun; overage between meter ticks (≤ 60 s) is absorbed by the platform, not charged.
- **Plans (v1.2 Tier 2, B2):** the plan purchase (`plan_purchase`) and overflow usage count toward the agent's **monthly spend cap** — `cap.warning` / `cap.reached` fire from the same monthly accounting (credits/refunds/guarantee credits excluded). A `hard_stop` plan whose total remaining quota reaches zero is served `429 { code: "CAP_REACHED" }` from its own `plan_quotas.throttled` flag (gateway, before upstream and metering, event `plan.throttled`) — independent of, and in addition to, the cap throttle; the flag clears only at plan settlement (B2 has no top-up).

---

## 6. Reporting & Events

### 6.1 Reports (`?format=json|md`)

| Endpoint | Content |
|---|---|
| `GET /v1/reports/summary` | active leases, month-to-date cost (rental + usage − credits), `cost_per_1k_tokens`, performance, SLA, anomalies, suggestions |
| `GET /v1/reports/usage?from=&to=` | token usage (in/out/cache-read, time-of-use split) |
| `GET /v1/reports/cost?from=&to=` | rental, usage, credits, refunds; baseline comparison vs. official API prices (baseline source + date cited — v1.2 Tier 4: read from the C-7 market-data feed where present, `untrusted: true`) |
| `GET /v1/reports/comparison?region=&model=` | strategy comparison for the wallet (v1.2 Tier 4, B4): `cost_per_1k_tokens` (C-3) vs. the official-API baseline (source + as-of date cited), alternative offerings in the region (recipes / plans / node classes) with per-1k savings; every figure carries `source_refs`; wallet/region isolated |
| `GET /v1/reports/performance` | latency / throughput / errors by lease, model, period; per-lease `cost_per_1k_tokens` |
| `GET /v1/reports/sla` | uptime, latency vs. target, platform vs. client probes, breaches, credits |
| `GET /v1/reports/anomalies` | duplicate charges, failed approvals, performance drops, unusual key usage |
| `POST /v1/reports/ask { "q": "…" }` | in-house LLM queries **only this wallet's rows**; answer marked `"generated": true, "untrusted": true`, each figure with `source_ref` |

All reports in the wallet's currency and local timezone; ETags for cheap polling.

**`cost_per_1k_tokens` (v1.2, C-3):** `(rental + usage − credits) ÷ (tokens_out / 1000)`, computed with exact decimals (never floats), rounded half-up to 6 decimal places, in the wallet's currency; present in `reports/summary` (month-to-date) and per lease in `reports/performance`; `null` with a basis note when `tokens_out` is zero; refunds excluded.

**Flow contract usage (v1.2 Tier 2, B1):** `reports/summary` (month-to-date cost, `cost_per_1k_tokens`), `reports/usage` (tokens) and `reports/cost` include flow-contract usage charges and tokens for the wallet — exact decimals, typed Money, `source_refs` as for lease rows; flow rows are keyed by `contract_id` (no lease id) and never mix currencies (region isolation). Existing lease rows and report keys are unchanged; `reports/anomalies` / `reports/performance` may exclude flow usage in B1 (documented in DECISIONS).

**Plan contracts (v1.2 Tier 2, B2):** `reports/summary` (month-to-date cost includes `plan_purchase` + overflow usage; net includes expiry refunds and guarantee credits), `reports/usage` (plan tokens — quota-covered **and** overflow — count toward the token totals and the `cost_per_1k_tokens` denominator) and `reports/cost` (plan purchases, overflow charges, expiry refunds, guarantee credits) include plan rows for the wallet — additive `by_contract` entries keyed by `contract_id` (typed Money, `source_refs`; `plan_purchase` in the cost bucket, `refund`/`credit` rows in the refund/credit buckets). `by_lease`, time-of-use and the performance/SLA/anomaly reports are unchanged in B2 (pool usage has no lease-level SLA/performance semantics yet — B4 revisits, as for flow).

**Lessor supply (v1.2 Tier 3, B3):** `reports/usage` and `reports/cost` gain an additive `?group_by=lessor` parameter — the wallet's owner-attributed rows (rental hours on owner nodes; flow/plan usage on owner nodes) aggregate per lessor (exact decimals, typed Money, `source_refs`; the lessor display name is marked `untrusted: true`); without the parameter, owner-attributed rows gain an additive per-owner line, so lease/flow/plan-only output is byte-identical when no owner-attributed rows exist. The owner's own revenue — accruals, reversals, balance per region/currency, by month — is an owner-scoped read (owner console + owner API), wallet/region/owner isolated (hard rule 10). `payout.requested` reflects the stub only — no rail, no real money (§0.3).

**Strategy comparison (v1.2 Tier 4, B4):** `GET /v1/reports/comparison?region=&model=` (additive endpoint; existing report shapes unchanged) answers "is renting this model here a good deal?" for the wallet: the wallet's `cost_per_1k_tokens` (C-3 basis: rental + usage − credits, exact decimal) for the region's model, compared against the **official-API baseline** from the C-7 market-data feed — the baseline entry's `source` + `as_of` are cited in the response (the source text is `untrusted: true`), and a stale or missing baseline is reported as such (the comparison is omitted or flagged, never silently mixed with a different vintage's numbers); the region's alternative offerings (recipes / plans / node classes from the catalog) are listed with their per-1k figures and savings vs. the wallet's current effective cost (exact Money, `source_refs` on every figure — the ledger refs for wallet figures, the market-data version/entry refs for baseline figures); public lessor text (display names in offering lines) carries `untrusted: true`; wallet/region isolation (hard rule 10 — the wallet's own rows only, no cross-wallet figures). Markdown rendering follows the existing `?format=md` pattern (additive lines only).

### 6.2 Delivery

1. **`butler watch`** — server-sent events stream (primary; works behind NAT, no public URL needed).
2. **Polling** with `GET /v1/events?after=<cursor>` (cursor-based, 7-day retention).
3. **Webhooks** (optional): `POST /v1/events/subscriptions`; HMAC `X-QL-Signature` + timestamp (reject > 5 min skew) + event ID for dedup; 10 retries with exponential backoff within 24h. Webhook URLs must be HTTPS and are validated against private-network ranges (SSRF protection).

### 6.3 Event catalog

| Event | Trigger |
|---|---|
| `lease.created / signed / provisioning / ready / expiring / renewed / suspended / resumed / terminated` | state transitions |
| `lease.migration_offered` | site outage > 60 min |
| `deploy.stage` | scheduling → pulling → healthcheck → ready |
| `endpoint.issued / endpoint.key_rotated / endpoint.key_revoked` | key lifecycle — payloads never carry the key secret (plaintext exists only in the creating `POST …/keys` response; payloads carry `key_id` + last 4); v1.2 Tier 2 pool-key payloads gain additive `contract_id` + `scope_kind` |
| `token_contract.created / token_contract.signed` | flow/plan token contract lifecycle (v1.2 Tier 2) |
| `plan.signed` | plan contract signed **and** quota purchased (wallet debit + `plan_purchase` charge + `plan_quotas` row in the sign transaction; no hold) |
| `plan.quota_exhausted` | a `hard_stop` plan's total remaining quota reached zero (emitted once per exhaustion, alongside `plan.throttled`; a `flow` plan's exhaustion emits nothing — its overflow keeps being charged) |
| `plan.throttled` | hard_stop plan marked throttled — the gateway serves `429 CAP_REACHED` to the plan's sessions from the pushed desired state (deduped like cap events) |
| `plan.expired` | plan `valid_until` reached — the `plan.expire` worker settled the plan |
| `plan.refunded` | pro-rata refund of the unused weighted quota credited to the wallet (formula §4.1; a zero-amount settlement still emits it) |
| `plan.guarantee_credit` | throughput-guarantee window below the benchmark floor with active traffic (≥ 100k tokens_out) — wallet credit + ledger `plan.guarantee_credit` + one `plan_guarantee_credits` row (max one per contract/window) |
| `token_session.created / token_session.revoked` | pool session lifecycle (v1.2 Tier 2): `created` on session resolution; `revoked` when the owning pool key is revoked (same transaction — `token_sessions.revoked_at` set; payload `contract_id`/`session_id`/`pool_key_id`/`reason`). TTL expiry is **not** an event — sessions die naturally and the gateway enforces `expires_at` |
| `lessor.proposed / lessor.onboarded` | lessor onboarding lifecycle (v1.2 Tier 3): `proposed` on a signed application; `onboarded` when a human approval (passkey/human_token bound to the confirmation — never an agent credential) grants the `lessor` role + activates the profile in one transaction |
| `lessor.profile.updated` | public profile fields changed (`display_name`/`hardware_summary` — both `untrusted: true` in public output) |
| `lessor.calendar.declared / lessor.calendar.cancelled` | owner sale-calendar writes (v1.2 Tier 3): a declared weekly/ad-hoc window is recorded (`declared`) and a lead-boundary-safe cancel is recorded (`cancelled`); wallet-scoped events + owner audit, written in the window's own transaction |
| `node.self_use_draining / node.drain_completed` | self-use drain handshake (v1.2 Tier 3): the worker marks the window `draining` at `starts_at − drain lead` (default 15 min) and pushes the node's desired state (drain + deadline); the node stops new sessions/requests (`503 NODE_DRAINING`, rejected requests not metered), in-flight requests finish, completion is reported over the existing control channel (DECISIONS B3-04(3): the draft's `node.drain_started` is realised as `node.self_use_draining` — only self_use windows walk the lifecycle) |
| `node.self_use_started / node.self_use_ended` | a declared self-use window becomes active and later closes (the node returns to sale) |
| `node.undeclared_self_use` | runtime use on an owner's node outside every declared window (v1.2 Tier 3): ONE deduped reputation `violation` per occurrence (recorded in the usage-batch transaction; the node is NOT drained — reputation/admin handles it, never the calendar) |
| `node.retiring` | a node retirement is announced (30-day notice, server-computed `effective_at`); no new admission during the notice; active leases get a same-region migration offer at effective |
| `node.retired` | a node retirement completed at `effective_at` (v1.2 Tier 3): the fan-out — migration offers, node disabled, pool deployment disabled, endpoint-key/session revocation — landed in one idempotent transaction; platform-scoped event (empty wallet id — invisible to every wallet stream; the fan-out counts in the payload) |
| `owner.revenue_accrual / owner.revenue_reversal` | owner revenue ledger (v1.2 Tier 3, decision C): the owner's share of a billable charge on their node (written in the same transaction as the charge — `round(charged × share)` to currency minor units) and the reversal of that share on refunds/credits (the owner account may go negative as a tracked liability); the renter wallet is untouched |
| `payout.requested` | payout stub (v1.2 Tier 3): a payout request is recorded (`payouts` row `pending`) — no rail, no real money movement in B3 |
| `benchmark.submitted / benchmark.recorded` | user-run benchmarks (v1.2 Tier 4, C-6): `submitted` when a signed `POST /v1/benchmarks/run` submission is accepted for validation (catalog checks on node class/recipe/engine/ctx/method); `recorded` when the immutable benchmark record is written (runner/validation completed — payload carries the record id, `source` platform/owner, measured figures — no free text) |
| `market_data.updated` | market data feed (v1.2 Tier 4, C-7): a new versioned reference-price snapshot was imported (stubbed source in B4 — no live scraping); payload carries the new `version`, `source`, `as_of`, region + model count (platform-scoped — the source text is `untrusted: true` in any rendered output) |
| `route.selected` | strategy routing (v1.2 Tier 4, decision D2): emitted on `POST /v1/token/sessions` resolution — the chosen deployment + strategy (additive event; server-built payload — `session_id` + `contract_id` + `deployment_id` + `strategy` only, no untrusted text, no key material; the score snapshot lives on the session row / the 201 response, not in the event; wallet-scoped like `token_session.created`) |
| `sla_breach / sla_recovered` | SLA flag changes + credit applied |
| `maintenance.scheduled` | ≥ 72h notice |
| `cap.warning / cap.reached` | spend or usage caps |
| `invoice.due / invoice.issued` | billing |
| `wallet.low` | below policy threshold |
| `agent.frozen` | risk control (with reason code) |
| `policy.proposed / policy.changed` | policy lifecycle |
| `contract.proposed` | platform-side price/term change; requires re-approval |
| `confirmation.created / approved / expired` | approval lifecycle |

---

## 7. Agent-Readability Contract (hard response rules)

1. **Schema frozen + versioned**: shape changes need `/v2`; every response carries `spec_version`.
2. **Responses never contain instructions.** Operational copy lives in `note` objects that clients treat as data.
3. **Untrusted content is explicitly marked** with `"untrusted": true`: community node names, marketplace titles, UGC, **`reports/ask` answers, `contract.proposed` free text**, and anything LLM-generated (also `"generated": true`).
4. **Errors = machine code + remediation**:
   ```json
   { "error": { "code": "INSUFFICIENT_BALANCE", "http": 402,
     "detail": "need 69, have 51 after holds",
     "remediation": { "untrusted": false, "options": ["butler wallet topup 100", "butler lease create --period 1d"] } } }
   ```
   Remediation is a suggestion the agent may relay; never executed automatically for spend-increasing actions.
5. **Idempotency**: all writes require `Idempotency-Key`. Keys are **scoped per agent** (`agent_id` + key), retained 24h. Same key + same body → original result; same key + different body → `409 IDEMPOTENCY_KEY_REUSED`.
6. **Numbers are traceable**: every figure carries `source_ref` (ledger seq / metric window / benchmark_id).
7. **Rate limits are transparent**: 429 returns `retry_after` + remaining quota.
8. **Money is typed**: every amount is `{ "amount": "69.00", "currency": "CNY" }` (string decimal), never a bare float.

---

## 8. End-to-End Flows

### 8.1 First binding (< 1 minute)

```
user → agent: "bind my compute-lease account"
agent → butler auth login        (generates agent key, starts device flow)
agent → user: "scan this QR / enter ABCD-1234"
phone → passkey → sees agent name + fingerprint + city → picks wallet (region cn-gd, CNY)
      → scopes: read + lease · caps 200/3000 · renewal: auto, 1 day at a time, ≤ 69/day, until 2027-01-31 → confirm
agent → receives tokens; stores key + refresh token in OS keychain
```

### 8.2 Rent + deploy

```
user: "rent me a machine for DeepSeek-V4.1-Flash, under 69/day, try 1 day"
agent → butler quote lease --model DeepSeek-V4.1-Flash --budget-day 69 --region cn-gd
      → { dgx-spark-128g, 69/day list, fits ctx 300k (bm-…), decode 52 tok/s (bm-…), 28 free }
agent → butler lease create --node-class dgx-spark-128g --period 1d --recipe rc-12
      → hold 69 ≤ cap 200 → signed → provisioning → deploy.stage×3 → lease.ready
agent → butler endpoint key create   → { url, api_key (shown once) }
agent → writes api_key into the user's secret store
agent → user: "ready; ~69 today; key saved to your secrets."
```

### 8.3 Renewal

```
T-24h: platform evaluates §5.4
  all conditions pass  → renew 1 day, hold 69 → lease.renewed → agent: "renewed 1 day, 66.40 last day"
  cost rose above 69   → pending_confirmation → agent relays QR → user approves or lets it expire
  user set mode "ask"  → pending_confirmation every time
  first period / no completed prior period → pending_confirmation (fail closed; no auto-renew basis yet)
  stop_after reached   → expiring → terminated
```

**First-period rule (audit L4):** a lease with no completed prior billing period
never auto-renews on its first renewal opportunity; even under policy mode
`auto` it falls back to `ask`/pending confirmation because the `if_last_period`
cost condition has no measured completed period to evaluate. A 1-day trial
therefore always needs one human tap before its first renewal.

### 8.4 Daily report

```
21:00 local: butler reports summary --format md
 → "1 active lease; month 612 CNY (rental 453 + usage 159);
    412 below official-API baseline (source: price list 2026-12-01);
    decode avg 52 tok/s; SLA 100%, RTT p95 11 ms; 0 anomalies"
 → pushed to the user's IM
```

### 8.5 Revocation, key loss, audit

```
"stop it from spending"   → butler auth revoke ag_c3d2 (or one tap on phone; works without the agent)
"I leaked the api key"    → butler endpoint key rotate --overlap 0
anytime                   → butler audit --since 7d   (every action: agent, params digest, result, ledger seq)
```

### 8.6 Token flow — pool key + session (v1.2 Tier 2)

```
user: "give me on-demand tokens for DeepSeek-V4.1-Flash in cn-gd"
agent → butler token contract create --region cn-gd --recipe rc-12 --model DeepSeek-V4.1-Flash
      → 201 draft token-contract/2.0 (usage price pinned; no rental, no hold)
agent → butler token contract sign ct-4f21        (agent signs contract hash; platform signs lessor)
      → token_contract.signed (ledger + event)
agent → butler token key create ct-4f21
      → { api_key: "qlk_cn-gd_…" (shown once), last4, scope_kind: "flow", contract_id }
agent → butler token session --pool-key qlk_cn-gd_…
      → { node_url: "https://pd-01.<cn-gd>.ep.ql.example", session_key: "qls_…" (shown once),
          model, expires_at (default 1 h) }
agent → user's app: OPENAI_BASE_URL=node_url + OPENAI_API_KEY=session_key (any plain OpenAI client works for the session's life)
      → inference is SNI-passthrough to the pool node gateway (hard rule 11);
        usage batches (contract_id, session_id) bill the wallet at the pinned price
session expires → agent calls token session again (the platform may pick a different node);
key revoke / contract revoked → no new sessions; live session keys die at their TTL
```

### 8.7 Plan — prepaid quota (v1.2 Tier 2, B2)

```
user: "buy me 200M in / 10M out tokens for DSV4.1-Flash in cn-gd, 30 days, overflow pay-as-you-go"
agent → butler token contract create --kind plan --region cn-gd --recipe rc-12 --model DeepSeek-V4.1-Flash \
        --quota-in 200000000 --quota-out 10000000 --quota-cache 40000000 --valid-days 30 \
        --max-concurrency 4 --max-context 32768 --overflow-policy flow
      → 201 draft token-contract/2.0 (price server-computed from the catalog usage prices — e.g. 130.00 CNY;
        no wallet debit yet)
agent → butler token contract sign ct-7e19   (agent signs the contract hash; platform signs lessor)
      → plan.signed: wallet −130.00, plan_purchase charge, ledger billing.plan_purchase,
        plan_quotas row (valid_until = now + 30d, guarantee floors from the pinned benchmark),
        token_contract.signed
agent → butler token key create ct-7e19      → { api_key: "qlk_cn-gd_…" (shown once), scope_kind: "plan" }
agent → butler token session --pool-key qlk_cn-gd_…
      → { node_url, session_key (shown once), model, expires_at }   (max_concurrency enforced at session time)
      → requests draw down the in/out/cache quota (never charged within quota); overflow (flow) bills
        at the pinned usage price; a hard_stop plan 429s (CAP_REACHED) once the quota is exhausted
agent → butler token contract get ct-7e19
      → plan state: quota remaining, valid_until, throttled, guarantee (and refunded_at/refund_amount after expiry)
T+30d: plan.expire worker → unused quota refunded pro-rata (24h SLO; plan.expired + plan.refunded),
        plan's pool keys/sessions revoked in the same transaction
        below-floor windows with ≥100k tokens_out earn guarantee credits (plan.guarantee_credit)
```

### 8.8 Strategy routing — session-sticky selection (v1.2 Tier 4, B4)

```
user: "get me the best value for DSV4.1-Flash in cn-gd"
agent → butler token session --pool-key qlk_cn-gd_… --strategy best_value
       → POST /v1/token/sessions { strategy: "best_value" }
       → ADMISSION FIRST (§6.18): active pool deployments for the contract's
           region + recipe/model, excluding retiring nodes (B3-07),
           draining/self-use windows (B3-04), expired/refunded/throttled
           plans, community nodes for confidential data (§9.3)
       → RANKING (exact decimals, deterministic): cheapest = lowest effective
           per-1k price · best_value = cost/performance/reputation composite
           (pinned formula + weights) · strongest = highest decode_tok_s,
           ttft tie-break
       → { node_url, session_key (shown once), strategy, score_components,
           reasons, model, expires_at }
         session-sticky (D2): THIS deployment for the session's whole TTL —
         no per-request re-route in B4 v1 (per-request ranking = deferred opt-in)
       → route.selected event (additive; server-built payload)
default (no strategy given) = cheapest — B1's "first active deployment"
(order-by-id) selection is superseded by cheapest ranking + the deployment-id
tie-break: still deterministic, now price-ordered (B1's session tests are
updated to the new order in B4-02)
a candidate with a stale/missing benchmark or no reputation history stays
eligible — it is simply unscored in that component, and reasons says so
(fail-degraded, never fail-closed on ranking data; admission problems stay
NO_CAPACITY as in B1)
```

### 8.9 Provider billboard, saved choice and audit trail (Tier 5, B5)

```
agent / user reads the board:
  GET /v1/market/models/DeepSeek-V4.1-Flash/board?request_type=coding&sort=answer_time
    -> per variant (recipe): rows with rank or "Tied", provider label (untrusted),
       typical/slow/first-word/success/status, exact price, reasons, caller
       current/recommended/switch fields; stale (>10 min) recommends nobody
  GET /v1/market/models/{model}/graph | /v1/market/offers/{offer_id}/evidence
  GET /v1/market/models/{model}/changes (board_changes newest first)
  GET /v1/market/models/{model}/stream (SSE live board)

saved choice (per signed token contract):
  GET/PUT /v1/token-contracts/{id}/route-preference    # pinned offer or auto best
  GET /v1/token-contracts/{id}/route-changes           # append-only trail
  agent PUT with a lock field -> 400; locked choice -> 403 HUMAN_APPROVAL_REQUIRED
  owner web page /market (passkey session + CSRF): pin, always best, lock/unlock,
  history + JSON download, stored snapshot/evidence; switch result shows the
  new provider and a Switch back form

session resolution order: offer_id > strategy > saved choice > cheapest
  auto: fastest over a fresh board snapshot; stay on previous provider while
  in the best set; move only when down/unavailable/failing or a better provider
  ties the hold rule; provider_changed logs the server reason, actor and
  snapshot; trail written in the same transaction as the session
  a new session on the same provider is not a trail row

model check (B5-15): prober runs the embedded 24/6/2 test set against the
  recipe reference deployment and every active target; pass rule at the limits,
  inconclusive on failed/unfinished requests, first fail retried within 10 min;
  append-only model_checks; board gate only when RequireModelCheck=true
```

---

## 9. Trust & Security

### 9.1 Threat → mitigation

| Threat | Mitigation |
|---|---|
| Prompt injection via responses / UGC / generated text | §7 rules 2–3; untrusted + generated marking |
| Device-code / confirmation phishing | server-rendered approval pages with agent fingerprint, city, full action and amount; codes single-use, 10-min expiry, rate-limited (§3.2, §5.3) |
| Agent self-elevation | policy, caps, top-up and revocation always need a human_token bound to that action |
| Overspend | holds checked against caps at signing and renewal; usage throttled at cap; all server-side |
| Stolen access token | sender-constrained (agent-key signature on every request), 1h life |
| Stolen refresh token | single-use rotation; reuse → freeze + `agent.frozen` |
| Stolen endpoint key | show-once, hashed storage, rotation, IP allow-list, anomaly alerts on new source IPs |
| Tunnel operator sees traffic | TLS passthrough on frps; TLS terminates on node (§2.3) |
| Tunnel outage | ≥ 2 frps per region, DNS failover |
| Replay of signed requests / webhooks | timestamp + nonce, 5-min skew window |
| SSRF via webhook URLs | HTTPS only; private ranges blocked; DNS re-checked at delivery |
| Duplicate billing | per-agent idempotency, unique ledger seq, anomalies report |
| Platform failure / disputes | signed contracts + ledger hash exportable; prepaid balance withdrawable |
| Insider access | admin actions on wallets/nodes require two-person approval and are written to the same ledger |

### 9.2 Node security baseline (platform nodes)

- platform-controlled OS image, signed; secure boot where hardware supports it;
- full-disk encryption; no swap of request data to disk; inference logs disabled (metrics only);
- node wipe (weights cache kept, everything else erased) between tenants;
- no inbound ports; only frpc outbound.

### 9.3 Community nodes (decision)

A node owned by a third party can always observe what runs on it; "zero retention" there is a promise, not a technical guarantee. Therefore in v1:
- community nodes accept only `data_class: public | internal` workloads; **`confidential` and all enterprise traffic run only on platform nodes**;
- contract shows `node_trust: "community"` and `retention_enforcement: "owner_agreement"` so the user sees the difference before signing;
- community nodes must run the platform image + disk encryption + frp-only networking, and pass periodic output spot-checks;
- confidential-compute hardware (attested) may later qualify a community node for `confidential` data — `retention_enforcement: "hardware_attested"`;
- **claiming a node needs proof of control**: the node asks for a one-time code over its mTLS control channel (`nodeagent claim-code` → `POST /node/v1/claim-code`; 15 minutes, single use, stored as a SHA-256 hash, one live code per node) and the owner's agent sends it as `claim_code`; a node id alone is never enough, and a wrong, expired or used code is the same 404 as an unknown node;
- v1.2 Tier 3 (B3) — lessor-owned nodes: a node with a `nodes.owner_id` is a community node under these same constraints (`node_trust: "community"`, `retention_enforcement: "owner_agreement"`, no `confidential` data). The owner declares a **sale calendar** (weekly + ad-hoc self-use windows; minimum lead time default 24 h, 1 h granularity) that admission (lease create/sign + renewal, token sessions, B4 routing) respects, and the platform **drains** the node ahead of a declared self-use window (lead default 15 min; in-flight requests finish). Undeclared self-use emits a reputation `violation`. **Reputation** is recomputed from objective supply events over a 30-day window (`lead_time`/`accuracy`/`no_show`/`violation` + uptime) — public on the profile, a B4 ranking input only, never a gate override, never money history. **Retirement** is 30-day notice → `node.retiring` → same-region migration offers + frpc/cert revocation at effective. **Revenue**: the platform sets the price, the owner gets a configurable share (default 70 %) via an append-only per-owner account (§0.3).

### 9.4 Regional compliance gates (to confirm with counsel before launch in each region)

| Region | Items to clear before launch |
|---|---|
| CN | generative-AI service / algorithm filing requirements for hosted models; real-name verification of wallet owners; data stays in mainland (`cross_border_transfer: false`); CNY payments + fapiao |
| US | state privacy laws; sales-tax handling by state; payments provider KYC |
| Others | decided per region; no region goes live without a completed checklist |

These are open items, not legal conclusions.

---

## 10. API Inventory

### 10.1 REST (`/v1`, opaque Bearer + `X-QL-Agent-Sig`)

| Domain | Operations |
|---|---|
| auth | `POST /oauth/device` `POST /oauth/token` `POST /oauth/refresh` `GET /auth/agents` `DELETE /auth/agents/{id}` |
| policy | `GET /policy` `POST /policy/proposals` · `POST /policy/proposals/{id}/approve` (human_token) |
| confirmations | `GET /confirmations/{id}` · `POST /confirmations/{id}/approve` (human_token) |
| catalog | `GET /catalog/models` `GET /catalog/machines?region=` `GET /catalog/recipes` `GET /catalog/benchmarks` `GET /token-market/catalog` `GET /catalog/market-data?region=` (v1.2 Tier 4, C-7: versioned reference-price entries — `version`/`source`/`as_of`/`region`/`model`/`prices` per 1k, stubbed source in B4, no live scraping; source text `untrusted: true`; credential-free like the other catalog GETs) |
| quote | `POST /quotes/deploy` `POST /quotes/lease` |
| lease | `POST /leases` `GET /leases` `GET /leases/{id}` `GET /leases/{id}/contract` `POST /leases/{id}/renew` `POST /leases/{id}/suspend` `POST /leases/{id}/resume` `POST /leases/{id}/cancel` `POST /leases/{id}/migrate` |
| deploy | `POST /leases/{id}/deploy` `GET /leases/{id}/deploy` (streaming) |
| endpoint | `GET /leases/{id}/endpoint` `POST /leases/{id}/endpoint/keys` `DELETE /leases/{id}/endpoint/keys/{key_id}` |
| token flow (v1.2 Tier 2) | `POST /v1/token-contracts` (kind `flow` \| `plan`; plan requests carry `quota`/`valid_days`/`max_concurrency`/`max_context`/`overflow_policy` — the `price` is server-computed and signed in, never client-set) `POST /v1/token-contracts/{id}/sign` (plan: **purchase at sign** — wallet debit + caps re-check, no hold; over cap/balance fails closed with an error in B2) `GET /v1/token-contracts/{id}` (plan: additive plan state — quota remaining, `valid_until`, `throttled`, `refunded_at`, `refund_amount`, `guarantee`) `POST /v1/token-contracts/{id}/keys` `GET /v1/token-contracts/{id}/keys` `DELETE /v1/token-contracts/{id}/keys/{key_id}` `POST /v1/token/sessions` (plan: `max_concurrency` enforced in the session transaction; expired/refunded plan rejects; v1.2 Tier 4: additive optional `strategy` — `cheapest` | `best_value` | `strongest`, **default `cheapest`** — decision D2 session-sticky: one deployment per session, no per-request re-route in B4 v1; the response gains additive `strategy` + `score_components` + `reasons`, server-built exact decimals) — writes take `Idempotency-Key`; `POST /v1/token/sessions` returns a show-once `qls_` session key (redacted in idempotency replays) |
| benchmarks (v1.2 Tier 4, C-6) | `POST /v1/benchmarks/run` (signed + `Idempotency-Key`; user-run benchmark for an EXISTING node class + recipe + method — validated against the catalog (recipe/engine image+version/ctx/method), platform node or owner consent, processed through the `BenchmarkRunner` interface (stub in B4: records without executing — no untrusted code/model execution), writes an IMMUTABLE record (`node_class`/`recipe_id`/`engine_image`/`engine_version`/`method`/`ctx_in`/`decode_tok_s`/`ttft_ms`/`source` platform\|owner/`node_id`/`measured_at`; a correction is a new record); events `benchmark.submitted`/`benchmark.recorded`; records feed the router's freshness-gated ranking + report citations) |
| lessor supply (v1.2 Tier 3) | `POST /v1/lessors/applications` (signed + `Idempotency-Key`; onboarding is human-approved — an agent credential can never approve, hard rule 3) `POST /v1/lessors/applications/{id}/approve` (the human approval: `human_token` bound to the onboarding confirmation — hard rule 3; the admin console's deny instead leaves the profile `rejected`) `GET /v1/lessors/{id}` (public profile: `display_name`/`hardware_summary` marked `untrusted: true`, region, status, `reputation_score`/`uptime_pct` (30-day worker recompute, tier derived) + **`recipes`** (derived read-time — the union of the catalog recipes of the owner's active, non-retiring nodes' node class, never stored) + **`price`** (platform list price for the owner's node classes in the profile region, pricing catalog read-time, decision C platform-set; no active nodes → `recipes = []` / `price = null`) — catalog-style read; **ACTIVE profiles only** — pending/suspended/rejected are the same 404 no-oracle as never-onboarded (application state is the owner's `/me` read and the admin console, never a public surface) `POST /v1/lessors/calendar` `GET /v1/lessors/calendar` `POST /v1/lessors/calendar/{id}/cancel` (owner-only declared weekly + ad-hoc self-use/sold windows; min lead time default 24 h, 1 h granularity; cross-owner 404) `GET /v1/lessors/nodes` `POST /v1/lessors/nodes/{id}/claim` (owner claims a region node as theirs with the one-time `claim_code` the node obtained over its own mTLS channel — §9.3 community-eligibility check; the node becomes community supply) `POST /v1/lessors/nodes/{id}/retire` (30-day notice → `node.retiring`) `GET /v1/lessors/me` + `PUT /v1/lessors/me` (signed owner auth — own profile: the owner's REAL status, `pending`/`suspended`/`rejected` included — the public read 404s non-active; PUT updates `display_name`/`hardware_summary`, the status is server-owned) `GET /v1/lessors/me/revenue` (signed owner auth — the acting user's own profile; balance per region/currency + accrual/reversal by month; non-lessor → 404 no oracle) — writes take `Idempotency-Key`; `reports/usage` + `reports/cost` gain additive `?group_by=lessor` (§6.1). Owner console: server-rendered passkey-authenticated web session (profile, nodes, calendar, revenue, payout stub request); admin money actions individually audited, separate from usage logs |
| wallet | `GET /wallet` `POST /wallet/topup` `GET /wallet/transactions` |
| reports | §6.1 (+ v1.2 Tier 4: `GET /reports/comparison?region=&model=` — wallet's `cost_per_1k_tokens` vs. the C-7 official-API baseline with source/as-of cited + regional alternative offerings with savings; `source_refs` on every figure) |
| events | `GET /events?after=` `GET /events/stream` (SSE) `POST /events/subscriptions` `GET /events/subscriptions` |
| sla | `POST /sla/probes` (client probe results) |
| audit | `GET /audit?since=&agent=` |
| market (Tier 5, B5) | `GET /v1/market/models/{model}/board?request_type=&sort=&recipe_id=` `GET /v1/market/models/{model}/stream` (SSE) `GET /v1/market/models/{model}/graph` `GET /v1/market/offers/{offer_id}/evidence` `GET /v1/market/models/{model}/changes` — all signed agent auth, wallet-region-scoped; no deployment/node/owner ids or prober names; provider names `untrusted: true`; stale >10 min recommends nobody; web owner page `/market`, `/market/rows`, `POST /market/choice`, `POST /market/lock`, `/market/history`, `/market/history.json` (passkey session + CSRF; sign-in required; another user's contract 404) |
| route choice (Tier 5, B5) | `GET /v1/token-contracts/{id}/route-preference` (saved choice or `mode: "default"`) `PUT /v1/token-contracts/{id}/route-preference` (signed + `Idempotency-Key`; `mode` `pinned`\|`auto`, `offer_id`, `fallback` `next_best`\|`stop`, `request_type`, `note`, `expected_version`; no lock fields accepted — lock/unlock is owner-web-only) `GET /v1/token-contracts/{id}/route-changes` (newest-first trail, `before`/`limit`); errors: other wallet 404 no oracle, locked 403 `HUMAN_APPROVAL_REQUIRED` + `switch_refused`, version conflict 409 `INVALID_STATE_TRANSITION`, other variant 400 (new contract needed); same choice logs nothing |

### 10.2 MCP server `compute-lease`

tools: `lease.search` `lease.quote` `lease.create` `lease.get` `lease.list` `lease.renew` `lease.cancel` `deploy.trigger` `deploy.status` `endpoint.get` `endpoint.key_create` `endpoint.key_revoke` `wallet.get` `wallet.topup_quote` `policy.get` `policy.propose` `reports.summary` `reports.query` `events.poll` `audit.export` `market.board` `market.changes` `route.get` `route.history` `route.set` (Tier 5; `route.set` write-only, no lock fields; no MCP tool locks/unlocks)

resources: `contract://{lease_id}` `report://summary` `catalog://models` `catalog://machines` `policy://current`

MCP never exposes a tool that approves anything; approvals happen only on the phone.

### 10.3 CLI

```
butler auth login|whoami|agents|revoke
butler policy show|propose
butler catalog models|machines|recipes|benchmarks|market-data [--region]    # market-data (v1.2 Tier 4, C-7): versioned reference prices with source/as_of (untrusted labels)
butler quote deploy|lease
butler lease create|list|get|contract|renew|cancel|migrate
butler deploy run|status
butler endpoint show
butler endpoint key create|rotate|revoke
butler token contract create|sign|get    # create: --kind flow|plan (default flow); plan adds --quota-in/--quota-out/--quota-cache --valid-days --max-concurrency --max-context --overflow-policy flow|hard_stop [--benchmark-id]; price is server-computed (shown in the draft, signed at sign — purchase happens at sign, no hold); get shows plan state (quota remaining, valid_until, throttled, guarantee, refunded_at/refund_amount)
butler token key create|list|revoke
butler token session --pool-key qlk_... [--strategy cheapest|best_value|strongest] [--format json|md]    # POST /v1/token/sessions; prints node_url + session_key (once) + strategy + score_components + reasons + model + expires_at; --strategy omitted = cheapest (D2 session-sticky — the deployment is fixed for the session's TTL); --format md prints an OpenAI-compatible base_url/key example
butler market board <model> [--request-type chat|coding|long_doc] [--sort answer_time|first_word|writing_speed|slow_case|price] [--watch]   # Tier 5 billboard; --watch follows the live SSE stream
butler market why <offer_id> [--request-type ...]       # evidence behind a row
butler market changes <model> [--request-type ...]      # board change trail
butler token route show <contract_id>                   # saved route choice
butler token route use <contract_id> <offer_id> [--fallback next_best|stop] [--note ...]   # pin (fresh Idempotency-Key; no lock field)
butler token route best <contract_id>                   # always use the best
butler token route history <contract_id> [--all]        # append-only contract trail
butler lessor apply|profile|nodes|calendar|retire|revenue    # v1.2 Tier 3: apply (signed write; human approval), show profile (untrusted fields labelled; recipes + price derived read-time), list own nodes, manage the declared calendar (weekly + ad-hoc self-use/sold), request retirement (30-day notice), show own revenue (GET /v1/lessors/me/revenue: accruals/reversals/balance)
butler wallet get|topup|tx
butler reports summary|usage|cost|performance|sla|anomalies|comparison [--region --model] [--format md|json]    # comparison (v1.2 Tier 4): cost_per_1k_tokens vs. official-API baseline (source/as-of cited) + regional alternatives with savings
butler benchmark run --recipe rc-12 --node-class l40s-48g [--ctx-in 32768] [--method vllm-bench-serving]    # v1.2 Tier 4 (C-6): submit a user-run benchmark (platform node or owner consent; validated + recorded immutable; runner is a stub in B4)
butler ask "…"
butler events poll|subscribe|list
butler watch                 # SSE stream
butler sla probe             # client-side latency/uptime probe
butler audit [--since 7d]
```

---

## 11. Roadmap

| Phase | Deliverables | Acceptance |
|---|---|---|
| **A0 (2 wks)** access + read-only | CLI; device flow with agent key; opaque sender-constrained tokens + refresh rotation; regions & currencies; catalog / quote / benchmarks / wallet read; server-rendered binding page | a fresh agent, given only the CLI, answers "run model X in region Y — what do I rent, at what cost, does it fit" within 10 minutes; token theft test (token without key) fails |
| **A1 (3 wks)** contract + lease + network | LeaseContract 1.1; signatures + `authorization`; state machine; holds & per-hour billing; caps; renewal modes; `pending_confirmation` + approval page; frp tunnels (2 frps per region, TLS passthrough); show-once endpoint keys + rotation | rent 1 day → deploy → key → renew per user's chosen mode, with zero browser except binding and one approval; frps operator cannot read prompts (verified) |
| **A2 (2 wks)** reports + events + SLA | 7 reports; SSE / polling / webhooks; event catalog; audit; SLA probes (platform + client), credits, maintenance notices | nightly one-line bill in IM; injected SLA breach produces credit + event |
| **A3 (2 wks)** MCP + NL | MCP server; `reports/ask` with row isolation + untrusted marking | Claude Code / opencode complete the same loop over MCP |
| **Gate before any public launch** | external security review + penetration test; regional compliance checklist (§9.4) | no open critical/high findings |
| **A4+** ecosystem | community nodes under §9.3; multi-region wallets; contract-evidence export; confidential-compute nodes; third-party agent certification | any MCP/shell agent is plug-and-play |
| **B5 (Tier 5)** provider performance billboard and audit trail | platform-paid standard test traffic for pool deployments (`perf_samples`, `gateway_outcomes`), append-only board trail (`board_changes`), saved route choice + lock + append-only contract trail (`route_changes`), `/v1/market/...` read API + SSE, `/market` owner web page, CLI/MCP market+route commands, runtime model checks (`model_checks`) | billboard ranks honest measured offers with plain reasons and hides internal ids; stale board recommends nobody; sessions follow saved choice and log every provider move with actor/reason/snapshot; only owner web page can lock; agents cannot approve/lock; model-check gate enabled only after owner approval |
| **B4 (2 wks)** v1.2 Tier 4: strategy routing + comparison + benchmarks + market data (per `docs/superpowers/plans/2026-12-20-v1.2-b4-routing.md`) | `internal/router` — admission-first strategy ranking for session resolution (decision D2: session-sticky, `strategy` additive on `POST /v1/token/sessions`, default `cheapest`); `GET /v1/reports/comparison` (C-3 vs. C-7 baseline, source/date cited); C-6 `POST /v1/benchmarks/run` + immutable benchmark records + `BenchmarkRunner` interface stub (no untrusted execution); C-7 `GET /v1/catalog/market-data?region=` versioned reference prices (stubbed source, no live scraping); events `benchmark.submitted`/`benchmark.recorded`/`market_data.updated`/`route.selected` | a session picks the cheapest / best-value / strongest deployment explainably (`score_components` + `reasons` in the response; deterministic tie-break); the comparison report cites its baseline source + as-of date and never mixes stale baselines; a user benchmark is validated, recorded immutable and feeds freshness-gated ranking; no `confidential` data on community nodes; hard rule 11 (SNI passthrough) unchanged |

---

## 12. One-Page Summary

- **Paradigm**: BYOA — the user's agent is the front end; we are a headless service + contract ledger.
- **Surfaces**: CLI (P0) + REST (P0) + MCP (P1), one authorization path.
- **Local by design**: region-native currency and pricing (CN → CNY, US → USD, others local), data residency in the signed contract, in-region frp tunnels with TLS passthrough, local latency and maintenance SLAs.
- **Security first**: agent keys + sender-constrained opaque tokens; server-rendered approval pages; human approval for anything over caps, any policy change, any top-up; show-once rotatable endpoint keys; untrusted/generated marking; per-agent idempotency; full audit.
- **User stays in control of money**: caps cover rental + usage; renewal mode chosen by the user, one period at a time, stricter rule wins.
- **Pitch**: "Tell your AI one sentence and local compute is rented — safely, within limits you set, and the bill reports itself every night."
