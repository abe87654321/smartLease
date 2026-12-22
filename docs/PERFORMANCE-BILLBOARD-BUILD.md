# Provider performance billboard and audit trail: build file

Status: agreed design, not built. Written 22 December 2026 against commit `10b39d1`.

You are the builder. This file is all you need besides the repository. Build the tasks in section 9 in order, one commit per task.

## 0. How to use this file

1. Read `AGENTS.md`, then sections 1 to 8 here, then one task at a time.
2. For each task: write its tests, write the code, run its checks, update `docs/PROGRESS.md`, commit. Commit message: `B5-03: <summary>`.
3. A task is done only when every line under its **Done when** is true. If a check cannot run on this machine, write which one and why in `docs/PROGRESS.md`. Never write that it passed.
4. If the code differs from this file, trust the code for names and this file for behaviour. If they conflict on behaviour, stop and ask the owner.
5. Do not add dependencies. Everything here uses the standard library and packages already in `go.mod`.
6. Do not skip, delete or weaken a test. Where a task changes an existing test, it says which one.
7. The working folder has files that are not committed. Commit only the files your task touches. Never use `git add -A`, `git stash`, `git reset` or `git checkout -- .`.

The Go import path is `github.com/ql/compute-lease`, not `smartLease`.

**Checked already.** In a throwaway copy of `10b39d1`: the code in Appendix A passes its tests. The router edit in B5-01 passes the existing `internal/router`, SI-01, SI-41 and SI-42 tests. The migrations in Appendix B pass `TestInt_Migrations0001UpDown` on PostgreSQL 16. The SQL in Appendix C generates with sqlc v1.31.1 and compiles. Everything else is a design that has not been compiled.

## 1. What we are building

Several providers can serve the same model. The user must be able to:

- see, per model, which providers are best now, with real numbers and a reason in plain words;
- switch provider in one step, or say "always use the best";
- look back later and see **every change, when, by whom, from what, to what, and why**.

### Words used here

| Word | Meaning |
|---|---|
| Model | For example `DeepSeek-V4.1-Flash` |
| Variant | One recipe of a model, for example `rc-12` (fp8). A signed contract fixes the recipe |
| Provider | The platform (`nodes.owner_id IS NULL`) or one lessor (`nodes.owner_id`) |
| Offer | One provider serving one variant in one region. One row on the billboard |
| Deployment | One `pool_deployments` row. Each runs on exactly one node (`node_id` is unique) |
| Board | One ranking: one region + one recipe + one request type |
| Round | One moment when every deployment on a board gets the same test request |
| Check | One test request to one deployment |
| Trail | The append-only record of changes and reasons |

The graph is model → variant → offer → deployment. No graph database: these links already exist in PostgreSQL.

### Out of scope

Per-request routing (decision D2: a session stays on one deployment), prices set by lessors, timing on the user's computer, automatic contract changes, and any AI-written reason text.

## 2. Rules you must not break

From `AGENTS.md`, applied here:

- **Money** uses `money.Amount`. Never a float. `float64` is allowed only inside `internal/perf`, for times. Nothing outside `internal/perf` receives a float: pass whole milliseconds, or decimal strings.
- `internal/router` must contain no `float32` or `float64`, not even in a comment (SI-41 checks the text).
- **Agents can never approve.** An agent cannot change a choice that the owner locked.
- **Every `/v1` route here needs the normal bearer token and signature.** Do not add any to `bearerExemptV1Routes`.
- **Writes need `Idempotency-Key`.**
- **Third-party text carries `"untrusted": true`:** lessor display names, and the `note` in the trail.
- **Reasons come only from the templates in section 7.** They state facts. They never tell an agent what to do.
- **Region isolation.** A caller sees boards of their wallet's region only.
- **The platform never decrypts user traffic.** The prober only sends its own test requests, as an ordinary client.
- **Secrets are never logged:** pool keys, session keys, and the prompt seed.
- `/v1` response shapes only gain fields.
- SQL lives in `db/queries/*.sql`.

## 3. Decisions

### Agreed with the owner on 22 December 2026

1. The platform pays for test traffic.
2. The public sees a provider's name, hardware class and node count. Node ids, deployment ids and addresses stay off the billboard.
3. A provider needs 99% success to be ranked. Review this after the private run (B5-08).
4. An agent may switch provider by itself within the same signed variant and price, unless the owner locked the choice.
5. Every change and its reason is logged, so a user can audit it.

### Choices made while writing this file

The owner has not reviewed these one by one. Follow them, and change them only if the owner says so.

| Choice | Reason |
|---|---|
| Rank changes are logged as well as provider switches | "Always use the best" follows the rank, so its reason must be traceable |
| A slow-case time breaks a tie only when it is at least 10% better | It always differs a little, and would otherwise cause pointless switching |
| With no saved choice, a contract behaves as today (`cheapest`) | No surprise for existing users |
| Real traffic stays in `usage_batches`; only test requests go into `perf_samples` | Avoids copying every request |
| No hourly summary table | About 340 small rows per deployment per day does not need one |
| The trail is protected by triggers and database permissions, without a hash chain | No money moves in it; the ledger keeps the chain |
| Test results are kept 90 days; snapshots named in a trail are kept for good | A reason stays checkable after the raw results are gone |

## 4. What exists today

| Fact | Where |
|---|---|
| All candidates get one shared price, so `cheapest` always ties and the lowest deployment id wins | `internal/router/score.go`, `rank`, call to `requestPrice` |
| Benchmarks are looked up by node class, so two providers with the same hardware look equal | `score.go`, `rank`, `benchCache` |
| `best_value` uses `1/price`, which is far larger than its other terms | `score.go`, `composite` |
| `StubRunner` stores submitted speeds without measuring | `internal/benchmarks/runner.go`, `StubRunner.Run` |
| Those lessor-submitted speeds reach the router | `cmd/api/router_store.go`, `Benchmarks` |
| Health probes cover leases, not pool deployments | `db/queries/sla.sql`, `ListLeasesForSlaProbe` |
| The gateway reports only requests that returned token usage | `nodeagent/gateway/gateway.go`, `ServeHTTP` and `proxyStream` |
| For non-streaming replies, first-token time equals the full duration | `gateway.go`, `ServeHTTP`, `ttftMS := durationMS` |
| A session request accepts a strategy but no provider | `internal/tokenflow/sessions.go`, `SessionInput` |
| `audit_log` stores action, digest and result, but no before, after or reason. `GET /v1/audit` leaves out rows with no agent | `db/queries/audit.sql` |

Patterns to copy:

| Need | Copy from |
|---|---|
| Worker job with a lock | `cmd/worker/main.go`, `runSLAProbeTick` and `runJobWithLock` |
| Live stream | `cmd/api/events.go`, `StreamEvents` |
| Paged audit read, end to end | `internal/audit`, `cmd/api/audit.go`, `internal/butler/audit.go` |
| Signed-in web page | `internal/approval/console.go`, `ownerSignedIn`, `consoleFormCSRF`; adapter in `cmd/api/console.go` |
| Append-only trigger | `db/migrations/0005_a1_schema.sql` |
| Eligible offers query | `db/queries/comparison.sql`, `ListRegionPoolDeploymentsForModel` |
| Signed API client | `internal/butler/client.go`, `NewClient`; `internal/butler/token.go` |

## 5. Measuring

### 5.1 Standard requests

| `request_type` | Tokens in / out | Every | Window | Time block | Timeout |
|---|---|---|---|---|---|
| `chat` (default) | 1,000 / 300 | 5 min | 24 h (288 rounds) | 1 h | 60 s |
| `coding` | 10,000 / 1,000 | 1 h | 7 days (168 rounds) | 6 h | 180 s |
| `long_doc` | 30,000 / 500 | 1 h | 7 days (168 rounds) | 6 h | 180 s |

All use `POST /v1/chat/completions` with `stream: true`, `temperature: 0` and `max_tokens` set to the output size. The prompt asks for a text much longer than `max_tokens`, so a healthy reply stops at the limit with `finish_reason: "length"`.

At the seed DeepSeek price this costs about ¥3.5 per deployment per day.

### 5.2 Definitions

| Number | Definition |
|---|---|
| `total_ms` | From sending the request on an already open connection to receiving the last content token |
| `first_token_ms` | From sending to the first event whose `choices[0].delta.content` or `delta.reasoning_content` is not empty. A role-only event does not count |
| Writing speed | (`tokens_out` − 1) ÷ ((`total_ms` − `first_token_ms`) ÷ 1000), in tokens per second. Missing when `tokens_out` < 2 or the times are equal |
| Typical | Median |
| Slow case | 95th percentile, nearest rank |
| Success rate | 1 − failures ÷ counted checks |

### 5.3 Outcomes

| `outcome` | When | Counted | Failure |
|---|---|---|---|
| `ok` | Finished with reason `length` | yes | no |
| `short_output` | Finished with reason `stop` before the limit | yes | no, but its times are not used |
| `http_5xx` | 5xx, except draining | yes | yes |
| `too_busy` | 429 with code `RATE_LIMITED` | yes | yes |
| `timeout` | No finish within the timeout | yes | yes |
| `broken_stream` | The stream ended without a finish reason or usage | yes | yes |
| `connect_error` | DNS, TCP or TLS failure | yes | yes |
| `draining` | 503 with code `NODE_DRAINING` | no | no |
| `cap_reached` | 429 with code `CAP_REACHED` | no | no |
| `client_error` | Other 4xx | no | no |
| `platform_error` | Our side failed: no session, prober shutting down, or the rule below | no | no |

If a round has at least three deployments on two or more providers and **every** one ends in `connect_error` or `timeout`, store them all as `platform_error`. The fault is probably ours.

For ranking, a failed check has time +∞ (`perf.Failed`). It never finished.

### 5.4 From checks to an offer

An offer may have several deployments. For each round, the offer's value is `Quantile(values of its deployments, 0.5)`. Success rate and slow case use every single check. If an offer has more than one deployment, also show the fastest and slowest deployment median.

### 5.5 Status

First match wins:

1. `down`: every deployment of the offer is down.
2. `draining`: no deployment is sellable (`sellable` in `ListOfferDeployments`), or the latest check of every remaining deployment is `draining`.
3. `slow`: the last three chat rounds were each slower than the offer's own slow case, computed over the 24 h before those three rounds with at least 72 rounds.
4. `up`.

A deployment goes **down** after 2 missed health checks in a row (30 s apart), or when its last 2 chat checks both failed with `http_5xx`, `timeout`, `broken_stream` or `connect_error`. It comes **up** after 2 good health checks in a row, provided its latest chat check did not fail that way. A deployment without a `deployment_health` row counts as not yet known: treat it as up, but do not rank it.

Health check: `GET <EndpointURL>/health` without a key, 5 s timeout. Any answer below 500 is good; the gateway answers 401. Reuse `sla.HTTPProber`.

## 6. Ranking

Use the code in Appendix A as it is. All settings live in one Go struct with a version string. Any change to a setting needs a new version string.

```go
var DefaultSettings = Settings{
	Version: "2026-12-1", MinGap: 0.05, MinRounds: 72, MaxFailureRate: 0.01,
	LeaderHold: 15 * time.Minute, SlowCaseMargin: 1.10,
	ModelCheckMaxAge: 48 * time.Hour, RequireModelCheck: false, // true in B5-15
}
```

Steps for one board, once a minute:

1. **Group** active deployments into offers.
2. **Gate.** Give each offer one state, first match wins:

   | State | When |
   |---|---|
   | `unavailable` | status is `down` or `draining` |
   | `measuring` | fewer than 72 counted rounds in the window |
   | `failing_checks` | `FailureLowerBound(failures, checks) > 0.01`. For 288 checks that means 7 or more failures; for 168, 5 or more |
   | `model_check_failed` | latest model check failed, or is older than 48 h (only when `RequireModelCheck`) |
   | `ranked` | none of the above |

3. **Rank** the `ranked` offers with `perf.Ranks` on answer time. Rank 1 means nobody is clearly better. Several offers can share rank 1: they are tied.
4. **Choose the best set** from rank 1: keep the lowest price; then keep those with a slow case within 1.10 × the lowest slow case. Order the set by `offer_id`.
5. **Hold** with `perf.NextLeader`. A new leader needs 15 minutes. A leader that is no longer `ranked` is replaced at once.
6. **Rank the other sorts** the same way and store them too: `first_word`, `writing_speed` (pass 1 ÷ speed, so lower is better) and `slow_case`. For `slow_case`, use the same block resampling but compare 95th percentiles instead of medians. `price` compares exact `money.Amount` values with no statistics.
7. **Write** one snapshot, then one trail row per change, in one transaction (section 7).

The seed for `perf.Ranks` is the snapshot's `computed_at` in unix seconds, stored in `seed`. Ranks change only when a new round arrives, so reuse the last ranks between rounds. Status and gates are refreshed every minute.

**The price** of a request type is `Per1MIn × tokens_in ÷ 1,000,000 + Per1MOut × tokens_out ÷ 1,000,000` from `catalog.TokenMarket(region)`, using `money.Amount.MulDecimal` and `Add`. Prices are set per region and model today, so all offers on a board cost the same.

**For one caller**, apply the last tie rule when reading: if the caller's current offer is in the best set, recommend it, so nobody switches for nothing. Otherwise recommend the board's leader.

## 7. The audit trail

This module answers: *what changed, when, who did it, and why?* It has two append-only tables, one Go package and three ways to read it.

### 7.1 What is logged

| Table | One row for | Who can read it |
|---|---|---|
| `route_changes` | Each change of one contract's saved choice, its lock, or the provider its sessions use | The contract's wallet only |
| `board_changes` | Each change on a billboard: leader, rank, status, gate, offer added or removed, settings | Anyone who can read the board |

A new session on the **same** provider is not a change. It is already in `audit_log` and `token_sessions`.

### 7.2 Rules

1. **Same transaction.** The trail row is written in the same database transaction as the change. If the trail row fails, the change fails.
2. **Always a reason.** `reason_code`, `reason_text` and `reason_params` are never empty. The package refuses an unknown code or a missing parameter.
3. **Numbers as they were.** `reason_params` holds every number in the text, and `board_snapshot_id` points to the full ranking at that moment.
4. **No edits.** Triggers and permissions block UPDATE, DELETE and TRUNCATE. There is no cleanup job for these two tables.
5. **The caller's own words** go in `note` (at most 300 characters). They are stored apart from the reason, always returned as `untrusted`, and never replace the server's reason.
6. **No secrets.** Never store a key or a node address.
7. **Also in `audit_log`.** Every `route_changes` row adds one `InsertAuditLog` row with action `route.<kind>` and result `rc_<id>`, in the same transaction. For `agent` and `system` changes set `agent_id` (for `system`, the agent that opened the session), so the row appears in `GET /v1/audit`. For `user` changes set `user_id`; that route does not list rows without an agent, but the contract's trail does.

### 7.3 Who did it

| `actor_kind` | When | `actor_id` |
|---|---|---|
| `user` | The owner clicked on the signed-in web page | user id |
| `agent` | A signed `/v1` request asked for it | agent id |
| `system` | The platform chose: automatic mode or a fallback | empty |

### 7.4 Reason codes for `route_changes`

`{from}` and `{to}` are provider names. Times are shown in seconds with one decimal.

| Kind | Code | Text |
|---|---|---|
| `preference_changed` | `pinned_by_request` | `Choice changed to always use {to}. At that time it was {to_rank_text}.` |
| `preference_changed` | `auto_by_request` | `Choice changed to always use the best provider for {request_type}.` |
| `lock_changed` | `locked_by_owner` | `The owner locked this choice. Agents can no longer change it.` |
| `lock_changed` | `unlocked_by_owner` | `The owner unlocked this choice. Agents can change it again.` |
| `provider_selected` | `first_session` | `First session for this contract. {to} was selected by the rule "{strategy}".` |
| `provider_changed` | `requested` | `Changed from {from} to {to} because this session asked for {to}.` |
| `provider_changed` | `choice_applied` | `Changed from {from} to {to} because the saved choice is {to}.` |
| `provider_changed` | `previous_down` | `Changed from {from} to {to} because {from} was down since {since}.` |
| `provider_changed` | `previous_unavailable` | `Changed from {from} to {to} because {from} could not accept this session.` |
| `provider_changed` | `previous_failing` | `Changed from {from} to {to} because {from} failed {failures} of {checks} checks.` |
| `provider_changed` | `better_provider` | `Changed from {from} to {to}. {to} finished a typical {request_type} answer in {to_seconds} s, against {from_seconds} s, over {rounds} shared checks.` |
| `provider_changed` | `better_tie_break` | `Changed from {from} to {to}. Answer times were too close to call. {to} had the {tie_break}.` |
| `provider_changed` | `strategy_order` | `Changed from {from} to {to} by the rule "{strategy}".` |
| `switch_refused` | `choice_locked` | `A change to {to} was refused because the owner locked the choice.` |
| `switch_refused` | `pinned_unavailable` | `No session was opened. {to} could not accept it, and the saved choice says to stop.` |

`{to_rank_text}` is `ranked {rank} of {ranked_count}`, `tied for first with {n} others`, `still being measured`, or `not ranked`. `{tie_break}` is `lower price` or `better slow case`.

A refused switch rolls back its main transaction, so write its row in a **new short transaction** after the rollback. If that write fails, return 500, not the refusal.

### 7.5 Reason codes for `board_changes`

| Kind | Code | Text |
|---|---|---|
| `leader_changed` | `first_leader` | `{to} is the first recommended provider on this board.` |
| `leader_changed` | `overtaken` | `{to} replaced {from}. It stayed ahead for {hold_minutes} minutes. Typical answer {to_seconds} s, against {from_seconds} s.` |
| `leader_changed` | `leader_unavailable` | `{to} replaced {from} at once because {from} was {status_text}.` |
| `leader_changed` | `no_ranked_offer` | `No provider is recommended now. {from} was {status_text}, and no other provider is ranked.` |
| `rank_changed` | `measured_gap` | `{offer} moved from rank {from} to rank {to}. Typical answer {seconds} s over {rounds} checks.` |
| `status_changed` | `health_missed` | `{offer} is down. {misses} health checks in a row had no answer.` |
| `status_changed` | `checks_failed` | `{offer} is down. Its last {n} chat checks failed.` |
| `status_changed` | `slower_than_usual` | `{offer} is slower than usual. Three checks in a row took longer than its normal slow case of {seconds} s.` |
| `status_changed` | `draining` | `{offer} is not taking new sessions.` |
| `status_changed` | `recovered` | `{offer} is up again.` |
| `offer_added` | `new_offer` | `{offer} joined. It is ranked after {min_rounds} checks.` |
| `offer_removed` | `no_deployment` | `{offer} left. It has no active deployment for this variant.` |
| `offer_gated` | `failing_checks` | `{offer} is no longer ranked. {failures} of {checks} checks failed. We require 99% success.` |
| `offer_gated` | `model_check_failed` | `{offer} is no longer ranked. Its model check did not pass.` |
| `offer_gated` | `too_few_checks` | `{offer} is no longer ranked. It has {rounds} recent checks and needs {min_rounds}.` |
| `offer_ungated` | `gate_passed` | `{offer} is ranked again.` |
| `settings_changed` | `new_settings` | `Ranking settings changed from version {from} to {to}.` |

Rank changes that come only from another offer leaving or returning still get a row: the reader sees both rows with the same `snapshot_after`.

### 7.6 Package `internal/routelog`

```go
// Entry is one route_changes row. Text is never passed in: it is built from
// Code and Params.
type Entry struct {
	ContractID, WalletID, RegionID string
	Kind, ActorKind, ActorID       string
	AuditAgentID                   string // agent for audit_log
	FromOfferID, ToOfferID         string
	Before, After                  *Preference
	Code                           string
	Params                         map[string]string
	Note, SessionID                string
	SnapshotID                     int64 // 0 = none
	At                             time.Time
}

// RenderReason returns the text, or an error for an unknown kind+code pair,
// a missing parameter, or a parameter the template does not use.
func RenderReason(kind, code string, params map[string]string) (string, error)

// Record writes the trail row and the audit_log row with the caller's
// transaction. It never begins or commits.
func Record(ctx context.Context, q *db.Queries, e Entry) (int64, error)

func RecordBoardChange(ctx context.Context, q *db.Queries, e BoardEntry) (int64, error)
```

`BoardEntry` has the board key, model, kind, offer, from, to, code, params, both snapshot ids and time. Provider names inside `Params` are third-party text, so every response returns `reason.untrusted: true` when the text contains a lessor name.

### 7.7 Example

```json
{
  "id": "rc_1042",
  "at": "2026-12-22T06:05:12Z",
  "kind": "provider_changed",
  "actor": {"kind": "system"},
  "from": {"offer_id": "of_5d1f0c9a7be2440183aa91c2", "provider": {"text": "Lessor A", "untrusted": true}},
  "to":   {"offer_id": "of_90ab33e07cc14f5fb1d0e6a7", "provider": {"text": "Lessor B", "untrusted": true}},
  "reason": {"code": "previous_down",
             "text": "Changed from Lessor A to Lessor B because Lessor A was down since 06:04 UTC.",
             "params": {"from": "Lessor A", "to": "Lessor B", "since": "06:04 UTC"},
             "untrusted": true},
  "note": null,
  "session_id": "ts_...",
  "board_snapshot_id": 88120
}
```

## 8. Choosing and switching

### 8.1 Saved choice

One `route_preferences` row per contract. `mode` is `auto` (always use the best) or `pinned` (one offer). `fallback` is `next_best` or `stop`. No row means today's behaviour. The owner can lock only a saved choice, so the web page asks for one first.

### 8.2 Offer id

`"of_" + first 24 hex characters of sha256("offer/1" + "\x00" + region + "\x00" + recipe + "\x00" + owner)`, where owner is `platform` for platform nodes, else the owner's user id. Put it in `internal/perf` as `OfferID`. To find an offer, compute the id for each active deployment and compare.

### 8.3 Which rule decides

In `CreateSession`, the first match wins:

1. `offer_id` in the request.
2. `strategy` in the request.
3. The saved choice.
4. `cheapest`, as today.

If `owner_locked` is true and the request has an `offer_id` or `strategy` that differs from the saved choice, refuse with 403 `HUMAN_APPROVAL_REQUIRED` and log `choice_locked`.

### 8.4 Inside the session transaction

Keep the present lock order: contracts → plan_quotas → endpoint_keys → node rows → token_sessions. Read `route_preferences` **after** the contract row is locked. Every writer of a preference locks the contract row first, so this order is safe.

1. Load the latest snapshot for (region, recipe, request type). If it is missing or older than 10 minutes, treat it as missing.
2. Load the previous offer with `GetPreviousSessionOffer`.
3. **Pinned or requested offer:** keep only that offer's deployments that are not down, then call `Select`. If none is admitted: with `stop`, return 409 `NO_CAPACITY` and log `pinned_unavailable`; with `next_best`, continue as `auto`. A request with `offer_id` and no `fallback` uses `stop`.
4. **Auto:** call `Select` with strategy `fastest` and the snapshot. If the previous offer is still in the best set, it stays.
5. Insert the session with `offer_id`, `board_snapshot_id` and strategy (`pinned` or `fastest`).
6. No previous offer: log `provider_selected`. Different offer: log `provider_changed`. Same offer: log nothing here.

Choose the reason code for `provider_changed` in this order: `requested`, `choice_applied`, `previous_down`, `previous_unavailable` (not admitted), `previous_failing`, `better_provider` (the snapshot says `to` beats `from`), `better_tie_break`, `strategy_order`. The actor is `agent` for `requested`, otherwise `system`.

### 8.5 What the user experiences

- Answers in progress finish on the old provider. A session never moves (SI-41).
- The next session uses the new provider. The first request can be slower because it has no cache there.
- In `auto`, a running client moves only if its provider goes down: it gets a connection error or 5xx and opens a new session.
- Another **variant** needs a new contract. The billboard shows this before the user clicks.

## 9. Tasks

Each task lists files, steps, tests and done criteria. "Normal checks" means:

```
make gen && git diff --exit-code -- api internal/db   # after committing generated files
make lint
make test
make test-sec
make test-int      # needs Docker
```

After a task that changes `api/openapi.yaml`, `internal/approval`, `internal/endpointkeys` or `nodeagent/gateway`, also run the `security-reviewer` subagent on the diff.

Each migration task must also update `tests/migrations_test.go`: change the head version in the two lines after `goose up to head`, and add the new tables to `expectedTables`. If another migration has taken a number, use the next free ones and keep the order.

| Task | Result | Needs |
|---|---|---|
| B5-01 | Router ranks fairly on what it knows | – |
| B5-02 | Unmeasured lessor numbers stop feeding routing | – |
| B5-03 | Gateway reports streaming and failures | – |
| B5-04 | Sample tables and offer grouping | – |
| B5-05 | Health checks for pool deployments | 04 |
| B5-06 | Prober sends test requests | 04 |
| B5-07 | Scorer and board trail | 05, 06 |
| B5-08 | **Stop: private run and owner review** | 07 |
| B5-09 | Read API: board, graph, evidence, changes | 08 |
| B5-10 | Live stream | 09 |
| B5-11 | Trail for contracts, and saved choice | 07 |
| B5-12 | Sessions follow the choice and log why | 11 |
| B5-13 | CLI and MCP | 09, 12 |
| B5-14 | Web page: billboard, switch, history | 09, 12 |
| B5-15 | Model check | 08 |
| B5-16 | Final checks and documents | all |

---

### B5-01 Router: fair price term and shared load

**Files:** `internal/router/score.go`, `internal/router/router.go`, `internal/router/router_test.go`, `internal/tokenflow/sessions.go`, `docs/IMPLEMENTATION.md` §6.18, `docs/DECISIONS.md`.

1. In `rank`, compute `priceMin`, the lowest positive price of the admitted set.
2. Change `composite(sc, decodeMax)` to `composite(sc, priceMin, decodeMax)`. The price term becomes `priceMin ÷ price` with `big.Rat`, so it lies in (0, 1]. Keep the line `return val.Quo(val, sum)`: SI-41 checks for it.
3. Add `SpreadKey string` to `SelectInput`. Add `spread string` to `candidateScore`, filled by:

```go
// spreadHash gives equal candidates a repeatable but key-dependent order, so
// equal offers share the load. An empty key keeps the deployment-id order.
func spreadHash(key, deploymentID string) string {
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key + "\x00" + deploymentID))
	return hex.EncodeToString(sum[:])
}
```

4. In `lessCheapest`, `lessStrongest` and the `best_value` sort, compare `spread` just before the final deployment-id comparison. Keep the final comparison text exactly as it is: SI-41 checks for it.
5. In `CreateSession`, pass `SpreadKey: lookup.ContractID`, so one contract keeps the same provider among equals.
6. In IMPLEMENTATION §6.18, change `1/price` to `price_min/price` and describe the spread. Record both in DECISIONS.

**Tests first** (`router_test.go`):

- `best_value`, price 0.008 for all: a platform node at 20 tok/s must lose to a lessor at 100 tok/s with reputation and uptime 100.
- Two equal candidates over 200 spread keys: each wins between 70 and 130 times.
- The same key always gives the same winner, whatever the input order.
- With an empty key, all existing tests pass unchanged.

**Done when:** normal checks pass, and no existing expectation in `router_test.go` or `si41_router_test.go` was edited.

### B5-02 Stop unmeasured lessor numbers

**Files:** `cmd/api/router_store.go`, new `cmd/api/router_store_test.go`, `docs/DECISIONS.md`.

1. In `routerCatalogStore.Benchmarks`, skip records where `rec.Source == benchmarks.SourceOwner`. Update the comment.
2. Put the merge in a pure helper, `mergeRankingBenchmarks(seed, records, nodeClass, recipeID)`, so it can be tested without a database.
3. The records stay stored and visible in `GET /v1/catalog/benchmarks`.

**Tests first:** an owner record with a huge speed is ignored; a platform record is used; seed rows are used; duplicates by id appear once.

**Done when:** normal checks pass, and DECISIONS says this replaces the B4-04 union rule until a real benchmark runner exists.

### B5-03 Gateway: streaming flag and failure counts

**Files:** `db/migrations/0031_gateway_outcomes.sql` (Appendix B), `db/queries/usage.sql`, `nodeagent/gateway/gateway.go`, new `nodeagent/gateway/outcomes.go`, `cmd/nodeagent/real.go`, `internal/nodes/usage.go`, `internal/nodes/control.go`, `internal/nodes/fake.go`, tests beside each.

1. Add `Streaming bool` (`json:"streaming,omitempty"`) to `gateway.UsageBatch` and `Streaming *bool` to `nodes.UsageBatchInput`. Set it to true only in `proxyStream`. Store it. Leave `ttft_ms` as it is: plan guarantees use it.
2. In `outcomes.go`, count pool requests per deployment per minute: `ok`, `http_5xx`, `timeout`, `broken`, `too_busy`. Protect the counts with their own mutex. Record exactly one outcome for each pool request that passed authentication, draining, throttling, path and method checks:
   - `acquirePoolSlot` refused → `too_busy`
   - `g.client.Do` failed → `timeout` if the deadline passed, else `http_5xx`
   - upstream 5xx → `http_5xx`
   - stream ended early or without usage → `broken`
   - 2xx delivered → `ok`
   - upstream 4xx, or an invalid request body → not counted
   - the client went away but the upstream finished normally → `ok`
3. Every minute, send non-empty counts to a new control route, `POST /node/v1/request-outcomes`. On failure keep the batch and retry with the same `batch_id`. Keep at most 60 batches; drop the oldest and log how many were dropped.
4. Add `ReportRequestOutcomes` to `ControlBackend`. Take the node from the client certificate. Refuse a deployment that is not on that node, a window over 10 minutes, or a window more than 5 minutes in the future. Insert with `ON CONFLICT DO NOTHING`.
5. **Deployment order:** the control plane rejects unknown JSON fields, so it must be updated before any node agent. Write this in `DEPLOYMENT.md`.

**Tests first:** one test per outcome; a retry stores one row; another node's deployment is refused; a failed request creates no `usage_batches` row and no charge; an old-style batch without `streaming` is accepted and stored as NULL.

**Done when:** normal checks pass, existing gateway tests are unchanged, and `security-reviewer` passes.

### B5-04 Tables, offers and settings

**Files:** `db/migrations/0032_perf_samples.sql` (Appendix B), `db/queries/perf.sql` (Appendix C), new `internal/perf/{stats.go,leader.go,offer.go,settings.go,requests.go}` and tests.

1. Add the migration and queries. From Appendix C's `perf.sql`, leave out `GetLatestBoardSnapshot` until B5-07 and `DeleteOldBoardSnapshots` until its tables exist (see B5-07 step 5). Appendix C holds only the harder queries: write the simple inserts and reads for `deployment_health`, `board_state`, `board_snapshots`, `route_preferences` and `model_checks` yourself.
2. Copy `stats.go`, `leader.go` and `stats_test.go` from Appendix A unchanged.
3. `offer.go`: `OfferID(region, recipe, owner string) string`, and grouping of `ListOfferDeployments` rows into offers.
4. `settings.go`: section 6. `requests.go`: the table in 5.1.
5. `internal/perf` must not import `internal/db`, `internal/money` or `net/http`.

**Tests first:** Appendix A's tests; offer id is stable and differs by region, recipe and owner; two deployments of one lessor form one offer; platform nodes form one offer; an UPDATE on `perf_samples` fails in the database.

**Done when:** normal checks pass and the `internal/perf` tests take under 15 s.

### B5-05 Health checks for pool deployments

**Files:** new `internal/perf/health.go`, new `internal/perfstore/` (database side of all perf jobs), `db/queries/perf.sql`, `cmd/worker/main.go`.

1. `health.go`: pure function `NextHealth(prev Health, good bool, lastChatFailed bool, lastTwoChatFailed bool, now time.Time) Health`, following 5.5. `changed_at` moves only when `up` changes.
2. Worker job `worker:perf.health`, every 30 s (`PERF_HEALTH_INTERVAL`), at most 16 checks at once, through `runJobWithLock`. Build the URL with `endpointkeys.EndpointURL(deploymentID, regionID, domain)`.
3. If every deployment of at least three fails in one tick, write nothing and log a warning: the fault is probably ours.
4. All perf jobs are off unless `PERF_ENABLED=on`. The default is off.

**Tests first:** one miss keeps `up`; two misses give `down`; two good checks recover; good health with two failed chat checks is `down`; all-failed guard; default config runs no job.

**Done when:** normal checks pass, and a local run with `PERF_ENABLED=on` fills `deployment_health`.

### B5-06 The prober

**Files:** new `cmd/prober/main.go`, new `internal/prober/{prompt.go,client.go,round.go,config.go}`, `api/openapi.yaml`, `cmd/api/{main.go,server.go,tokenflow.go}`, `internal/tokenflow/sessions.go`, `internal/butler/token.go`, `DEPLOYMENT.md`.

The prober is a separate program that behaves like an ordinary customer, so a provider cannot easily tell a test from real use. It writes results directly to the database. Run one per region.

1. **Aiming.** `TokenSessionCreateRequest` gains optional `deployment_id`. Only agents listed in `PERF_PROBE_AGENT_IDS` (API environment) may use it. Anyone else gets 403 `FORBIDDEN_SCOPE`, checked before any lookup, so it reveals nothing. In `CreateSession`, keep only that deployment before calling `Select`; admission still applies. These sessions write no trail rows and never count as the contract's previous provider.
2. **Identities.** `PERF_PROBER_CONFIG` names a JSON file: region, API URL, `prompt_seed_file`, and at least three identities. Each has a butler config directory and one pool key file per recipe. Use `butler.NewClient` with `butler.NewFileStore`. Pick the identity from a hash of round and deployment, so it varies.
3. **Prompt.** `BuildPrompt(seed, round, requestType)` makes one fresh text per round, the same for every deployment, from a built-in word list and HMAC-SHA256. The first words must differ between rounds, so no cache can help. Aim for the input size within 10%, checked against `usage.prompt_tokens`.
4. **Timing.** Open the connection first with `GET /health`, then send the request on it. Use Go's monotonic clock. Parse the stream as in 5.2 and 5.3. Never store or log the answer text; store only its length.
5. **Round.** Align rounds to the clock (`round_at` is a multiple of the interval). Start each deployment at a random delay of 0 to 10 s, at most 16 at once. Skip the round if the last one is still running. Store with `ON CONFLICT DO NOTHING`.
6. **Sessions.** Reuse a session for up to 23 h, in memory only. Open a new one after 401 or `CAP_REACHED`. If a session cannot be opened because the node is not admitted, store `draining`; for any other reason, `platform_error`.
7. **Suspicious counts.** If a deployment's output characters per token are below half or above twice the round's median, log a warning with the deployment id. Do not change the rank.
8. In `DEPLOYMENT.md`, describe the owner's setup: a probe wallet, three agents bound with `butler auth login`, one flow contract per recipe with `ctx_in` of at least 30,000, one pool key each, and a monthly cap high enough for the probes.

**Tests first,** against a local fake server: each outcome in 5.3; a role-only first event does not count as the first token; `reasoning_content` counts; same seed and round give the same prompt, and the next round differs in its first 20 characters; a non-probe agent gets 403; logs contain no key or prompt (extend the SI-10 scanner).

**Done when:** normal checks pass, `security-reviewer` passes, and a run against the dev stack stores one row per deployment per round.

### B5-07 Scorer, snapshots and the board trail

**Files:** `db/migrations/0033_boards.sql` (Appendix B), `db/queries/{perf,routelog}.sql`, new `internal/perf/board.go`, new `internal/routelog/{reasons.go,record.go}`, `internal/perfstore/`, `cmd/worker/main.go`.

1. `board.go`: pure function `BuildBoard(input) Board` for section 6. The result is the snapshot `body`:

```go
type Board struct {
	Region, RecipeID, Model, RequestType string
	ComputedAt, WindowStart              time.Time
	SettingsVersion                      string
	Settings                             Settings
	Seed                                 int64
	Leader                               string   // offer id, "" = none
	Best                                 []string // the best set, ordered
	Price                                PriceView // amount and currency strings
	Offers                               []BoardOffer
	Pairs                                []PairView // a, b, rounds, gap_pct, lo_pct, hi_pct (strings)
}

type BoardOffer struct {
	OfferID, NodeClasses                 string
	Platform                             bool
	OwnerID                              string // for lookup; never returned by the API
	Deployments                          []string // same
	NodeCount, NodesUp                   int
	State, Status                        string
	StatusSince                          time.Time
	Ranks                                map[string]int // by sort; absent = unranked
	Rounds, Checks, Failures             int
	TypicalMS, SlowCaseMS, FirstWordMS   *int64 // nil = never finished or no data
	SpeedTokS                            string // one decimal, "" = no data
	SuccessPct                           string // one decimal, rounded down
	FastestNodeMS, SlowestNodeMS         *int64 // only with 2+ deployments
	LastCheckAt                          time.Time
}
```

   Infinity and NaN cannot be written as JSON. Use nil. Give every field a snake_case JSON name.

2. `DiffBoards(prev *Board, next Board) []BoardChange`: pure, returns the changes in 7.5. With no previous board, return only `first_leader` if there is a leader.
3. `internal/routelog`: section 7.6, board half now. One table of kind, code and template. `RenderReason` is strict.
4. Worker job `worker:perf.score`, every 60 s. For each board, in one transaction: lock the `board_state` row, build, insert the snapshot, insert the changes, update `board_state`. One failing board must not stop the others.
5. Worker job `worker:perf.retention`, daily: `perf_samples` older than 90 days, and snapshots older than 7 days that nothing refers to. Add the `route_changes` and `token_sessions` conditions in B5-11, when those tables exist.
6. If the job was stopped, `ComputedAt` shows it. Readers treat a board older than 10 minutes as stale.

**Tests first:** each gate state; three offers where A ties B, B ties C and A beats C give ranks 1, 1, 2; the best set follows price, then the 10% slow-case rule; the outage case changes leader in the same run; the overtake needs 15 minutes; one golden test per code in 7.5; every `BoardChange` has a reason; a failed trail insert leaves no snapshot; retention keeps a snapshot that a trail row names. New `tests/security/si43_perf_board_test.go`: no UPDATE or DELETE of either trail table in `db/queries`; the database refuses both; `internal/perf` never reads `usage_batches`, `gateway_outcomes` or `benchmarks`.

**Done when:** normal checks pass, and scoring 10 boards of 10 offers takes under 5 s.

### B5-08 STOP: private run

Do not continue to B5-09 without the owner's answer. Nothing is public yet.

1. The owner sets up the probe accounts and turns on `PERF_ENABLED` for at least 7 days.
2. Write `docs/testing/B5-08-private-run.md` with, per board: number of rounds, `platform_error` share, `short_output` share, leader changes per day, size of the best set, offers gated at 99%, real daily cost, and the gap between probe times and real streaming traffic of similar size.
3. Recommend whether to keep 5%, 99% and 15 minutes. The owner decides.

**Done when:** the owner has answered, and the answer is in DECISIONS.

### B5-09 Read API

**Files:** `api/openapi.yaml`, new `internal/market/` (reads and view building), new `cmd/api/market.go`, `cmd/api/server.go`, tests.

| Route | Query | Returns |
|---|---|---|
| `GET /v1/market/models/{model}/board` | `request_type`, `sort`, `recipe_id` | One board per variant |
| `GET /v1/market/models/{model}/graph` | – | Model, variants, offers with node counts, links |
| `GET /v1/market/offers/{offer_id}/evidence` | `request_type`, `after`, `limit` | Definitions, settings, and the checks behind the row |
| `GET /v1/market/models/{model}/changes` | `request_type`, `before`, `limit` | `board_changes`, newest first |

`sort` is `answer_time` (default), `first_word`, `writing_speed`, `slow_case` or `price`.

One board row:

```json
{
  "offer_id": "of_90ab33e07cc14f5fb1d0e6a7",
  "provider": {"text": "Lessor B", "untrusted": true},
  "platform": false, "node_class": "l40s-48g", "node_count": 2, "nodes_up": 2,
  "rank": 1, "tied": true, "recommended": true, "current": false,
  "state": "ranked", "status": "up", "status_since": "2026-12-21T09:00:00Z",
  "typical_ms": 7900, "slow_case_ms": 11200, "first_word_ms": 410,
  "writing_speed_tok_s": "41.2", "success_pct": "99.6",
  "checks": 576, "failures": 2, "rounds": 288,
  "price": {"amount": "0.004400", "currency": "CNY"},
  "switch": {"same_contract": true},
  "reasons": [{"code": "tied", "text": "Too close to call with Lessor C. The measured gap is 2%.", "untrusted": true}]
}
```

The envelope has `spec_version`, model, region, request type, sort, and per variant: `recipe_id`, `quant`, `computed_at`, `stale`, `snapshot_id`, `settings_version`, rows.

Row reasons, built from the snapshot with the strict renderer:

| Code | Text |
|---|---|
| `leads` | `Finishes a typical {request_type} answer in {seconds} s, about {gap}% sooner than {next}. Based on {rounds} rounds.` |
| `tied` | `Too close to call with {other}. The measured gap is {gap}%.` |
| `behind` | `Takes {seconds} s for a typical {request_type} answer, about {gap}% longer than {leader}.` |
| `measuring` | `Still measuring: {rounds} of {min_rounds} rounds.` |
| `failing_checks` | `{failures} of {checks} checks failed. We require 99% success.` |
| `slower_than_usual` | `Slower than usual since {since}.` |
| `down` | `Down since {since}.` |
| `draining` | `Not taking new sessions.` |
| `not_model_checked` | `The model check has not run yet.` |

Rules: unknown model → 404. No probe data → 200 with rows in `measuring`. Evidence lists time, outcome and milliseconds per check, with nodes named `node 1`, `node 2`; never deployment ids, node ids or prober names. `current` and `switch` use the caller's own contracts only.

**Tests first:** response shapes; another region's offer id → 404; no id leaks (search the JSON for `nd_`, `pd_` and the owner id); lessor names always `untrusted`; stale flag; paging; SI-04 still passes.

**Done when:** normal checks and `security-reviewer` pass.

### B5-10 Live stream

`GET /v1/market/models/{model}/stream` in `cmd/api/market.go`, following `StreamEvents`.

1. Send the present board as event `board`, then poll the newest snapshot id every 5 s and send again when it changes. Heartbeat every 15 s.
2. Limits: 3 streams per agent, 100 per process; more gives 429 with `Retry-After`.
3. Clear the write deadline, check the token again every 30 s, and end when the token expires, as `StreamEvents` does.

**Tests first:** first event; an event after a new snapshot; limits; the stream ends on token expiry; no goroutine is left after disconnect.

**Done when:** normal checks pass.

### B5-11 Contract trail and saved choice

**Files:** `db/migrations/0034_route_choice.sql` (Appendix B), `db/queries/{routelog,tokenflow,perf}.sql`, `internal/routelog/`, new `internal/tokenflow/preferences.go`, `api/openapi.yaml`, new `cmd/api/routechoice.go`.

1. Add the contract half of `internal/routelog`.
2. `SetPreference(ctx, in)`: one transaction; lock the contract row with `GetTokenContractForUpdate`; check wallet; check the lock; check that the offer exists for this contract's region **and recipe**; write the row; `Record`.
3. Routes:

| Route | Purpose |
|---|---|
| `GET /v1/token-contracts/{id}/route-preference` | Saved choice, or `mode: "default"` |
| `PUT /v1/token-contracts/{id}/route-preference` | Body: `mode`, `offer_id`, `fallback`, `request_type`, `note`, `expected_version` |
| `GET /v1/token-contracts/{id}/route-changes` | The trail, newest first: `before`, `limit` |

4. `PUT` needs the `lease` scope. An agent sending any lock field gets 400: only the web page can lock.
5. Errors: other wallet's contract → 404, the same as unknown. Locked → 403 `HUMAN_APPROVAL_REQUIRED` and a `switch_refused` row. `expected_version` differs → 409 `INVALID_STATE_TRANSITION`. Offer of another variant → 400 saying a new contract is needed.
6. Saving the same choice again changes nothing and logs nothing.

**Tests first:** each error; before and after are stored; a failing trail insert rolls back the preference; two writers at once give one winner and one 409; a replay with the same `Idempotency-Key` gives one row; a `note` with 301 characters is refused; a wallet cannot read another's trail; one golden test per code in 7.4. New `tests/security/si44_route_trail_test.go`: append-only, no agent can lock or unlock, `note` always untrusted.

**Done when:** normal checks and `security-reviewer` pass.

### B5-12 Sessions follow the choice

**Files:** `internal/router/{router.go,score.go}`, `internal/tokenflow/sessions.go`, `api/openapi.yaml`, `cmd/api/{server.go,tokenflow.go}`, `db/queries/tokenflow.sql`, tests.

1. Add strategies `fastest` and `pinned` to the router. `ParseStrategy` accepts `fastest` from a request, never `pinned`.
2. Add to `SelectInput`:

```go
// Board is the billboard snapshot the user sees. nil = none or stale.
Board *BoardView

type BoardView struct {
	SnapshotID int64
	Tier       map[string]int  // deployment id -> 0 best set, 1.. rank, absent = unranked
	Down       map[string]bool // deployment id
	Busy       map[string]bool // refused a request as too busy in the last 5 minutes
	Preferred  map[string]bool // deployments of the contract's previous offer
}
```

3. Order for `fastest`: not down; then ranked before unranked; lower tier; within tier 0, `Preferred` first; not busy; spread; deployment id. With `Board == nil`, order by spread and add the reason `live ranking unavailable`.
4. In `rank`, add a case for each new strategy. `pinned` uses the same order over the candidates it is given.
5. Change `CreateSession` as in 8.3 and 8.4. The request gains `offer_id` and `fallback`. The response gains `offer_id`, `provider`, `board_snapshot_id` and `change` (`null`, or the trail entry).
6. The board read is a ranking input: if it fails, continue with `Board: nil`. The trail write is not: if it fails, the session fails.

**Tests first:** each line of 8.3; pinned and down, with both fallbacks; auto stays on the present provider in a tie; auto moves when it leaves the best set; each reason code is reached once; second session on the same provider logs nothing; stale snapshot; a contract with no saved choice behaves exactly as before; two sessions at once log one change. Extend SI-41 for the new strategies.

**Done when:** normal checks and `security-reviewer` pass.

### B5-13 Command line and MCP

**Files:** new `internal/butler/market.go`, `internal/butler/{app.go,token.go}`, `internal/mcp/tools.go`, tests.

| Command | Does |
|---|---|
| `butler market board <model>` | Ranked table; `--request-type`, `--sort`, `--watch` |
| `butler market why <offer_id>` | Evidence |
| `butler market changes <model>` | Board trail |
| `butler token route show <contract_id>` | Saved choice |
| `butler token route use <contract_id> <offer_id>` | Pin; `--fallback`, `--note` |
| `butler token route best <contract_id>` | Always use the best |
| `butler token route history <contract_id>` | The contract's trail; `--all` reads every page |

`history` in `--format json` is the audit export: full rows, unchanged. In `md`, columns are time (UTC), who, from, to, why, note. Pass third-party text through `mdCell`.

MCP tools: `market.board`, `market.changes`, `route.get`, `route.history` with `readOnlyTool`; `route.set` with `writeTool`. No tool locks or unlocks.

**Tests first:** each command against a fake API; bad input exits with the usage code before any request; the MCP tool list in the existing tests is updated; SI-24 still passes.

**Done when:** normal checks pass.

### B5-14 Web page

**Files:** new `internal/approval/market.go`, `internal/approval/templates/market_{board,history}.html`, `internal/approval/static/market.{css,js}`, `internal/approval/handler.go`, new `cmd/api/market_console.go`.

Follow the owner console: a narrow `MarketData` interface, `SetMarketData`, and an adapter in `cmd/api`. The page policy is `default-src 'self'`, so no inline styles or scripts.

| Route | Page |
|---|---|
| `GET /market` | Billboard. Query: `contract`, `model`, `request_type`, `sort` |
| `GET /market/rows` | The rows only, for refresh every 30 s |
| `POST /market/choice` | Pin, or always use the best |
| `POST /market/lock` | Lock or unlock |
| `GET /market/history` | The trail of one contract |
| `GET /market/history.json` | The same as a download |

Billboard, from top to bottom:

1. Pickers for contract, model and request type. Region is shown, not picked.
2. The recommended provider, one sentence why, and the button **Use this provider**. If the user is already on it: "You are using the best provider."
3. Switch between **Ranking** and **Graph**.
4. Rows: rank or "Tied", provider, typical answer time with a bar, slow case, success, status, button. Below: "Still measuring" and "Not recommended", each with its reason.
5. Price once above the rows while it is the same for all; per row when it differs.
6. Opening a row shows its reasons, counts, last check time and a link to the evidence.
7. "Updated 20 s ago". If stale: "Live ranking is paused. Last update 14:05." and no recommendation.
8. Graph: model → variants → offers as nested lists with links. Clicking an offer opens the same row and the same button.

Switching: show what changes in price, variant and data rules first. After saving: "New sessions use Lessor B. Answers in progress finish on Lessor A. The first answer may be slower." with **Switch back**. For another variant the button is **Get a quote** and nothing is saved.

History page: newest first; each entry shows time, who ("You", "Your agent <name>", "Automatic"), from → to, the reason, the note if any, and "See the ranking at that moment", which opens the stored snapshot.

Rules: signed-in session required; every POST checks CSRF; the contract must belong to the session user's wallet, else 404; names are HTML-escaped and labelled as the provider's own text; everything works without JavaScript except refresh.

**Tests first:** signed out → 401; another user's contract → 404; missing CSRF → 403; a provider named `<script>` is escaped; pin, switch back and lock each write one trail row with actor `user`; a stale board shows no recommendation. New `tests/security/si45_market_page_test.go` for the first four.

**Done when:** normal checks and `security-reviewer` pass, and you have looked at the page at 1280 px and 390 px wide.

### B5-15 Model check

**Files:** `db/migrations/0035_model_checks.sql` (Appendix B), new `internal/prober/modelcheck.go` with `testdata/modelcheck/v1.json`, `internal/perf/settings.go`.

This catches a clearly wrong or damaged model. It cannot prove which exact weights run, so the page must say "Model check passed", never "Verified model".

1. The test set: 24 questions with one short correct answer, 6 tool-call requests with a JSON schema, 2 long outputs that must count from 1 to 400 in order.
2. Run the same set on a reference deployment that the owner names in the prober config, for each recipe.
3. **Pass** when all hold: correct answers ≥ reference − 3; valid tool calls ≥ reference − 1; both long outputs are complete if the reference's are. If the reference cannot do tool calls, leave that part out.
4. Failed or unfinished requests give `inconclusive`, which changes nothing. After a fail, repeat within 10 minutes; store `fail` only if both fail.
5. Run daily at a random time, plus one extra run on a random day each week.
6. After 7 days of results without an unexplained fail, set `RequireModelCheck: true` with a new settings version. Ask the owner first.

**Tests first:** the pass rule at its limits; one fail then a pass is a pass; inconclusive keeps the last result; the gate is ignored while `RequireModelCheck` is false.

**Done when:** normal checks pass and the owner has approved step 6.

### B5-16 Final checks and documents

1. In `docs/DESIGN.md`, add the billboard, trail and new routes. In `docs/IMPLEMENTATION.md`, add tables to §5, algorithms to §6, SI-43 to SI-45 to §7 and the B5 tasks to §9.
2. In `docs/DB_ROLES.md`, add the two trail tables to the append-only list.
3. New end-to-end test `TestInt_B5SwitchAndAudit` in `tests/e2e`: two fake providers; build a board from stored samples; use the best; take it down; open a session; the trail shows the move, with the right reason, actor and snapshot.
4. Run `make check` once in full.

**Done when:** `make check` passes in CI, and `docs/PROGRESS.md` lists B5-01 to B5-16.

## 10. Mistakes to avoid

- Do not average times. One failure would make the average infinite. Use `Quantile`.
- Do not compare two offers over different rounds. `ComparePair` uses shared rounds only.
- Do not show a rank as final when offers are tied. Show "Tied".
- Do not let a lessor's gateway numbers change a rank. They come from the lessor's own machine.
- Do not write the trail after the commit. A crash would lose the reason.
- Do not build reason text by joining strings. Use `RenderReason`.
- Do not UPDATE `token_sessions.deployment_id`. A switch is a new session.
- Do not call `time.Now()` in scoring code. Pass the time in.
- Do not reset an offer's record when its lessor changes their display name. The id uses the owner id.

## 11. Background

- Research and reasoning: <https://claude.ai/artifact/9J8PWK2xxiJ6TiGF8pxBY7>
- Clickable mockup with made-up numbers: <https://claude.ai/artifact/SVUu3FfTJvNYvuYknM1Sy6>

Both are private to the owner. You do not need them to build.

## Appendix A. Ranking code

In tests with five made-up providers over 100 simulated days, this named a false winner among identical providers on at most 3 days, and found a provider that was 20% faster on at least 95 days. A provider that was 10% faster was named on 50 days and shown as tied on the rest. Ranking 10 offers took about 0.06 s.

### `internal/perf/stats.go`

```go
package perf

import (
	"math"
	"math/rand/v2"
	"sort"
)

// Failed is the time recorded for a failed check: it never finished.
var Failed = math.Inf(1)

// Series is one offer's value per probe round. The key is the round start in
// unix seconds. Lower is better (for writing speed, pass 1/speed).
type Series map[int64]float64

// Pair is the comparison of two offers over the rounds they share.
type Pair struct {
	Rounds int     // shared rounds
	Gap    float64 // median of ln(a/b); negative means a is faster
	Lo, Hi float64 // confidence interval of Gap
}

const bootstrapDraws = 4000

// Quantile is the nearest-rank quantile: the smallest value with at least
// q*n values at or below it. It never averages, so a Failed value is safe.
func Quantile(values []float64, q float64) float64 {
	if len(values) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	i := int(math.Ceil(q*float64(len(s)))) - 1
	return s[min(max(i, 0), len(s)-1)]
}

// FailureLowerBound is the Wilson 95% lower bound of the true failure rate.
func FailureLowerBound(failures, checks int) float64 {
	if checks <= 0 {
		return 0
	}
	const z = 1.959964
	n := float64(checks)
	p := float64(failures) / n
	mid := p + z*z/(2*n)
	half := z * math.Sqrt(p*(1-p)/n+z*z/(4*n*n))
	return max(0, (mid-half)/(1+z*z/n))
}

// ComparePair resamples whole time blocks, so slow hours stay together.
// alpha is the error rate for this one pair (0.05 divided by the number of
// pairs). The same seed and data always give the same answer.
func ComparePair(a, b Series, blockSeconds int64, alpha float64, seed1, seed2 uint64) Pair {
	type point struct {
		diff  float64
		block int
	}
	rounds := make([]int64, 0, len(a))
	for r := range a {
		if _, ok := b[r]; ok {
			rounds = append(rounds, r)
		}
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] < rounds[j] })
	if len(rounds) == 0 {
		return Pair{Lo: math.Inf(-1), Hi: math.Inf(1)}
	}
	blockOf := map[int64]int{}
	points := make([]point, 0, len(rounds))
	for _, r := range rounds {
		key := r / blockSeconds
		if _, ok := blockOf[key]; !ok {
			blockOf[key] = len(blockOf)
		}
		points = append(points, point{logRatio(a[r], b[r]), blockOf[key]})
	}
	sort.SliceStable(points, func(i, j int) bool { return points[i].diff < points[j].diff })

	sizes := make([]int, len(blockOf))
	for _, p := range points {
		sizes[p.block]++
	}
	rng := rand.New(rand.NewPCG(seed1, seed2))
	medians := make([]float64, bootstrapDraws)
	weight := make([]int, len(blockOf))
	for d := range medians {
		clear(weight)
		total := 0
		for range weight {
			k := rng.IntN(len(weight))
			weight[k]++
			total += sizes[k]
		}
		need, seen := (total+1)/2, 0
		for _, p := range points {
			seen += weight[p.block]
			if seen >= need {
				medians[d] = p.diff
				break
			}
		}
	}
	diffs := make([]float64, len(points))
	for i, p := range points {
		diffs[i] = p.diff
	}
	return Pair{
		Rounds: len(points),
		Gap:    Quantile(diffs, 0.5),
		Lo:     Quantile(medians, alpha/2),
		Hi:     Quantile(medians, 1-alpha/2),
	}
}

func logRatio(a, b float64) float64 {
	if a == b { // also both Failed
		return 0
	}
	return math.Log(a / b)
}

// Beats reports whether a is really ahead of b: the gap is at least minGap
// (0.05 means 5%) and the interval excludes zero.
func (p Pair) Beats(minGap float64) bool {
	return p.Hi < 0 && p.Gap <= math.Log(1-minGap)
}

// Reverse is the same comparison seen from b.
func (p Pair) Reverse() Pair {
	return Pair{Rounds: p.Rounds, Gap: -p.Gap, Lo: -p.Hi, Hi: -p.Lo}
}

// Ranks gives each offer 1 + the number of offers that beat it. Offers that
// nobody beats all get rank 1: they are tied for the lead.
func Ranks(series []Series, blockSeconds int64, minGap float64, seed uint64) ([]int, map[[2]int]Pair) {
	n := len(series)
	ranks := make([]int, n)
	for i := range ranks {
		ranks[i] = 1
	}
	pairs := map[[2]int]Pair{}
	if n < 2 {
		return ranks, pairs
	}
	alpha := 0.05 / float64(n*(n-1)/2)
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			p := ComparePair(series[i], series[j], blockSeconds, alpha, seed, uint64(i*n+j))
			pairs[[2]int{i, j}] = p
			if p.Beats(minGap) {
				ranks[j]++
			} else if p.Reverse().Beats(minGap) {
				ranks[i]++
			}
		}
	}
	return ranks, pairs
}
```

### `internal/perf/leader.go`

```go
package perf

import "time"

// LeaderState is what one board remembers between runs.
type LeaderState struct {
	Leader          string    // offer shown as recommended, "" = none
	Challenger      string    // offer trying to take over, "" = none
	ChallengerSince time.Time // when it started to qualify
}

// LeaderReason is the reason code written to board_changes.
type LeaderReason string

const (
	LeaderUnchanged   LeaderReason = ""
	LeaderFirst       LeaderReason = "first_leader"
	LeaderOvertaken   LeaderReason = "overtaken"
	LeaderUnavailable LeaderReason = "leader_unavailable"
	LeaderNone        LeaderReason = "no_ranked_offer"
)

// NextLeader applies the 15-minute hold. best lists the offers that qualify
// for the lead now, in a fixed order. leaderUsable is false when the present
// leader is down, draining, or failed a gate: then the change is immediate.
func NextLeader(s LeaderState, best []string, leaderUsable bool, now time.Time, hold time.Duration) (LeaderState, LeaderReason) {
	if len(best) == 0 {
		if s.Leader == "" || leaderUsable {
			return LeaderState{Leader: s.Leader}, LeaderUnchanged
		}
		return LeaderState{}, LeaderNone
	}
	if s.Leader == "" {
		return LeaderState{Leader: best[0]}, LeaderFirst
	}
	if !leaderUsable {
		return LeaderState{Leader: best[0]}, LeaderUnavailable
	}
	for _, id := range best {
		if id == s.Leader { // still among the best: a tie never replaces it
			return LeaderState{Leader: s.Leader}, LeaderUnchanged
		}
	}
	challenger := best[0]
	for _, id := range best {
		if id == s.Challenger {
			challenger = id
		}
	}
	if challenger != s.Challenger {
		return LeaderState{Leader: s.Leader, Challenger: challenger, ChallengerSince: now}, LeaderUnchanged
	}
	if now.Sub(s.ChallengerSince) < hold {
		return s, LeaderUnchanged
	}
	return LeaderState{Leader: challenger}, LeaderOvertaken
}
```

### `internal/perf/stats_test.go`

```go
package perf

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestFailureLowerBound(t *testing.T) {
	for _, tc := range []struct {
		failures, checks int
		gated            bool
	}{
		{0, 288, false}, {6, 288, false}, {7, 288, true},
		{4, 168, false}, {5, 168, true}, {2, 72, false}, {3, 72, true},
	} {
		if got := FailureLowerBound(tc.failures, tc.checks) > 0.01; got != tc.gated {
			t.Errorf("%d of %d: gated = %v (bound %.4f), want %v", tc.failures, tc.checks, got, FailureLowerBound(tc.failures, tc.checks), tc.gated)
		}
	}
}

// day makes one simulated day: 288 rounds, a shared time-of-day effect, a
// slow drift per provider, and random noise.
func day(rng *rand.Rand, medians []float64) []Series {
	out := make([]Series, len(medians))
	for k, m := range medians {
		out[k] = Series{}
		drift := rng.NormFloat64() * 0.05
		for r := 0; r < 288; r++ {
			if r%12 == 0 && r > 0 {
				drift = 0.6*drift + rng.NormFloat64()*0.04
			}
			shared := 0.15 * math.Sin(float64(r/12)/24*2*math.Pi)
			out[k][int64(r*300)] = m * math.Exp(shared+drift+rng.NormFloat64()*0.25)
		}
	}
	return out
}

func TestTieRule(t *testing.T) {
	const days = 100
	run := func(medians []float64) (single, right int) {
		rng := rand.New(rand.NewPCG(7, 7))
		for d := 0; d < days; d++ {
			ranks, _ := Ranks(day(rng, medians), 3600, 0.05, uint64(d))
			first := 0
			for _, r := range ranks {
				if r == 1 {
					first++
				}
			}
			if first == 1 {
				single++
				if ranks[0] == 1 {
					right++
				}
			}
		}
		return single, right
	}
	if single, _ := run([]float64{10, 10, 10, 10, 10}); single > 3 {
		t.Errorf("identical providers: single winner on %d of %d days, want at most 3", single, days)
	}
	single, right := run([]float64{8, 10, 10, 10, 10})
	if right < 95 || single != right {
		t.Errorf("20%% faster: right %d, single %d of %d days", right, single, days)
	}
	single, right = run([]float64{9, 10, 10, 10, 10})
	t.Logf("10%% faster: single %d right %d", single, right)
}

func TestFailedRoundsAndDeterminism(t *testing.T) {
	a, b := Series{}, Series{}
	for r := int64(0); r < 288; r++ {
		a[r*300], b[r*300] = 8, 10
	}
	for r := int64(0); r < 3; r++ {
		a[r*300], b[r*300] = Failed, Failed
	}
	a[1200] = Failed
	p := ComparePair(a, b, 3600, 0.05, 1, 2)
	if !p.Beats(0.05) || p.Reverse().Beats(0.05) || math.IsNaN(p.Gap) {
		t.Fatalf("pair = %+v", p)
	}
	if q := ComparePair(a, b, 3600, 0.05, 1, 2); q != p {
		t.Fatalf("not deterministic: %+v %+v", p, q)
	}
	if got := ComparePair(Series{}, b, 3600, 0.05, 1, 2); got.Beats(0.05) || got.Reverse().Beats(0.05) {
		t.Fatal("no shared rounds must be a tie")
	}
}

func TestNextLeader(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	hold := 15 * time.Minute
	s, why := NextLeader(LeaderState{}, []string{"a", "b"}, false, t0, hold)
	if s.Leader != "a" || why != LeaderFirst {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"b", "a"}, true, t0, hold); s.Leader != "a" || why != LeaderUnchanged {
		t.Fatal("a tie must not replace the leader", s, why)
	}
	s, why = NextLeader(s, []string{"b"}, true, t0, hold)
	if s.Leader != "a" || s.Challenger != "b" || why != LeaderUnchanged {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"b"}, true, t0.Add(14*time.Minute), hold); s.Leader != "a" || why != LeaderUnchanged {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"b"}, true, t0.Add(15*time.Minute), hold); s.Leader != "b" || why != LeaderOvertaken {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"a"}, false, t0.Add(16*time.Minute), hold); s.Leader != "a" || why != LeaderUnavailable {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, nil, false, t0, hold); s.Leader != "" || why != LeaderNone {
		t.Fatal(s, why)
	}
}

func BenchmarkRanks10(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 1))
	s := day(rng, []float64{10, 10, 10, 10, 10, 10, 10, 10, 10, 10})
	for b.Loop() {
		Ranks(s, 3600, 0.05, 1)
	}
}
```

## Appendix B. Migrations

### `db/migrations/0031_gateway_outcomes.sql`

```sql
-- +goose Up
-- +goose StatementBegin
-- NULL = reported by a gateway that does not send the flag yet.
ALTER TABLE usage_batches ADD COLUMN streaming boolean;

-- Per-minute request outcome counts from a node gateway. Supporting evidence
-- only: never a billing input and never the reason for a rank.
CREATE TABLE gateway_outcomes (
  node_id       text NOT NULL REFERENCES nodes,
  batch_id      text NOT NULL,
  deployment_id text NOT NULL REFERENCES pool_deployments,
  window_start  timestamptz NOT NULL,
  window_end    timestamptz NOT NULL,
  ok_count          int NOT NULL CHECK (ok_count >= 0),
  http_5xx_count    int NOT NULL CHECK (http_5xx_count >= 0),
  timeout_count     int NOT NULL CHECK (timeout_count >= 0),
  broken_count      int NOT NULL CHECK (broken_count >= 0),
  too_busy_count    int NOT NULL CHECK (too_busy_count >= 0),
  received_at   timestamptz NOT NULL,
  PRIMARY KEY (node_id, batch_id),
  CHECK (window_end > window_start)
);
CREATE INDEX gateway_outcomes_deployment_idx ON gateway_outcomes (deployment_id, window_end);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS gateway_outcomes;
ALTER TABLE usage_batches DROP COLUMN IF EXISTS streaming;
-- +goose StatementEnd
```

### `db/migrations/0032_perf_samples.sql`

```sql
-- +goose Up
-- +goose StatementBegin
-- One row per platform check. Rows are never changed; the retention job may
-- delete old ones.
CREATE TABLE perf_samples (
  id            bigserial PRIMARY KEY,
  round_at      timestamptz NOT NULL,          -- shared by every deployment in the round
  request_type  text NOT NULL CHECK (request_type IN ('chat','coding','long_doc')),
  deployment_id text NOT NULL REFERENCES pool_deployments,
  node_id       text NOT NULL REFERENCES nodes,
  offer_id      text NOT NULL,                 -- the owner at the time of the check
  region_id     text NOT NULL REFERENCES regions,
  recipe_id     text NOT NULL,
  model         text NOT NULL,
  outcome       text NOT NULL CHECK (outcome IN (
                  'ok','short_output',
                  'http_5xx','too_busy','timeout','broken_stream','connect_error',
                  'draining','cap_reached','client_error','platform_error')),
  started_at    timestamptz NOT NULL,
  first_token_ms int CHECK (first_token_ms >= 0),
  total_ms      int CHECK (total_ms >= 0),
  tokens_in     int CHECK (tokens_in >= 0),
  tokens_out    int CHECK (tokens_out >= 0),
  output_chars  int CHECK (output_chars >= 0),
  http_status   int,
  prober        text NOT NULL,                 -- which probe identity sent it; never shown
  UNIQUE (round_at, request_type, deployment_id),
  CHECK (outcome <> 'ok' OR (first_token_ms IS NOT NULL AND total_ms IS NOT NULL
                             AND tokens_out IS NOT NULL AND total_ms >= first_token_ms))
);
CREATE INDEX perf_samples_board_idx ON perf_samples (region_id, recipe_id, request_type, round_at);
CREATE INDEX perf_samples_offer_idx ON perf_samples (offer_id, request_type, round_at);

CREATE FUNCTION reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only; % is not allowed', TG_TABLE_NAME, TG_OP;
END;
$$;
CREATE TRIGGER perf_samples_no_update BEFORE UPDATE ON perf_samples
FOR EACH ROW EXECUTE FUNCTION reject_change();

-- Present health of each deployment (one row, overwritten).
CREATE TABLE deployment_health (
  deployment_id text PRIMARY KEY REFERENCES pool_deployments,
  up            boolean NOT NULL,
  misses        int NOT NULL DEFAULT 0 CHECK (misses >= 0),  -- in a row
  hits          int NOT NULL DEFAULT 0 CHECK (hits >= 0),    -- in a row
  changed_at    timestamptz NOT NULL,
  checked_at    timestamptz NOT NULL
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS deployment_health;
DROP TABLE IF EXISTS perf_samples;
DROP FUNCTION IF EXISTS reject_change();
-- +goose StatementEnd
```

### `db/migrations/0033_boards.sql`

```sql
-- +goose Up
-- +goose StatementBegin
-- A board is one region + recipe + request type.
CREATE TABLE board_snapshots (
  id               bigserial PRIMARY KEY,
  region_id        text NOT NULL REFERENCES regions,
  recipe_id        text NOT NULL,
  model            text NOT NULL,
  request_type     text NOT NULL CHECK (request_type IN ('chat','coding','long_doc')),
  computed_at      timestamptz NOT NULL,
  window_start     timestamptz NOT NULL,
  settings_version text NOT NULL,
  seed             bigint NOT NULL,
  leader_offer_id  text,
  body             jsonb NOT NULL              -- perf.Board as JSON
);
CREATE INDEX board_snapshots_latest_idx
  ON board_snapshots (region_id, recipe_id, request_type, id DESC);
CREATE INDEX board_snapshots_age_idx ON board_snapshots (computed_at);
CREATE TRIGGER board_snapshots_no_update BEFORE UPDATE ON board_snapshots
FOR EACH ROW EXECUTE FUNCTION reject_change();

-- What the 15-minute hold remembers (one row per board, overwritten).
CREATE TABLE board_state (
  region_id         text NOT NULL REFERENCES regions,
  recipe_id         text NOT NULL,
  request_type      text NOT NULL,
  leader_offer_id   text,
  challenger_offer_id text,
  challenger_since  timestamptz,
  updated_at        timestamptz NOT NULL,
  PRIMARY KEY (region_id, recipe_id, request_type)
);

-- Audit trail 1: every change on a board, with its reason.
CREATE TABLE board_changes (
  id               bigserial PRIMARY KEY,
  region_id        text NOT NULL REFERENCES regions,
  recipe_id        text NOT NULL,
  model            text NOT NULL,
  request_type     text NOT NULL,
  kind             text NOT NULL CHECK (kind IN (
                     'leader_changed','rank_changed','status_changed',
                     'offer_added','offer_removed','offer_gated','offer_ungated',
                     'settings_changed')),
  offer_id         text,
  from_value       text,
  to_value         text,
  reason_code      text NOT NULL,
  reason_text      text NOT NULL,
  reason_params    jsonb NOT NULL,
  snapshot_before  bigint REFERENCES board_snapshots,
  snapshot_after   bigint NOT NULL REFERENCES board_snapshots,
  created_at       timestamptz NOT NULL
);
CREATE INDEX board_changes_board_idx
  ON board_changes (region_id, recipe_id, request_type, id);
CREATE INDEX board_changes_snapshot_before_idx ON board_changes (snapshot_before);
CREATE INDEX board_changes_snapshot_after_idx ON board_changes (snapshot_after);
CREATE TRIGGER board_changes_no_change BEFORE UPDATE OR DELETE ON board_changes
FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER board_changes_no_truncate BEFORE TRUNCATE ON board_changes
FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
REVOKE UPDATE, DELETE, TRUNCATE ON board_changes FROM lease_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS board_changes;
DROP TABLE IF EXISTS board_state;
DROP TABLE IF EXISTS board_snapshots;
-- +goose StatementEnd
```

### `db/migrations/0034_route_choice.sql`

```sql
-- +goose Up
-- +goose StatementBegin
-- The saved choice for one token contract. No row = today's behaviour.
CREATE TABLE route_preferences (
  contract_id  text PRIMARY KEY REFERENCES contracts,
  mode         text NOT NULL CHECK (mode IN ('auto','pinned')),
  offer_id     text,
  fallback     text NOT NULL DEFAULT 'next_best' CHECK (fallback IN ('next_best','stop')),
  request_type text NOT NULL DEFAULT 'chat' CHECK (request_type IN ('chat','coding','long_doc')),
  owner_locked boolean NOT NULL DEFAULT false,
  version      int NOT NULL DEFAULT 1 CHECK (version >= 1),
  set_by_kind  text NOT NULL CHECK (set_by_kind IN ('user','agent')),
  set_by_id    text NOT NULL,
  updated_at   timestamptz NOT NULL,
  CHECK ((mode = 'pinned') = (offer_id IS NOT NULL))
);

ALTER TABLE token_sessions ADD COLUMN offer_id text;
ALTER TABLE token_sessions ADD COLUMN board_snapshot_id bigint REFERENCES board_snapshots;
CREATE INDEX token_sessions_board_snapshot_idx ON token_sessions (board_snapshot_id)
  WHERE board_snapshot_id IS NOT NULL;
ALTER TABLE token_sessions DROP CONSTRAINT token_sessions_strategy_check;
ALTER TABLE token_sessions ADD CONSTRAINT token_sessions_strategy_check
  CHECK (strategy IN ('cheapest','best_value','strongest','fastest','pinned'));

-- Audit trail 2: every change of provider or of the saved choice for one
-- contract: who, when, from, to, why, and the numbers seen at that moment.
CREATE TABLE route_changes (
  id               bigserial PRIMARY KEY,
  contract_id      text NOT NULL REFERENCES contracts,
  wallet_id        text NOT NULL REFERENCES wallets,
  region_id        text NOT NULL REFERENCES regions,
  kind             text NOT NULL CHECK (kind IN (
                     'preference_changed','lock_changed',
                     'provider_selected','provider_changed','switch_refused')),
  actor_kind       text NOT NULL CHECK (actor_kind IN ('user','agent','system')),
  actor_id         text,
  from_offer_id    text,
  to_offer_id      text,
  before           jsonb,                      -- saved choice before; NULL = none
  after            jsonb,                      -- saved choice after
  reason_code      text NOT NULL,
  reason_text      text NOT NULL,              -- built from server templates only
  reason_params    jsonb NOT NULL,             -- the numbers used in reason_text
  note             text CHECK (char_length(note) <= 300), -- the caller's own words: untrusted
  session_id       text REFERENCES token_sessions,
  board_snapshot_id bigint REFERENCES board_snapshots,
  created_at       timestamptz NOT NULL,
  CHECK (actor_kind = 'system' OR actor_id IS NOT NULL)
);
CREATE INDEX route_changes_contract_idx ON route_changes (contract_id, id);
CREATE INDEX route_changes_snapshot_idx ON route_changes (board_snapshot_id)
  WHERE board_snapshot_id IS NOT NULL;
CREATE TRIGGER route_changes_no_change BEFORE UPDATE OR DELETE ON route_changes
FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER route_changes_no_truncate BEFORE TRUNCATE ON route_changes
FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
REVOKE UPDATE, DELETE, TRUNCATE ON route_changes FROM lease_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS route_changes;
-- The old CHECK does not know the two new strategies.
UPDATE token_sessions SET strategy = 'cheapest' WHERE strategy IN ('fastest','pinned');
ALTER TABLE token_sessions DROP CONSTRAINT token_sessions_strategy_check;
ALTER TABLE token_sessions ADD CONSTRAINT token_sessions_strategy_check
  CHECK (strategy IN ('cheapest','best_value','strongest'));
ALTER TABLE token_sessions DROP COLUMN IF EXISTS board_snapshot_id;
ALTER TABLE token_sessions DROP COLUMN IF EXISTS offer_id;
DROP TABLE IF EXISTS route_preferences;
-- +goose StatementEnd
```

### `db/migrations/0035_model_checks.sql`

```sql
-- +goose Up
-- +goose StatementBegin
CREATE TABLE model_checks (
  id            bigserial PRIMARY KEY,
  deployment_id text NOT NULL REFERENCES pool_deployments,
  offer_id      text NOT NULL,
  recipe_id     text NOT NULL,
  test_version  text NOT NULL,
  result        text NOT NULL CHECK (result IN ('pass','fail','inconclusive')),
  scores        jsonb NOT NULL,
  checked_at    timestamptz NOT NULL
);
CREATE INDEX model_checks_latest_idx ON model_checks (deployment_id, checked_at DESC);
CREATE TRIGGER model_checks_no_change BEFORE UPDATE OR DELETE ON model_checks
FOR EACH ROW EXECUTE FUNCTION reject_change();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS model_checks;
-- +goose StatementEnd
```

## Appendix C. Queries

`ListBoardChanges` and `InsertBoardChange` belong to B5-07. The `route_changes` queries and `GetPreviousSessionOffer` belong to B5-11. sqlc fails on a query whose table does not exist yet.

### `db/queries/perf.sql`

```sql
-- name: InsertPerfSample :execrows
INSERT INTO perf_samples (
  round_at, request_type, deployment_id, node_id, offer_id, region_id, recipe_id, model,
  outcome, started_at, first_token_ms, total_ms, tokens_in, tokens_out, output_chars,
  http_status, prober
) VALUES (
  sqlc.arg(round_at), sqlc.arg(request_type), sqlc.arg(deployment_id), sqlc.arg(node_id),
  sqlc.arg(offer_id), sqlc.arg(region_id), sqlc.arg(recipe_id), sqlc.arg(model),
  sqlc.arg(outcome), sqlc.arg(started_at), sqlc.narg(first_token_ms), sqlc.narg(total_ms),
  sqlc.narg(tokens_in), sqlc.narg(tokens_out), sqlc.narg(output_chars),
  sqlc.narg(http_status), sqlc.arg(prober)
)
ON CONFLICT (round_at, request_type, deployment_id) DO NOTHING;

-- name: ListOfferDeployments :many
-- Every active pool deployment with what the billboard needs to group it.
-- sellable is the same rule as ListRegionPoolDeploymentsForModel.
SELECT pd.id AS deployment_id, pd.node_id, pd.node_class, pd.region_id, pd.recipe_id, pd.model,
       n.owner_id, lp.display_name,
       (n.status <> 'disabled'
        AND NOT EXISTS (SELECT 1 FROM node_retirements r
                        WHERE r.node_id = n.id AND r.status IN ('notice','retiring')
                          AND r.effective_at > sqlc.arg(now)::timestamptz)
        AND (n.owner_id IS NULL OR COALESCE(lp.status = 'active', false)))::boolean AS sellable,
       dh.up, dh.changed_at AS health_changed_at, dh.checked_at AS health_checked_at
FROM pool_deployments pd
JOIN nodes n ON n.id = pd.node_id
LEFT JOIN lessor_profiles lp ON lp.user_id = n.owner_id
LEFT JOIN deployment_health dh ON dh.deployment_id = pd.id
WHERE pd.status = 'active'
ORDER BY pd.region_id, pd.recipe_id, pd.id;

-- name: ListPerfSamplesForBoard :many
SELECT * FROM perf_samples
WHERE region_id = sqlc.arg(region_id)
  AND recipe_id = sqlc.arg(recipe_id)
  AND request_type = sqlc.arg(request_type)
  AND round_at >= sqlc.arg(since)
ORDER BY round_at, deployment_id;

-- name: GetLatestBoardSnapshot :one
SELECT * FROM board_snapshots
WHERE region_id = sqlc.arg(region_id)
  AND recipe_id = sqlc.arg(recipe_id)
  AND request_type = sqlc.arg(request_type)
ORDER BY id DESC
LIMIT 1;

-- name: DeleteOldPerfSamples :execrows
DELETE FROM perf_samples WHERE round_at < sqlc.arg(before);

-- name: DeleteOldBoardSnapshots :execrows
-- A snapshot named by an audit row or a session is evidence: keep it.
DELETE FROM board_snapshots b
WHERE b.computed_at < sqlc.arg(before)
  AND NOT EXISTS (SELECT 1 FROM board_changes c WHERE c.snapshot_before = b.id)
  AND NOT EXISTS (SELECT 1 FROM board_changes c WHERE c.snapshot_after = b.id)
  AND NOT EXISTS (SELECT 1 FROM route_changes r WHERE r.board_snapshot_id = b.id)
  AND NOT EXISTS (SELECT 1 FROM token_sessions s WHERE s.board_snapshot_id = b.id);
```

### `db/queries/routelog.sql`

```sql
-- Audit trail of provider changes (docs/PERFORMANCE-BILLBOARD-BUILD.md).
-- Append-only: this file must never contain an UPDATE or DELETE of
-- route_changes or board_changes.

-- name: InsertRouteChange :one
INSERT INTO route_changes (
  contract_id, wallet_id, region_id, kind, actor_kind, actor_id,
  from_offer_id, to_offer_id, before, after,
  reason_code, reason_text, reason_params, note, session_id, board_snapshot_id, created_at
) VALUES (
  sqlc.arg(contract_id), sqlc.arg(wallet_id), sqlc.arg(region_id), sqlc.arg(kind),
  sqlc.arg(actor_kind), sqlc.narg(actor_id), sqlc.narg(from_offer_id), sqlc.narg(to_offer_id),
  sqlc.narg(before), sqlc.narg(after), sqlc.arg(reason_code), sqlc.arg(reason_text),
  sqlc.arg(reason_params), sqlc.narg(note), sqlc.narg(session_id), sqlc.narg(board_snapshot_id),
  sqlc.arg(created_at)
)
RETURNING id;

-- name: ListRouteChanges :many
-- Newest first. wallet_id is always filtered, so another wallet's contract
-- returns no rows.
SELECT * FROM route_changes
WHERE wallet_id = sqlc.arg(wallet_id)
  AND contract_id = sqlc.arg(contract_id)
  AND (sqlc.arg(before_id)::bigint = 0 OR id < sqlc.arg(before_id)::bigint)
ORDER BY id DESC
LIMIT sqlc.arg(fetch_limit);

-- name: GetPreviousSessionOffer :one
-- Call it inside the session transaction, after LockTokenContractForSession.
SELECT ts.offer_id, ts.deployment_id
FROM token_sessions ts
WHERE ts.contract_id = $1 AND ts.offer_id IS NOT NULL
ORDER BY ts.created_at DESC, ts.id DESC
LIMIT 1;

-- name: InsertBoardChange :one
INSERT INTO board_changes (
  region_id, recipe_id, model, request_type, kind, offer_id, from_value, to_value,
  reason_code, reason_text, reason_params, snapshot_before, snapshot_after, created_at
) VALUES (
  sqlc.arg(region_id), sqlc.arg(recipe_id), sqlc.arg(model), sqlc.arg(request_type),
  sqlc.arg(kind), sqlc.narg(offer_id), sqlc.narg(from_value), sqlc.narg(to_value),
  sqlc.arg(reason_code), sqlc.arg(reason_text), sqlc.arg(reason_params),
  sqlc.narg(snapshot_before), sqlc.arg(snapshot_after), sqlc.arg(created_at)
)
RETURNING id;

-- name: ListBoardChanges :many
SELECT * FROM board_changes
WHERE region_id = sqlc.arg(region_id)
  AND model = sqlc.arg(model)
  AND request_type = sqlc.arg(request_type)
  AND (sqlc.arg(before_id)::bigint = 0 OR id < sqlc.arg(before_id)::bigint)
ORDER BY id DESC
LIMIT sqlc.arg(fetch_limit);
```
