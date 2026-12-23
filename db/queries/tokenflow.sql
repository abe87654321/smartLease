-- Flow token contract queries (IMPLEMENTATION.md §6.11). Flow/plan contracts
-- own wallet/agent/region directly and carry no lease (migration 0022);
-- lease contracts keep the lease.sql queries (kind fixed to 'lease').

-- name: InsertFlowContract :exec
-- B1 inserts flow contracts only; the kind literal stays explicit so the
-- 0022 owner invariants (kind <-> lease_id XOR) are enforced by the schema.
-- Every parameter is a named arg (no mixed positional $n) so the column
-- binding reads unambiguously.
INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
VALUES (sqlc.arg(id), NULL, 'flow', sqlc.arg(wallet_id), sqlc.arg(agent_id), sqlc.arg(region_id), sqlc.arg(body)::text::jsonb, sqlc.arg(body_hash));

-- name: InsertPlanContract :exec
-- B2-04: kind-plan token contracts (prepaid quota). Same owner invariants as
-- the flow insert: the kind literal is explicit and lease_id is NULL, so the
-- 0022 XOR CHECK keeps plan rows invisible to lease queries and vice versa.
INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
VALUES (sqlc.arg(id), NULL, 'plan', sqlc.arg(wallet_id), sqlc.arg(agent_id), sqlc.arg(region_id), sqlc.arg(body)::text::jsonb, sqlc.arg(body_hash));

-- name: GetTokenContract :one
SELECT id, kind, lease_id, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE id = $1 AND kind IN ('flow','plan');

-- name: GetTokenContractForUpdate :one
SELECT id, kind, lease_id, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE id = $1 AND kind IN ('flow','plan')
FOR UPDATE;

-- name: UpdateTokenContractSigned :execrows
-- Token contracts have no lease row to transition: signing is detected from
-- the signature columns, and the guard keeps re-signing fail-closed.
UPDATE contracts
SET lessee_sig = $2, lessor_sig = $3, ledger_seq = $4
WHERE id = $1
  AND kind IN ('flow','plan')
  AND lessee_sig IS NULL AND lessor_sig IS NULL AND ledger_seq IS NULL;

-- name: LockTokenContractForSession :one
-- Session resolution (B1-07 fix): re-verify the token contract under a row
-- lock INSIDE the session transaction. The pre-transaction pool key lookup
-- is an unlocked snapshot; revocation and rotation commit their state
-- changes to rows this transaction must see under lock, or a live session
-- could be created for an already-revoked key (DESIGN.md §3.5: no new
-- sessions resolve once the key is revoked/expired). The lock order matches
-- the revocation path (contracts row before endpoint_keys row; revocation
-- additionally takes the agents row in between, which this path never
-- touches), so concurrent CreateSession and RevokePoolKey transactions
-- cannot form a lock-wait cycle.
SELECT id, kind, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE id = $1 AND kind IN ('flow','plan')
FOR UPDATE;

-- name: LockPoolKeyForSession :one
-- The pool key row under lock: pool scope, bound to the contract, not
-- revoked, not expired — the same predicates as the unlocked lookup, taken
-- under the row lock so a concurrent RevokePoolKey (or rotation expiry)
-- cannot commit between the lookup and the session insert. Any mismatch is
-- a no-row: generic failure, no existence oracle. The selected columns are
-- re-asserted in Go so a future edit cannot silently drop a predicate.
SELECT id, contract_id, scope_kind, revoked_at, expires_at
FROM endpoint_keys
WHERE id = $1
  AND scope_kind IN ('flow','plan')
  AND contract_id = $2
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > $3::timestamptz)
FOR UPDATE;

-- name: GetTokenSessionByContractAndID :one
-- B1-08 ingest validation: a usage batch's session_id must resolve to a
-- token_sessions row of its contract. Expired and revoked sessions are
-- accepted at billing time (DECISIONS B1-06(5)): the usage was metered while
-- the key was valid, so it is legitimate consumption.
SELECT id, contract_id, pool_key_id, deployment_id, region_id, created_at, expires_at, revoked_at
FROM token_sessions
WHERE contract_id = $1
  AND id = $2;

-- name: InsertTokenSession :exec
-- Session resolution (B1-07): the row stores the SHA-256 hash of the
-- `qls_` session key plus last4 only (session_key_hash UNIQUE, 0022). The
-- plaintext key exists in exactly one API response; this column set has no
-- field that could hold it. B4-02: the row also records HOW it was routed —
-- the strategy and the exact-decimal top-3 score snapshot / server-built
-- reasons from the strategy router (migration 0029, JSONB; no key material,
-- hard rule 6).
INSERT INTO token_sessions (
    id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at,
    strategy, score_components, reasons, offer_id, board_snapshot_id
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
    sqlc.narg(offer_id), sqlc.narg(board_snapshot_id)
);

-- name: GetRoutePreference :one
-- B5-11: the saved route choice for one token contract (no row = default
-- behaviour; the service maps ErrNoRows to mode "default").
SELECT contract_id, mode, offer_id, fallback, request_type, owner_locked,
       version, set_by_kind, set_by_id, updated_at
FROM route_preferences
WHERE contract_id = $1;

-- name: InsertRoutePreference :one
-- B5-11: first saved choice for a contract. version starts at 1; owner_locked
-- is always false here (only the owner web page can lock, B5-14).
INSERT INTO route_preferences (
    contract_id, mode, offer_id, fallback, request_type, owner_locked,
    version, set_by_kind, set_by_id, updated_at
) VALUES (
    sqlc.arg(contract_id), sqlc.arg(mode), sqlc.narg(offer_id), sqlc.arg(fallback),
    sqlc.arg(request_type), false, 1, sqlc.arg(set_by_kind), sqlc.arg(set_by_id),
    sqlc.arg(updated_at)
)
RETURNING contract_id, mode, offer_id, fallback, request_type, owner_locked,
          version, set_by_kind, set_by_id, updated_at;

-- name: UpdateRoutePreference :one
-- B5-11: optimistic guarded update (expected_version). owner_locked is never
-- changed here (agents cannot lock or unlock); zero rows = version conflict.
UPDATE route_preferences
SET mode = sqlc.arg(mode),
    offer_id = sqlc.narg(offer_id),
    fallback = sqlc.arg(fallback),
    request_type = sqlc.arg(request_type),
    version = version + 1,
    set_by_kind = sqlc.arg(set_by_kind),
    set_by_id = sqlc.arg(set_by_id),
    updated_at = sqlc.arg(updated_at)
WHERE contract_id = sqlc.arg(contract_id)
  AND version = sqlc.arg(expected_version)
RETURNING contract_id, mode, offer_id, fallback, request_type, owner_locked,
          version, set_by_kind, set_by_id, updated_at;

-- name: InsertPlanQuotas :exec
-- B2-04 purchase at Sign: one plan_quotas row per signed plan contract,
-- written in the sign transaction with the wallet debit, the plan_purchase
-- charge and the ledger append (IMPLEMENTATION.md §6.13). totals start equal
-- to remaining (nothing drawn down); valid_until = sign time + valid_days;
-- the guarantee fields come from the signed throughput_guarantee term.
-- throttled starts false (hard_stop exhaustion is B2-05) and refunded_*
-- stay NULL until the plan.expire worker settles the plan (B2-06).
-- price and the guarantee floors are exact decimal strings (SI-1: money is
-- never a float) cast to the numeric columns.
INSERT INTO plan_quotas (
    contract_id, tokens_in_total, tokens_out_total, tokens_cache_total,
    tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining,
    valid_until, max_concurrency, max_context, overflow_policy, price, currency,
    purchased_at, guarantee_window_minutes, guarantee_min_decode_tok_s, guarantee_max_ttft_ms
) VALUES (
    sqlc.arg(contract_id), sqlc.arg(tokens_in_total), sqlc.arg(tokens_out_total), sqlc.arg(tokens_cache_total),
    sqlc.arg(tokens_in_remaining), sqlc.arg(tokens_out_remaining), sqlc.arg(tokens_cache_remaining),
    sqlc.arg(valid_until), sqlc.arg(max_concurrency), sqlc.arg(max_context), sqlc.arg(overflow_policy),
    sqlc.arg(price)::text::numeric, sqlc.arg(currency), sqlc.arg(purchased_at),
    sqlc.arg(guarantee_window_minutes), sqlc.arg(guarantee_min_decode_tok_s)::text::numeric, sqlc.arg(guarantee_max_ttft_ms)::text::numeric
);

-- name: GetPlanQuotas :one
-- Plan state read for GET /v1/token-contracts/{id} (B2-04): the signed plan's
-- quota counters, lifetime and guarantee fields. No row is a data-integrity
-- failure for a SIGNED plan (the sign tx creates the row atomically); the
-- caller treats it as such. Money/decimal columns come back as exact decimal
-- text (SI-1: no float conversions). The nullable ones (no refund yet, no
-- throughput guarantee) come back as empty text, which planStateFromRow reads as
-- "absent": a bare ::text cast yields NULL and fails the row scan.
SELECT contract_id, tokens_in_total, tokens_out_total, tokens_cache_total,
       tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining,
       valid_until, max_concurrency, max_context, overflow_policy, price::text AS price, currency,
       purchased_at, throttled, refunded_at, COALESCE(refund_amount::text, '')::text AS refund_amount,
       guarantee_window_minutes, COALESCE(guarantee_min_decode_tok_s::text, '')::text AS guarantee_min_decode_tok_s,
       COALESCE(guarantee_max_ttft_ms::text, '')::text AS guarantee_max_ttft_ms
FROM plan_quotas
WHERE contract_id = $1;

-- name: GetPlanQuotasForUpdate :one
-- Session admission for plan contracts (B2-04, IMPLEMENTATION.md §6.13): the
-- plan_quotas row is locked FOR UPDATE between the contracts row lock and the
-- endpoint_keys row lock (lock order contracts -> plan_quotas ->
-- endpoint_keys -> token_sessions) so concurrent session admissions of the
-- same plan serialize on this row. Decimal columns come back as exact text,
-- nullable ones as empty text when unset (same rule as GetPlanQuotas).
SELECT contract_id, tokens_in_total, tokens_out_total, tokens_cache_total,
       tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining,
       valid_until, max_concurrency, max_context, overflow_policy, price::text AS price, currency,
       purchased_at, throttled, refunded_at, COALESCE(refund_amount::text, '')::text AS refund_amount,
       guarantee_window_minutes, COALESCE(guarantee_min_decode_tok_s::text, '')::text AS guarantee_min_decode_tok_s,
       COALESCE(guarantee_max_ttft_ms::text, '')::text AS guarantee_max_ttft_ms
FROM plan_quotas
WHERE contract_id = $1
FOR UPDATE;

-- name: UpdatePlanQuotasDrawdown :execrows
-- B2-05 quota drawdown (IMPLEMENTATION.md §6.14): each bucket is decremented
-- by its consumed amount, guarded so a remaining can never go negative —
-- the 0023 CHECK (remaining >= 0) is the backstop, the guard makes a stale
-- caller row fail closed with 0 rows instead of violating it. The caller
-- holds the plan_quotas FOR UPDATE row lock (ingest lock order contract ->
-- plan_quotas -> wallet -> agent), so a non-1 result under the lock is
-- data drift: the ingest rolls back and the batch stays pending.
-- B2-06 fix: the drawdown is additionally guarded by refunded_at IS NULL —
-- the DB-level backstop that a settled (refunded) plan can never be drawn
-- down again. The caller returns early under the same row lock when
-- refunded_at is set (the batch is absorbed as prepaid tail usage), so this
-- guard only fires on a race or drift: a post-refund drawdown would either
-- count the refunded tokens again (hard_stop free tokens) or charge
-- overflow within the refunded quota (flow under-charge / over-refund).
UPDATE plan_quotas
SET tokens_in_remaining = tokens_in_remaining - sqlc.arg(tokens_in),
    tokens_out_remaining = tokens_out_remaining - sqlc.arg(tokens_out),
    tokens_cache_remaining = tokens_cache_remaining - sqlc.arg(tokens_cache)
WHERE contract_id = sqlc.arg(contract_id)
  AND refunded_at IS NULL
  AND tokens_in_remaining >= sqlc.arg(tokens_in)
  AND tokens_out_remaining >= sqlc.arg(tokens_out)
  AND tokens_cache_remaining >= sqlc.arg(tokens_cache);

-- name: SetPlanQuotasThrottled :execrows
-- B2-05 hard-stop exhaustion: the guarded flip (NOT throttled) is the
-- first-exhaustion detector — rows == 1 only for the ingest that first
-- exhausts the plan (no top-up in B2, so at most once per plan lifetime;
-- the expiry settlement, B2-06, resets the flag as part of settling).
UPDATE plan_quotas
SET throttled = true
WHERE contract_id = $1
  AND NOT throttled;

-- name: CountActiveTokenSessionsForContract :one
-- Plan max_concurrency (B2-04): the count of the contract's non-revoked,
-- unexpired token sessions, read under the plan_quotas row lock held by the
-- caller. At/over the signed max_concurrency the new session is rejected
-- with NO_CAPACITY (DESIGN.md §4.1).
SELECT count(*)::bigint AS count
FROM token_sessions
WHERE contract_id = $1
  AND revoked_at IS NULL
  AND expires_at > $2::timestamptz;

-- name: ListExpiredUnsettledPlans :many
-- B2-06 expiry scan (IMPLEMENTATION.md §6.14): every plan past its
-- valid_until that has not been settled yet. A plain SELECT with NO row
-- locks: the scan must never hold a lock into a settlement transaction
-- (B2-04 lock-order note) — each settlement re-checks the predicate under
-- its own row locks and claims the plan with the guarded SettlePlanQuotas
-- write. Ordered by valid_until for deterministic processing.
SELECT contract_id
FROM plan_quotas
WHERE valid_until <= $1
  AND refunded_at IS NULL
ORDER BY valid_until, contract_id;

-- name: ListGuaranteeCandidatePlans :many
-- B2-07 guarantee scan (IMPLEMENTATION.md §6.14): every active signed plan
-- that carries a throughput guarantee (both floors set). A plain SELECT
-- with NO row locks: the scan never holds a lock into the per-window credit
-- transaction (B2-04 lock-order note) — each credit re-checks the predicate
-- under its own row locks and re-derives its metrics under the lock.
-- Decimal floors come back as exact text (SI-1: no float conversions).
-- Ordered by contract_id for deterministic processing.
SELECT contract_id, purchased_at, valid_until, guarantee_window_minutes,
       guarantee_min_decode_tok_s::text AS guarantee_min_decode_tok_s,
       guarantee_max_ttft_ms::text AS guarantee_max_ttft_ms
FROM plan_quotas
WHERE valid_until > $1
  AND refunded_at IS NULL
  AND guarantee_min_decode_tok_s IS NOT NULL
  AND guarantee_max_ttft_ms IS NOT NULL
ORDER BY contract_id;

-- name: GetGuaranteeWindowSamples :many
-- B2-07: the contract's metered rows that can fall inside the evaluation
-- range (window_end > $2 AND window_start <= $3): the one row per batch the
-- worker aggregates per completed aligned window. Only INGESTED rows
-- (ingested_at IS NOT NULL) count — a window's observed metrics are computed
-- over settled usage, so an uncredited rerun of the same window is stable
-- and a stuck pending batch (failed ingest) can neither create nor suppress
-- a credit (DECISIONS B2-07). A row that does not fit FULLY inside one
-- aligned window (it straddles two) is excluded by the caller — a batch is
-- never counted in two windows. duration_ms is COALESCEd to 0 for rows the
-- gateway did not measure (0023 nullable), ttft_ms comes back as exact
-- decimal text (SI-1); both are empty-string/0 when absent.
SELECT window_start, window_end,
       tokens_out::bigint AS tokens_out,
       COALESCE(duration_ms, 0)::bigint AS duration_ms,
       COALESCE(ttft_ms, 0)::text AS ttft_ms
FROM usage_batches
WHERE contract_id = $1
  AND ingested_at IS NOT NULL
  AND window_end > $2
  AND window_start <= $3
ORDER BY window_start, window_end;

-- name: InsertPlanGuaranteeCredit :execrows
-- B2-07 one-shot credit claim (IMPLEMENTATION.md §6.14): the PK
-- (contract_id, window_start, window_end) makes each window creditable at
-- most once — ON CONFLICT DO NOTHING is the idempotency and concurrency
-- detector: under the caller's contract-row lock, rows == 1 only for the
-- worker that credits the window first; a rerun or a racing worker gets 0
-- rows and fails closed with no money movement (ErrPlanGuaranteeCredited is
-- the caller's idempotent skip). observed_* and tier_percent are the
-- measured window metrics (NULL when a metric had no samples); credit_amount
-- is an exact decimal string (SI-1: money is never a float) and may be zero
-- (a breach tier that rounds to zero still writes the audit row —
-- DECISIONS B2-07).
INSERT INTO plan_guarantee_credits (
    contract_id, window_start, window_end,
    observed_decode_tok_s, observed_ttft_ms, tokens_out, tier_percent,
    credit_amount, currency, ledger_seq, created_at
) VALUES (
    sqlc.arg(contract_id), sqlc.arg(window_start), sqlc.arg(window_end),
    sqlc.narg(observed_decode_tok_s)::text::numeric,
    sqlc.narg(observed_ttft_ms)::text::numeric,
    sqlc.arg(tokens_out), sqlc.arg(tier_percent)::text::numeric,
    sqlc.arg(credit_amount)::text::numeric, sqlc.arg(currency), sqlc.arg(ledger_seq), sqlc.arg(created_at)
)
ON CONFLICT (contract_id, window_start, window_end) DO NOTHING;

-- name: SettlePlanQuotas :execrows
-- B2-06 one-shot settlement claim (IMPLEMENTATION.md §6.14): the guarded
-- update (refunded_at IS NULL) is the idempotency and concurrency detector
-- — under the caller's plan_quotas row lock, rows == 1 only for the worker
-- that settles first; a rerun or a racing worker gets 0 rows and fails
-- closed (ErrPlanAlreadySettled) with no money movement. The caller holds
-- the contract-first lock prefix (DECISIONS B2-05). refund_amount is an
-- exact decimal string cast to numeric (SI-1: money is never a float), and
-- the hard-stop throttle flag resets as part of settling (B2-05 leaves it
-- set; the plan's lifetime is over).
UPDATE plan_quotas
SET refunded_at = sqlc.arg(settled_at),
    refund_amount = sqlc.arg(refund_amount)::text::numeric,
    throttled = false
WHERE contract_id = sqlc.arg(contract_id)
  AND refunded_at IS NULL;

-- name: ListWalletSignedTokenContracts :many
-- C4-01/B5-14: the signed active flow and plan contracts of one wallet (all
-- models), with the workload fields the web billboard picker needs.
SELECT ct.id, ct.wallet_id, ct.region_id, w.currency, ct.kind,
       COALESCE(ct.body->'workload'->>'model', '')::text AS model,
       COALESCE(ct.body->'workload'->>'recipe_id', '')::text AS recipe_id,
       COALESCE(ct.body->'workload'->>'quant', '')::text AS quant
FROM contracts ct
JOIN wallets w ON w.id = ct.wallet_id
WHERE ct.wallet_id = sqlc.arg(wallet_id)
  AND ct.kind IN ('flow','plan')
  AND ct.lessee_sig IS NOT NULL
  AND ct.lessor_sig IS NOT NULL
  AND (ct.kind = 'flow'
       OR EXISTS (SELECT 1 FROM plan_quotas pq
                  WHERE pq.contract_id = ct.id
                    AND pq.refunded_at IS NULL
                    AND pq.valid_until > sqlc.arg(now)::timestamptz))
ORDER BY ct.id;

-- name: GetOwnerTokenContract :one
-- B5-14/C4-01: owner-scoped token contract load. The join checks the
-- contract's wallet belongs to the session user; another user's contract is
-- indistinguishable from an unknown one (no-oracle 404).
SELECT ct.id, ct.kind, ct.lease_id, ct.wallet_id, ct.agent_id, ct.region_id,
       ct.body, ct.body_hash, ct.lessee_sig, ct.lessor_sig, ct.ledger_seq
FROM contracts ct
JOIN wallets w ON w.id = ct.wallet_id
WHERE ct.id = $1 AND w.user_id = $2 AND ct.kind IN ('flow','plan');

-- name: GetOwnerTokenContractForUpdate :one
-- B5-14/C4-01: row lock on the contract (the first lock in the preference
-- write order) with owner check in the same statement.
SELECT ct.id, ct.kind, ct.lease_id, ct.wallet_id, ct.agent_id, ct.region_id,
       ct.body, ct.body_hash, ct.lessee_sig, ct.lessor_sig, ct.ledger_seq
FROM contracts ct
JOIN wallets w ON w.id = ct.wallet_id
WHERE ct.id = $1 AND w.user_id = $2 AND ct.kind IN ('flow','plan')
FOR UPDATE OF ct;

-- name: UpdateRoutePreferenceLock :one
-- B5-14/C4-01: only the owner web page can lock or unlock a saved choice.
-- Updates owner_locked, bumps the optimistic version and records the owner
-- as set_by; zero rows = version conflict.
UPDATE route_preferences
SET owner_locked = sqlc.arg(owner_locked),
    version = version + 1,
    set_by_kind = sqlc.arg(set_by_kind),
    set_by_id = sqlc.arg(set_by_id),
    updated_at = sqlc.arg(updated_at)
WHERE contract_id = sqlc.arg(contract_id)
  AND version = sqlc.arg(expected_version)
RETURNING contract_id, mode, offer_id, fallback, request_type, owner_locked,
          version, set_by_kind, set_by_id, updated_at;
