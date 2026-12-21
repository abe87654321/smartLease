-- Comparison report reads (B4-03, DESIGN.md §6.1, IMPLEMENTATION.md §6.19).
--
-- Wallet figures are wallet-scoped like every report read (hard rule 10 —
-- reports never read across wallets); the baseline and offerings reads are
-- region-scoped reference/catalog data. market_price_refs is REFERENCE DATA
-- ONLY: this is the ONLY file that reads it, and no billing query or billing
-- code path ever does (the money invariant — billing reads the signed
-- contract's pinned prices).

-- name: SumWalletModelLeaseCharges :many
-- The C-3 cost basis for one model over a window: the wallet's LEASE charges
-- joined through the lease's contract body workload model. Kinds follow the
-- C-3 formula (rental_hour + usage - credit; refunds are excluded by the
-- formula, present here only because the kind is stored).
SELECT c.kind,
       SUM(c.amount)::text AS amount,
       COUNT(*)::bigint AS charge_count,
       MIN(c.ledger_seq)::bigint AS min_seq,
       MAX(c.ledger_seq)::bigint AS max_seq
FROM charges c
JOIN leases l ON l.id = c.lease_id
JOIN contracts ct ON ct.lease_id = l.id
WHERE l.wallet_id = $1
  AND c.currency = $2
  AND c.window_start >= $3
  AND c.window_start < $4
  AND COALESCE(ct.body->'workload'->>'model', '') = sqlc.arg(model)::text
GROUP BY c.kind
ORDER BY c.kind;

-- name: SumWalletModelContractCharges :many
-- The contract-owned half of the C-3 basis for one model over a window
-- (flow usage charges and plan overflow usage; wallet-scoped through
-- contracts.wallet_id exactly like the other contract report reads).
SELECT c.kind,
       SUM(c.amount)::text AS amount,
       COUNT(*)::bigint AS charge_count,
       MIN(c.ledger_seq)::bigint AS min_seq,
       MAX(c.ledger_seq)::bigint AS max_seq
FROM charges c
JOIN contracts ct ON ct.id = c.contract_id
WHERE ct.wallet_id = $1
  AND c.currency = $2
  AND c.window_start >= $3
  AND c.window_start < $4
  AND COALESCE(ct.body->'workload'->>'model', '') = sqlc.arg(model)::text
GROUP BY c.kind
ORDER BY c.kind;

-- name: SumWalletModelUsageTokens :one
-- The C-3 denominator for one model over a window: the wallet's output
-- tokens, lease batches + flow/plan contract batches, model-joined exactly
-- like the charge queries above.
SELECT COALESCE(SUM(lease.tokens_out), 0)::bigint AS lease_tokens_out,
       COALESCE(SUM(contract.tokens_out), 0)::bigint AS contract_tokens_out
FROM (SELECT COALESCE(SUM(ub.tokens_out), 0)::bigint AS tokens_out
      FROM usage_batches ub
      JOIN leases l ON l.id = ub.lease_id
      JOIN contracts c ON c.lease_id = l.id
      WHERE l.wallet_id = $1
        AND ub.window_start >= $2
        AND ub.window_start < $3
        AND COALESCE(c.body->'workload'->>'model', '') = sqlc.arg(model)::text) lease
CROSS JOIN (SELECT COALESCE(SUM(ub.tokens_out), 0)::bigint AS tokens_out
      FROM usage_batches ub
      JOIN contracts ct ON ct.id = ub.contract_id
      WHERE ct.wallet_id = $1
        AND ub.window_start >= $2
        AND ub.window_start < $3
        AND COALESCE(ct.body->'workload'->>'model', '') = sqlc.arg(model)::text) contract;

-- name: ListWalletActiveModelContracts :many
-- The wallet's ACTIVE token contracts for one model (the effective-price
-- source): signed flow contracts, and plans whose quota row is still
-- serviceable (not refunded, valid_until > now — the B2-04 predicate).
-- Draft/unsigned contracts never count.
SELECT ct.id, ct.kind, ct.body
FROM contracts ct
WHERE ct.wallet_id = $1
  AND ct.kind IN ('flow','plan')
  AND ct.lessee_sig IS NOT NULL
  AND ct.lessor_sig IS NOT NULL
  AND COALESCE(ct.body->'workload'->>'model', '') = sqlc.arg(model)::text
  AND (ct.kind = 'flow'
       OR EXISTS (SELECT 1 FROM plan_quotas pq
                  WHERE pq.contract_id = ct.id
                    AND pq.refunded_at IS NULL
                    AND pq.valid_until > sqlc.arg(now)::timestamptz))
ORDER BY ct.id;

-- name: GetNewestMarketPriceRef :one
-- The NEWEST (highest version) market-data entry for one region + model
-- (the (version, region_id, model) UNIQUE makes the order deterministic).
-- The freshness gate (as_of within MARKET_DATA_MAX_AGE_DAYS) is applied by
-- the caller, which is why the newest entry is returned even when stale: a
-- stale newest entry is OMITTED from the report with a note citing it —
-- never replaced by an older fresh version (no silent mix of vintages,
-- IMPLEMENTATION.md §6.19).
SELECT id, version, source, as_of, model,
       price_in_1k::text AS price_in_1k,
       price_out_1k::text AS price_out_1k
FROM market_price_refs
WHERE region_id = $1
  AND model = $2
ORDER BY version DESC
LIMIT 1;

-- name: ListRegionPoolDeploymentsForModel :many
-- The region's ACTIVE pool deployments for one model that the strategy
-- router can actually route to (read-time catalog data, region-isolated):
-- the SAME eligibility the router's admission requires (B4-04 fix — the
-- offerings must never list a deployment the router would reject):
--   * node not disabled (the §6.15 step-1 node-status gate);
--   * NOT retiring — the B3-07 predicate (a notice/retiring row with
--     effective_at after the report clock; a retirement already in effect
--     has the node/disabled deployment excluded by the status filters);
--   * lessor-active — an owned node is sellable only while its owner's
--     lessor profile exists and is 'active' (the B4-03 router admission
--     gate; suspended/pending/rejected/MISSING owners are excluded, fail
--     closed), platform nodes (owner_id NULL) are always eligible.
-- owner_id NULL = platform node; the builder marks lessor-owned lines with
-- the owner's public profile (untrusted display name, hard rule 7).
SELECT pd.id, pd.node_class, pd.recipe_id,
       n.owner_id, n.trust
FROM pool_deployments pd
JOIN nodes n ON n.id = pd.node_id
WHERE pd.region_id = $1
  AND pd.model = $2
  AND pd.status = 'active'
  AND n.status <> 'disabled'
  AND NOT EXISTS (
      SELECT 1 FROM node_retirements r
      WHERE r.node_id = n.id
        AND r.status IN ('notice','retiring')
        AND r.effective_at > sqlc.arg(now)::timestamptz)
  AND (n.owner_id IS NULL
       OR EXISTS (SELECT 1 FROM lessor_profiles lp
                  WHERE lp.user_id = n.owner_id
                    AND lp.status = 'active'))
ORDER BY pd.id;

-- name: ListLessorPublicProfiles :many
-- The public profile fields for offering lines — ACTIVE profiles only (the
-- same lessor-active predicate as ListRegionPoolDeploymentsForModel and the
-- router's admission gate: a suspended/pending/rejected owner's name never
-- appears on a sellable offering line). hard rule 7: display_name is
-- third-party text — the builder marks it untrusted: true; reputation_score
-- / uptime_pct are objective, server-computed (B3-06). Owners without an
-- active profile row simply have no row (the builder keeps the owner id,
-- omits the name). Exact decimal strings (never float — hard rule 1).
SELECT user_id, display_name, status,
       reputation_score::text AS reputation_score,
       uptime_pct::text AS uptime_pct
FROM lessor_profiles
WHERE user_id = ANY(sqlc.arg(ids)::text[])
  AND status = 'active'
ORDER BY user_id;
