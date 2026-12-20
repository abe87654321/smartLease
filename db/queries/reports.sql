-- Wallet-scoped report read queries (DESIGN.md section 6.1).
-- Every query filters by the principal's wallet_id; reports never read across
-- wallets.

-- name: ListReportLeasesForWallet :many
SELECT l.id,
       l.state,
       l.sla_status,
       l.created_at,
       l.period_start,
       l.period_end,
       COALESCE(c.body, '{}'::jsonb)::text AS contract_body
FROM leases l
LEFT JOIN contracts c ON c.lease_id = l.id
WHERE l.wallet_id = $1
ORDER BY l.id;

-- name: SumWalletChargesByKind :many
SELECT c.kind,
       SUM(c.amount)::text AS amount,
       COUNT(*)::bigint AS charge_count,
       MIN(c.ledger_seq)::bigint AS min_seq,
       MAX(c.ledger_seq)::bigint AS max_seq
FROM charges c
JOIN leases l ON l.id = c.lease_id
WHERE l.wallet_id = $1
  AND c.currency = $2
  AND c.window_start >= $3
  AND c.window_start < $4
GROUP BY c.kind
ORDER BY c.kind;

-- name: SumWalletChargesByLease :many
SELECT c.lease_id,
       c.kind,
       SUM(c.amount)::text AS amount,
       COUNT(*)::bigint AS charge_count,
       MIN(c.ledger_seq)::bigint AS min_seq,
       MAX(c.ledger_seq)::bigint AS max_seq
FROM charges c
JOIN leases l ON l.id = c.lease_id
WHERE l.wallet_id = $1
  AND c.currency = $2
  AND c.window_start >= $3
  AND c.window_start < $4
GROUP BY c.lease_id, c.kind
ORDER BY c.lease_id, c.kind;

-- name: ListWalletCreditsInWindow :many
SELECT c.id,
       c.lease_id,
       c.amount::text AS amount,
       c.currency,
       c.window_start,
       c.window_end,
       c.ledger_seq
FROM charges c
JOIN leases l ON l.id = c.lease_id
WHERE l.wallet_id = $1
  AND c.kind = 'credit'
  AND c.currency = $2
  AND c.window_start >= $3
  AND c.window_start < $4
ORDER BY c.ledger_seq ASC, c.id ASC;

-- Flow contract charge/token reads (B1-08, DESIGN.md §6.1): wallet-scoped
-- through contracts.wallet_id like every other report query; flow rows are
-- keyed by contract_id (no lease id) and never mix currencies (region
-- isolation, hard rule 10).

-- name: SumWalletContractChargesByKind :many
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
GROUP BY c.kind
ORDER BY c.kind;

-- name: SumWalletContractChargesByContract :many
SELECT c.contract_id,
       c.kind,
       COALESCE(ct.body->'workload'->>'model', '')::text AS model,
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
GROUP BY c.contract_id, c.kind, (ct.body->'workload'->>'model')
ORDER BY c.contract_id, c.kind;

-- name: SumWalletContractUsageTokens :many
SELECT ub.contract_id,
       COALESCE(ct.body->'workload'->>'model', '')::text AS model,
       COALESCE(SUM(ub.tokens_in), 0)::bigint AS tokens_in,
       COALESCE(SUM(ub.tokens_out), 0)::bigint AS tokens_out,
       COALESCE(SUM(ub.tokens_cache), 0)::bigint AS tokens_cache,
       COUNT(*)::bigint AS batches,
       COUNT(*) FILTER (WHERE ub.ingested_at IS NULL)::bigint AS pending_batches
FROM usage_batches ub
JOIN contracts ct ON ct.id = ub.contract_id
WHERE ct.wallet_id = $1
  AND ub.window_start >= $2
  AND ub.window_start < $3
GROUP BY ub.contract_id, (ct.body->'workload'->>'model')
ORDER BY ub.contract_id;

-- name: SumWalletUsageTokensForReport :many
SELECT ub.lease_id,
       COALESCE(c.body->'workload'->>'model', '')::text AS model,
       COALESCE(SUM(ub.tokens_in), 0)::bigint AS tokens_in,
       COALESCE(SUM(ub.tokens_out), 0)::bigint AS tokens_out,
       COALESCE(SUM(ub.tokens_cache), 0)::bigint AS tokens_cache,
       COUNT(*)::bigint AS batches,
       COUNT(*) FILTER (WHERE ub.ingested_at IS NULL)::bigint AS pending_batches
FROM usage_batches ub
JOIN leases l ON l.id = ub.lease_id
LEFT JOIN contracts c ON c.lease_id = l.id
WHERE l.wallet_id = $1
  AND ub.window_start >= $2
  AND ub.window_start < $3
GROUP BY ub.lease_id, (c.body->'workload'->>'model')
ORDER BY ub.lease_id;

-- name: SumWalletUsageTokensByLeaseLocalHour :many
SELECT ub.lease_id,
       EXTRACT(HOUR FROM (ub.window_start AT TIME ZONE sqlc.arg(timezone)::text))::int AS local_hour,
       COALESCE(SUM(ub.tokens_in), 0)::bigint AS tokens_in,
       COALESCE(SUM(ub.tokens_out), 0)::bigint AS tokens_out,
       COALESCE(SUM(ub.tokens_cache), 0)::bigint AS tokens_cache
FROM usage_batches ub
JOIN leases l ON l.id = ub.lease_id
WHERE l.wallet_id = sqlc.arg(wallet_id)
  AND ub.window_start >= sqlc.arg(window_from)::timestamptz
  AND ub.window_start < sqlc.arg(window_to)::timestamptz
GROUP BY ub.lease_id, EXTRACT(HOUR FROM (ub.window_start AT TIME ZONE sqlc.arg(timezone)::text))
ORDER BY ub.lease_id, local_hour;

-- name: ListWalletSlaSamplesInWindow :many
SELECT s.lease_id,
       s.at,
       s.source,
       s.up,
       COALESCE(s.rtt_ms, 0)::text AS rtt_ms,
       (s.rtt_ms IS NOT NULL)::boolean AS has_rtt
FROM sla_samples s
JOIN leases l ON l.id = s.lease_id
WHERE l.wallet_id = $1
  AND s.at >= $2
  AND s.at < $3
ORDER BY s.lease_id, s.at, s.source;

-- name: ListWalletDuplicateChargeGroups :many
SELECT c.lease_id,
       c.kind,
       c.amount::text AS amount,
       c.currency,
       c.window_start,
       COUNT(*)::bigint AS charge_count,
       MIN(c.ledger_seq)::bigint AS min_seq,
       MAX(c.ledger_seq)::bigint AS max_seq
FROM charges c
JOIN leases l ON l.id = c.lease_id
WHERE l.wallet_id = $1
  AND c.window_start >= $2
  AND c.window_start < $3
GROUP BY c.lease_id, c.kind, c.amount, c.currency, c.window_start
HAVING COUNT(*) > 1
ORDER BY c.lease_id, c.kind, c.window_start;

-- name: ListWalletFailedConfirmationsInWindow :many
SELECT c.id,
       c.agent_id,
       c.kind,
       c.status,
       c.created_at,
       c.deadline
FROM confirmations c
JOIN agents a ON a.id = c.agent_id
WHERE a.wallet_id = $1
  AND c.status IN ('denied', 'expired')
  AND c.created_at >= $2
  AND c.created_at < $3
ORDER BY c.created_at, c.id;

-- name: ListWalletEndpointKeysForReport :many
SELECT ek.id,
       ek.lease_id,
       ek.last4,
       ek.created_at,
       ek.expires_at,
       ek.revoked_at
FROM endpoint_keys ek
JOIN leases l ON l.id = ek.lease_id
WHERE l.wallet_id = $1
ORDER BY ek.lease_id, ek.created_at, ek.id;
