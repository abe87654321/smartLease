-- Usage metering ingest, charging and usage-cap queries.

-- name: InsertUsageBatch :execrows
-- Exactly-one owner (0022 CHECK): lease batches carry lease_id with NULL
-- contract_id/session_id; pool (contract) batches carry contract_id (+
-- session_id) with NULL lease_id.
-- B2-07: duration_ms (bigint) and ttft_ms (numeric) are the
-- gateway-measured throughput-guarantee samples (0023). They are nullable —
-- lease/flow batches from gateways that do not measure them (or requests
-- without a content event) store NULL — and the caller validates non-
-- negative, plausible bounds (Validate) before this insert, so the 0023
-- CHECKs cannot fire here.
INSERT INTO usage_batches (
    node_id, batch_id, lease_id, contract_id, session_id, tokens_in, tokens_out, tokens_cache,
    window_start, window_end, duration_ms, ttft_ms, streaming
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
    sqlc.narg(duration_ms), sqlc.narg(ttft_ms)::text::numeric, sqlc.narg(streaming)
)
ON CONFLICT (node_id, batch_id) DO NOTHING;

-- name: InsertGatewayOutcome :execrows
-- B5-03: per-minute request outcome counts from a node gateway. Not billing
-- evidence: ON CONFLICT DO NOTHING makes a gateway retry with the same
-- batch_id idempotent (one row per node + batch_id).
INSERT INTO gateway_outcomes (
    node_id, batch_id, deployment_id, window_start, window_end,
    ok_count, http_5xx_count, timeout_count, broken_count, too_busy_count,
    received_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
)
ON CONFLICT (node_id, batch_id) DO NOTHING;

-- name: ListPendingUsageBatches :many
-- Both owners (B1-08): lease batches carry lease_id with NULL contract_id,
-- pool (contract) batches carry contract_id (+ session_id) with NULL lease_id
-- (0022 XOR CHECK). The ingest branch dispatches on contract_id.
SELECT node_id, batch_id, lease_id, contract_id, session_id, tokens_in, tokens_out, tokens_cache, window_start, window_end
FROM usage_batches
WHERE ingested_at IS NULL
  AND dead_lettered_at IS NULL
ORDER BY window_start ASC, node_id ASC, batch_id ASC
LIMIT sqlc.arg(limit_count)::int;

-- name: GetPendingUsageBatchForUpdate :one
SELECT node_id, batch_id, lease_id, contract_id, session_id, tokens_in, tokens_out, tokens_cache, window_start, window_end
FROM usage_batches
WHERE node_id = $1
  AND batch_id = $2
  AND ingested_at IS NULL
  AND dead_lettered_at IS NULL
FOR UPDATE SKIP LOCKED;

-- name: RecordUsageBatchFailure :one
-- Dead-letter tracking for permanently poison usage batches (billing
-- classifies only permanent errors; transient errors never call this).
UPDATE usage_batches
SET ingest_attempts = ingest_attempts + 1,
    dead_lettered_at = CASE
        WHEN ingest_attempts + 1 >= sqlc.arg(max_attempts)::int THEN sqlc.arg(now)::timestamptz
        ELSE dead_lettered_at
    END,
    dead_letter_reason = CASE
        WHEN ingest_attempts + 1 >= sqlc.arg(max_attempts)::int THEN sqlc.arg(reason)::text
        ELSE dead_letter_reason
    END
WHERE node_id = $1
  AND batch_id = $2
  AND ingested_at IS NULL
  AND dead_lettered_at IS NULL
RETURNING ingest_attempts, (dead_lettered_at IS NOT NULL)::boolean AS dead_lettered;

-- name: MarkUsageBatchIngested :execrows
UPDATE usage_batches
SET ingested_at = $3,
    charge_id = sqlc.narg(charge_id),
    absorbed_amount = sqlc.arg(absorbed_amount)::text::numeric
WHERE node_id = $1
  AND batch_id = $2
  AND ingested_at IS NULL;

-- name: ChargeWalletBalance :one
UPDATE wallets
SET balance = balance - sqlc.arg(amount)::text::numeric
WHERE id = $1
  AND balance >= sqlc.arg(amount)::text::numeric
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;

-- name: GetLeaseUsageChargesInWindow :one
SELECT COALESCE(SUM(amount), 0)::text AS total
FROM charges
WHERE lease_id = sqlc.arg(lease_id)::text
  AND kind = 'usage'
  AND currency = sqlc.arg(currency)::text
  AND window_start >= sqlc.arg(period_start)::timestamptz
  AND window_start < sqlc.arg(period_end)::timestamptz;

-- name: HasCapEvent :one
SELECT EXISTS (
    SELECT 1 FROM events
    WHERE type = sqlc.arg(event_type)::text
      AND payload->>'scope_key' = sqlc.arg(scope_key)::text
);

-- name: InsertEventIfAbsent :execrows
INSERT INTO events (wallet_id, agent_id, type, payload, created_at)
VALUES ($1, sqlc.narg('agent_id'), $2, $3, $4)
ON CONFLICT DO NOTHING;

-- name: SetLeaseUsageThrottled :exec
UPDATE leases
SET usage_throttled = $2
WHERE id = $1;

-- name: ListLeasesForUsageCaps :many
-- v1.2 C-1: suspended leases still count against the usage caps.
SELECT id, wallet_id, agent_id, region_id, state
FROM leases
WHERE state IN ('active', 'expiring', 'provisioning', 'terminating', 'suspended')
ORDER BY id;
