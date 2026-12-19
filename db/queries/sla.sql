-- SLA probes, maintenance windows and period settlement queries.

-- name: InsertSlaSample :execrows
INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
VALUES ($1, $2, $3, $4, sqlc.narg(rtt_ms)::text::numeric)
ON CONFLICT (lease_id, at, source) DO NOTHING;

-- name: ListSlaSamplesForLeaseRange :many
SELECT at,
       source,
       up,
       COALESCE(rtt_ms, 0)::text AS rtt_ms,
       (rtt_ms IS NOT NULL)::boolean AS has_rtt
FROM sla_samples
WHERE lease_id = $1
  AND at >= $2
  AND at < $3
ORDER BY at, source;

-- name: GetLatestHoldPeriodForLease :one
SELECT period_start, period_end
FROM holds
WHERE lease_id = $1
ORDER BY period_start DESC, period_end DESC
LIMIT 1;

-- name: UpdateLeaseSLAStatus :execrows
UPDATE leases
SET sla_status = $2
WHERE id = $1
  AND sla_status <> $2;

-- name: ListLeasesForSlaProbe :many
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days
FROM leases
WHERE state IN ('active', 'expiring')
  AND contract_id IS NOT NULL
ORDER BY id;

-- name: InsertMaintenanceWindow :exec
INSERT INTO maintenance_windows (id, region_id, starts_at, ends_at, announced_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListMaintenanceWindowsByRegion :many
SELECT id, region_id, starts_at, ends_at, announced_at, created_at
FROM maintenance_windows
WHERE region_id = $1
ORDER BY starts_at, id;

-- name: ListMaintenanceWindowsForRegionRange :many
SELECT id, region_id, starts_at, ends_at, announced_at, created_at
FROM maintenance_windows
WHERE region_id = $1
  AND starts_at < $3
  AND ends_at > $2
ORDER BY starts_at, id;

-- name: ListRegionMaintenanceBlackouts :many
SELECT date::text AS date
FROM region_maintenance_blackouts
WHERE region_id = $1
ORDER BY date;

-- name: ListWalletsWithLeasesInRegion :many
SELECT DISTINCT wallet_id
FROM leases
WHERE region_id = $1
  AND state IN ('signed', 'provisioning', 'active', 'expiring', 'terminating')
ORDER BY wallet_id;

-- name: ListEndedPeriodsForSettlement :many
SELECT DISTINCT h.lease_id, h.period_start, h.period_end
FROM holds h
JOIN leases l ON l.id = h.lease_id
WHERE h.period_end <= sqlc.arg(now)::timestamptz
  AND h.status <> 'open'
  AND l.contract_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1
    FROM sla_period_settlements s
    WHERE s.lease_id = h.lease_id
      AND s.period_start = h.period_start
      AND s.period_end = h.period_end
  )
ORDER BY h.lease_id, h.period_start
LIMIT sqlc.arg(limit_count)::int;

-- name: GetLeaseSlaEvaluatedAt :one
SELECT evaluated_at FROM sla_evaluation_state WHERE lease_id = $1;

-- name: MarkLeaseSlaEvaluated :exec
INSERT INTO sla_evaluation_state (lease_id, evaluated_at)
VALUES ($1, $2)
ON CONFLICT (lease_id) DO UPDATE SET evaluated_at = EXCLUDED.evaluated_at;

-- name: GetSlaPeriodSettlement :one
SELECT lease_id, period_start, period_end, uptime::text AS uptime,
       credit_percent::text AS credit_percent, rental_amount::text AS rental_amount,
       credit_amount::text AS credit_amount, currency, charge_id, ledger_seq, settled_at
FROM sla_period_settlements
WHERE lease_id = $1
  AND period_start = $2
  AND period_end = $3;

-- name: InsertSlaPeriodSettlement :exec
INSERT INTO sla_period_settlements (
    lease_id, period_start, period_end, uptime, credit_percent, rental_amount,
    credit_amount, currency, charge_id, ledger_seq, settled_at
) VALUES (
    $1, $2, $3, sqlc.narg(uptime)::text::numeric, sqlc.arg(credit_percent)::text::numeric,
    sqlc.arg(rental_amount)::text::numeric, sqlc.arg(credit_amount)::text::numeric, $4,
    sqlc.narg(charge_id), sqlc.narg(ledger_seq), $5
);

-- name: CreditWalletBalance :one
UPDATE wallets
SET balance = balance + sqlc.arg(amount)::text::numeric
WHERE id = $1
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;
