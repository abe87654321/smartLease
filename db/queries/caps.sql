-- Caps evaluation queries (always executed inside the caller's transaction
-- after locking the wallet row with GetWalletByIDForUpdate).

-- name: GetRegionTimezone :one
SELECT timezone FROM regions WHERE id = $1;

-- name: GetCapsMonthlyCharges :one
-- Monthly spend cap counts actual consumption only (rental_hour + usage).
-- Positive credit/refund rows are adjustments and must not consume cap
-- headroom (audit M2).
SELECT COALESCE(SUM(c.amount), 0)::text AS total
FROM charges c
JOIN leases l ON l.id = c.lease_id
WHERE l.agent_id = $1
  AND l.region_id = $2
  AND c.currency = $3
  AND c.kind IN ('rental_hour', 'usage')
  AND c.window_start >= $4
  AND c.window_start < $5;

-- name: GetCapsOpenHolds :one
SELECT COALESCE(SUM(h.amount - h.captured), 0)::text AS total
FROM holds h
JOIN leases l ON l.id = h.lease_id
WHERE l.agent_id = $1
  AND l.region_id = $2
  AND h.currency = $3
  AND h.status = 'open';

-- name: CountActiveLeasesForAgent :one
-- v1.2 C-1: a suspended lease keeps its concurrency slot until released.
SELECT count(*)::bigint AS count
FROM leases
WHERE agent_id = $1
  AND region_id = $2
  AND state IN ('signed', 'provisioning', 'active', 'expiring', 'terminating', 'suspended');

-- name: CountActiveLeasesForAgentExcluding :one
-- v1.2 C-1: a suspended lease keeps its concurrency slot until released.
SELECT count(*)::bigint AS count
FROM leases
WHERE agent_id = $1
  AND region_id = $2
  AND id <> $3
  AND state IN ('signed', 'provisioning', 'active', 'expiring', 'terminating', 'suspended');
