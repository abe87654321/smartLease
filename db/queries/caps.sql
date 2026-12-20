-- Caps evaluation queries (always executed inside the caller's transaction
-- after locking the wallet row with GetWalletByIDForUpdate).

-- name: GetRegionTimezone :one
SELECT timezone FROM regions WHERE id = $1;

-- name: GetCapsMonthlyCharges :one
-- Monthly spend cap counts actual consumption only (rental_hour + usage +
-- plan_purchase). Positive credit/refund rows are adjustments and must not
-- consume cap headroom (audit M2). B1-08 (IMPLEMENTATION.md §6.12): the sum
-- spans the agent's lease charges (via leases) and flow contract charges
-- (via contracts) so flow usage consumes the same monthly cap as lease
-- charges and vice versa. B2-04 (IMPLEMENTATION.md §6.13): plan_purchase
-- point charges (prepaid plan quota bought at sign) join the same monthly
-- cap, in BOTH branches — a plan purchase must count against
-- spend_per_month_max even though it never becomes a hold. The 0022
-- exactly-one-owner CHECK on charges (lease_id XOR contract_id) means no
-- charge can be counted twice. Region isolation (hard rule 10) filters both
-- joins by the agent's region.
SELECT COALESCE(SUM(amount), 0)::text AS total
FROM (
    SELECT c.amount
    FROM charges c
    JOIN leases l ON l.id = c.lease_id
    WHERE l.agent_id = $1
      AND l.region_id = $2
      AND c.currency = $3
      AND c.kind IN ('rental_hour', 'usage', 'plan_purchase')
      AND c.window_start >= $4
      AND c.window_start < $5
    UNION ALL
    SELECT c.amount
    FROM charges c
    JOIN contracts ct ON ct.id = c.contract_id
    WHERE ct.agent_id = $1
      AND ct.region_id = $2
      AND c.currency = $3
      AND c.kind IN ('rental_hour', 'usage', 'plan_purchase')
      AND c.window_start >= $4
      AND c.window_start < $5
) monthly_consumption;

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
