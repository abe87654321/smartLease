-- Site-outage sweeper and same-region migration offer queries.

-- name: ListStaleNodesForOffline :many
-- B3-02: selects the full node row (owner_id, 0024) so the result maps to the Node model.
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id
FROM nodes
WHERE status IN ('available', 'assigned', 'active')
  AND last_heartbeat IS NOT NULL
  AND last_heartbeat <= sqlc.arg(cutoff)::timestamptz
ORDER BY id
FOR UPDATE SKIP LOCKED;

-- name: ListActiveLeasesOnOutageNodesForOffer :many
-- The contract threshold is evaluated in Go after verifying the contract body,
-- so a malformed stored contract cannot abort the whole sweep via a cast.
SELECT l.id,
       l.node_id,
       n.last_heartbeat
FROM leases l
JOIN nodes n ON n.id = l.node_id
JOIN contracts c ON c.lease_id = l.id
WHERE l.state = 'active'
  AND l.node_id IS NOT NULL
  AND n.status = 'offline'
  AND n.last_heartbeat IS NOT NULL
  AND NOT EXISTS (
      SELECT 1
      FROM migration_offers mo
      WHERE mo.lease_id = l.id
        AND mo.node_id = l.node_id
        AND mo.outage_started_at = n.last_heartbeat
  )
ORDER BY l.id;

-- name: HasMigrationOfferForOutage :one
SELECT EXISTS (
    SELECT 1
    FROM migration_offers
    WHERE lease_id = sqlc.arg(lease_id)::text
      AND node_id = sqlc.arg(node_id)::text
      AND outage_started_at = sqlc.arg(outage_started_at)::timestamptz
);

-- name: InsertMigrationOffer :execrows
INSERT INTO migration_offers (
    id, lease_id, node_id, outage_started_at, target_node_id, reason, offered_at
) VALUES (
    $1, $2, $3, $4, sqlc.narg(target_node_id), $5, $6
)
ON CONFLICT (lease_id, node_id, outage_started_at) DO NOTHING;

-- name: FindPendingMigrationOfferForLease :one
-- The latest unplaced offer for the lease's CURRENT source node (offers from
-- an older source node are stale after a previous placement).
SELECT mo.id, mo.lease_id, mo.node_id, mo.outage_started_at, mo.target_node_id,
       mo.reason, mo.offered_at, mo.accepted_at, mo.placed_at
FROM migration_offers mo
JOIN leases l ON l.id = mo.lease_id
WHERE mo.lease_id = $1
  AND mo.node_id = l.node_id
  AND mo.placed_at IS NULL
ORDER BY mo.offered_at DESC, mo.id DESC
LIMIT 1;

-- name: GetMigrationOfferByIDForUpdate :one
SELECT id, lease_id, node_id, outage_started_at, target_node_id,
       reason, offered_at, accepted_at, placed_at
FROM migration_offers
WHERE id = $1
FOR UPDATE;

-- name: MarkMigrationOfferPlaced :execrows
UPDATE migration_offers
SET accepted_at = $2, placed_at = $2
WHERE id = $1
  AND placed_at IS NULL;

-- name: NodeMigrationPlacementBlocked :one
SELECT (
    EXISTS (
        SELECT 1 FROM node_retirements r
        WHERE r.node_id = $1
          AND r.status IN ('notice', 'retiring')
          AND r.effective_at > $2::timestamptz
    )
    OR EXISTS (
        SELECT 1 FROM node_availability w
        WHERE w.node_id = $1
          AND w.kind = 'self_use'
          AND w.status IN ('draining', 'drained', 'active')
    )
);

-- name: ReassignLeaseNode :execrows
UPDATE leases
SET node_id = $2,
    version = version + 1
WHERE id = $1
  AND state = 'active'
  AND node_id = $3
  AND version = $4;

-- name: ReleaseMigratedSourceNode :exec
UPDATE nodes
SET status = 'available'
WHERE id = $1
  AND status IN ('assigned', 'active');

-- name: FindReplacementNodeForOutage :one
-- Same-region replacement candidate. B3-SEC-FIX: a node under an active
-- retirement notice/retiring row is already excluded from admission (B3-07)
-- and a node in a self-use drain (draining/drained/active window) is not
-- sellable capacity; neither may be named as a migration target. Both
-- predicates mirror the shared B3-04/B3-07 admission rules.
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id
FROM nodes
WHERE region_id = sqlc.arg(region_id)::text
  AND node_class = sqlc.arg(node_class)::text
  AND trust = sqlc.arg(trust)::text
  AND location_class = sqlc.arg(location_class)::text
  AND id <> sqlc.arg(source_node_id)::text
  AND status = 'available'
  AND last_heartbeat IS NOT NULL
  AND last_heartbeat > sqlc.arg(now)::timestamptz - interval '2 minutes'
  AND NOT EXISTS (
      SELECT 1 FROM node_retirements r
      WHERE r.node_id = nodes.id
        AND r.status IN ('notice', 'retiring')
        AND r.effective_at > sqlc.arg(now)::timestamptz
  )
  AND NOT EXISTS (
      SELECT 1 FROM node_availability w
      WHERE w.node_id = nodes.id
        AND w.kind = 'self_use'
        AND w.status IN ('draining', 'drained', 'active')
  )
ORDER BY id ASC
LIMIT 1;
