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

-- name: FindReplacementNodeForOutage :one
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
ORDER BY id ASC
LIMIT 1;
