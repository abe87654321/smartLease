-- Node registry and node-agent control channel queries.

-- name: InsertNode :exec
INSERT INTO nodes (
    id, region_id, node_class, location_class, trust, cert_fp, status
) VALUES (
    $1, $2, $3, $4, $5, $6, 'available'
);

-- name: GetNodeByCertFp :one
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat
FROM nodes
WHERE cert_fp = $1;

-- name: GetNodeByID :one
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat
FROM nodes
WHERE id = $1;

-- name: GetNodeByIDForUpdate :one
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat
FROM nodes
WHERE id = $1
FOR UPDATE;

-- name: UpdateNodeHeartbeat :execrows
UPDATE nodes
SET last_heartbeat = $2
WHERE id = $1;

-- name: SetNodeStatus :execrows
UPDATE nodes
SET status = $3
WHERE id = $1 AND status = $2;

-- name: CountAvailableNodes :many
SELECT region_id, node_class, COUNT(*)::bigint AS count
FROM nodes
WHERE status = 'available'
GROUP BY region_id, node_class;

-- name: FindSignedLeaseForNodeForUpdate :one
SELECT l.id, l.wallet_id, l.agent_id, l.region_id, l.node_id, l.contract_id,
       l.state, l.sla_status, l.period_start, l.period_end, l.version,
       l.confirmation_id, l.created_at, l.period_days
FROM leases l
JOIN contracts c ON c.lease_id = l.id
WHERE l.state = 'signed'
  AND l.region_id = sqlc.arg(region_id)::text
  AND l.node_id IS NULL
  AND (c.body->'parties'->'lessor'->>'node_class')::text = sqlc.arg(node_class)::text
  AND (c.body->'parties'->'lessor'->>'node_trust')::text = sqlc.arg(node_trust)::text
  AND (c.body->'node'->>'location_class')::text = sqlc.arg(location_class)::text
ORDER BY l.created_at ASC, l.id ASC
LIMIT 1
FOR UPDATE OF l SKIP LOCKED;

-- name: ScheduleLeaseToNode :execrows
UPDATE leases
SET state = 'provisioning',
    node_id = $2,
    version = version + 1
WHERE id = $1
  AND state = 'signed'
  AND node_id IS NULL
  AND version = $3;

-- name: HasDeployStageEvent :one
SELECT EXISTS (
    SELECT 1 FROM events
    WHERE type = 'deploy.stage'
      AND payload->>'lease_id' = sqlc.arg(lease_id)::text
      AND payload->>'stage' = sqlc.arg(stage)::text
);

-- name: ListActiveEndpointKeyHashesForLease :many
SELECT key_hash
FROM endpoint_keys
WHERE lease_id = $1
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > $2::timestamptz)
ORDER BY created_at ASC, id ASC;

-- name: GetAssignmentForNode :one
SELECT l.id::text AS lease_id,
       COALESCE(l.contract_id, '')::text AS contract_id,
       c.body_hash,
       l.region_id,
       (c.body->>'currency')::text AS currency,
       l.period_start,
       l.period_end,
       l.state,
       l.usage_throttled,
       (c.body->'parties'->'lessor'->>'node_class')::text AS node_class,
       (c.body->'parties'->'lessor'->>'node_trust')::text AS node_trust,
       (c.body->'workload'->>'recipe_id')::text AS recipe_id,
       (c.body->'workload'->>'model')::text AS model,
       (c.body->'workload'->>'quant')::text AS quant,
       (c.body->'workload'->>'engine')::text AS engine,
       (c.body->'workload'->>'ctx_in')::int AS ctx_in,
       (c.body->'workload'->>'ctx_out')::int AS ctx_out
FROM leases l
JOIN contracts c ON c.lease_id = l.id
WHERE l.node_id = $1
  AND l.state IN ('provisioning', 'active', 'expiring', 'terminating', 'suspended')
ORDER BY l.created_at DESC, l.id DESC
LIMIT 1;
