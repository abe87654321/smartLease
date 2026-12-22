-- Node registry and node-agent control channel queries.

-- name: InsertNode :exec
INSERT INTO nodes (
    id, region_id, node_class, location_class, trust, cert_fp, status
) VALUES (
    $1, $2, $3, $4, $5, $6, 'available'
);

-- name: GetNodeByCertFp :one
-- B3-02: selects the full node row (owner_id, 0024) so the result maps to the Node model.
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id
FROM nodes
WHERE cert_fp = $1;

-- name: GetNodeByID :one
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id
FROM nodes
WHERE id = $1;

-- name: GetNodeByIDForUpdate :one
SELECT id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id
FROM nodes
WHERE id = $1
FOR UPDATE;

-- name: GetNodeOwner :one
-- B3-08: the owner-attribution lookup for owner revenue. A lock-free plain
-- SELECT taken inside the money transaction (the owner cannot change while
-- the node serves a contract — the claim guard requires no active lease or
-- deployment — so no row lock is needed and no new lock-order edge is
-- introduced on the money paths). A missing node is an error (data drift:
-- the money event references a node that must exist) — it fails closed.
SELECT owner_id, region_id
FROM nodes
WHERE id = $1;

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
       l.confirmation_id, l.created_at, l.period_days, l.period_hours
FROM leases l
JOIN contracts c ON c.lease_id = l.id
WHERE l.state = 'signed'
  AND l.region_id = sqlc.arg(region_id)::text
  AND l.node_id IS NULL
  AND (c.body->'parties'->'lessor'->>'node_class')::text = sqlc.arg(node_class)::text
  AND (c.body->'parties'->'lessor'->>'node_trust')::text = sqlc.arg(node_trust)::text
  AND (c.body->'node'->>'location_class')::text = sqlc.arg(location_class)::text
  AND (l.period_hours IS NOT NULL OR l.period_end > sqlc.arg(now)::timestamptz)
ORDER BY l.created_at ASC, l.id ASC
LIMIT 1
FOR UPDATE OF l SKIP LOCKED;

-- name: FindSignedLeaseExcludingForUpdate :one
-- Lease pickup for heartbeat scheduling with a deterministic exclusion set
-- (B3-04): when a signed lease fails the §6.15 calendar admission for this
-- node it stays 'signed' and is skipped, its id added to the exclusion array,
-- and the query re-runs until an admitted lease (or none) is found. The
-- growing exclusion set keeps the retry order deterministic across ticks.
-- A nil array means "no exclusion" (first call of the scan).
-- B5-LEASE-EXPIRE: a signed DAY-BASED lease whose period has ended
-- (period_end <= now) is never picked up — the lease timer fails it and
-- releases the hold; a late pickup BEFORE period_end remains valid. Slots
-- (period_hours IS NOT NULL) keep their own period_start skip gate.
SELECT l.id, l.wallet_id, l.agent_id, l.region_id, l.node_id, l.contract_id,
       l.state, l.sla_status, l.period_start, l.period_end, l.version,
       l.confirmation_id, l.created_at, l.period_days, l.period_hours
FROM leases l
JOIN contracts c ON c.lease_id = l.id
WHERE l.state = 'signed'
  AND l.region_id = sqlc.arg(region_id)::text
  AND l.node_id IS NULL
  AND (c.body->'parties'->'lessor'->>'node_class')::text = sqlc.arg(node_class)::text
  AND (c.body->'parties'->'lessor'->>'node_trust')::text = sqlc.arg(node_trust)::text
  AND (c.body->'node'->>'location_class')::text = sqlc.arg(location_class)::text
  AND (l.period_hours IS NOT NULL OR l.period_end > sqlc.arg(now)::timestamptz)
  AND (sqlc.narg('exclude_ids')::text[] IS NULL OR l.id <> ALL (sqlc.narg('exclude_ids')::text[]))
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

-- name: InsertPoolDeployment :exec
-- One deployment per node (node_id UNIQUE, 0022). Creation always starts in
-- 'provisioning'; the node agent's pool-healthcheck pass moves it to
-- 'active' (B1-06).
INSERT INTO pool_deployments (
    id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at
) VALUES (
    $1, $2, $3, $4, $5, $6, 'provisioning', $7, $7
);

-- name: GetPoolDeploymentByID :one
SELECT id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at
FROM pool_deployments
WHERE id = $1;

-- name: GetPoolDeploymentByIDForUpdate :one
SELECT id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at
FROM pool_deployments
WHERE id = $1
FOR UPDATE;

-- name: GetAnyPoolDeploymentByNode :one
-- Creation-time conflict check: ANY row for the node (provisioning, active or
-- disabled) means the node already has a pool deployment. A dedicated pool
-- node is never re-created while a row exists (B1-02: node_id UNIQUE).
SELECT id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at
FROM pool_deployments
WHERE node_id = $1;

-- name: GetPoolDeploymentByNode :one
-- Desired-state lookup: only live deployments (provisioning/active) are
-- served to the node agent; a disabled deployment means "deploy nothing".
SELECT id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at
FROM pool_deployments
WHERE node_id = $1
  AND status IN ('provisioning', 'active');

-- name: SetPoolDeploymentStatus :execrows
-- Guarded transition used by the pool-healthcheck pass (provisioning ->
-- active) and fail (provisioning -> disabled).
UPDATE pool_deployments
SET status = $3,
    updated_at = $4
WHERE id = $1
  AND status = $2;

-- name: ListActivePoolDeployments :many
-- Session router (B1-07): deterministic admission by region with optional
-- recipe/model filters, first active deployment wins (ORDER BY id ASC). B4
-- replaces this with the strategy router; decision D2 makes routing
-- session-sticky by construction. B3-07: a deployment on a retiring node
-- (notice/retiring with effective_at > now) is not admission — the B3-07
-- retirement predicate, shared with the §6.15 admission paths (hard rule
-- 10: the predicate is region-consistent by construction — deployments and
-- nodes share the node's region).
SELECT id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at
FROM pool_deployments pd
WHERE pd.status = 'active'
  AND pd.region_id = sqlc.arg(region_id)::text
  AND (sqlc.narg(recipe_id)::text IS NULL OR pd.recipe_id = sqlc.narg(recipe_id)::text)
  AND (sqlc.narg(model)::text IS NULL OR pd.model = sqlc.narg(model)::text)
  AND NOT EXISTS (
      SELECT 1 FROM node_retirements r
      WHERE r.node_id = pd.node_id
        AND r.status IN ('notice', 'retiring')
        AND r.effective_at > sqlc.arg(now)::timestamptz
  )
ORDER BY pd.id ASC;

-- name: GetTokenSessionByID :one
-- Usage-batch ownership check: a contract batch's session must exist.
SELECT id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, revoked_at
FROM token_sessions
WHERE id = $1;

-- name: ListActiveTokenSessionsForDeployment :many
-- Desired-state session bindings (B1-06/§6.11): only active (unrevoked,
-- unexpired) sessions of the deployment. Hashes only — the plaintext
-- session key exists in exactly one API response (0022 stores
-- session_key_hash bytea only). B2-05: the plan's hard-stop exhaustion flag
-- (plan_quotas.throttled) rides the same binding so the gateway can answer
-- 429 CAP_REACHED to the plan's sessions before upstream/metering; flow
-- sessions have no plan_quotas row and read false.
SELECT id, contract_id, deployment_id, session_key_hash, expires_at,
       COALESCE((SELECT pq.throttled
                 FROM plan_quotas pq
                 WHERE pq.contract_id = token_sessions.contract_id), false)::boolean AS throttled
FROM token_sessions
WHERE deployment_id = $1
  AND revoked_at IS NULL
  AND expires_at > $2::timestamptz
ORDER BY expires_at ASC, id ASC;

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

-- name: NodeHasOverlappingLease :one
-- B3-05 short slots: does the node hold ANY lease occupying part of
-- [window_start, window_end) (strict interval overlap, same occupying state
-- set as the F4 claim guard)? The caller (heartbeat pickup) holds the node
-- row lock, so this read is consistent with concurrent scheduling: every
-- assignment/release for the node passes through that lock, which makes the
-- slot "no partial booking / no double-booking" rule race-free.
SELECT EXISTS (
    SELECT 1 FROM leases
    WHERE node_id = sqlc.arg(node_id)::text
      AND state IN ('provisioning', 'active', 'expiring', 'terminating', 'suspended')
      AND period_start < sqlc.arg(window_end)::timestamptz
      AND period_end > sqlc.arg(window_start)::timestamptz
) AS overlapping;
