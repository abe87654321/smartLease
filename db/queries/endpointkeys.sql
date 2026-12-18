-- Endpoint API key lifecycle queries.

-- name: GetLeaseForEndpoint :one
SELECT l.id,
       l.wallet_id,
       l.agent_id,
       l.region_id,
       l.state,
       COALESCE((SELECT c.body->'workload'->>'model' FROM contracts c WHERE c.lease_id = l.id), '')::text AS model,
       COALESCE((SELECT a.status FROM agents a WHERE a.id = l.agent_id), '')::text AS agent_status
FROM leases l
WHERE l.id = $1;

-- name: GetLeaseForEndpointForUpdate :one
SELECT l.id,
       l.wallet_id,
       l.agent_id,
       l.region_id,
       l.state,
       COALESCE((SELECT c.body->'workload'->>'model' FROM contracts c WHERE c.lease_id = l.id), '')::text AS model,
       COALESCE((SELECT a.status FROM agents a WHERE a.id = l.agent_id), '')::text AS agent_status
FROM leases l
WHERE l.id = $1
FOR UPDATE OF l;

-- name: InsertEndpointKey :exec
INSERT INTO endpoint_keys (
    id, lease_id, key_hash, last4, ip_allow, created_at, expires_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7
);

-- name: ListEndpointKeysForLease :many
SELECT id, lease_id, last4, ip_allow, created_at, expires_at, revoked_at
FROM endpoint_keys
WHERE lease_id = $1
ORDER BY created_at ASC, id ASC;

-- name: GetEndpointKeyForLeaseForUpdate :one
SELECT id, lease_id, last4, ip_allow, created_at, expires_at, revoked_at
FROM endpoint_keys
WHERE lease_id = $1 AND id = $2
FOR UPDATE;

-- name: ExpireOtherEndpointKeys :many
UPDATE endpoint_keys
SET expires_at = LEAST(COALESCE(expires_at, $3::timestamptz), $3::timestamptz)
WHERE lease_id = $1
  AND id <> $2
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > $3::timestamptz)
RETURNING id, last4;

-- name: RevokeEndpointKey :execrows
UPDATE endpoint_keys
SET revoked_at = $3::timestamptz
WHERE lease_id = $1
  AND id = $2
  AND revoked_at IS NULL;
