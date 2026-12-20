-- Contract-scoped pool key queries (IMPLEMENTATION.md §6.11, B1-05). Pool
-- keys live on endpoint_keys with scope_kind flow/plan + contract_id (no
-- lease); the 0022 ownership CHECK makes lease keys and pool keys mutually
-- exclusive, and every query below is pinned to the pool scope so the two
-- cannot leak into each other.

-- name: InsertPoolKey :exec
-- The scope is a parameter pinned by the caller to the contract's kind
-- ('flow' or 'plan'; B2-04): the Go layer passes it straight from the locked
-- contract row, never from client input. The explicit NULL lease_id keeps
-- the 0022 ownership CHECK fail-closed (pool keys never belong to leases).
INSERT INTO endpoint_keys (id, lease_id, contract_id, scope_kind, key_hash, last4, ip_allow, created_at, expires_at)
VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8);

-- name: ListPoolKeysForContract :many
SELECT id, contract_id, scope_kind, last4, ip_allow, created_at, expires_at, revoked_at
FROM endpoint_keys
WHERE contract_id = $1
  AND scope_kind IN ('flow','plan')
ORDER BY created_at ASC, id ASC;

-- name: GetPoolKeyForContractForUpdate :one
SELECT id, contract_id, scope_kind, last4, ip_allow, created_at, expires_at, revoked_at
FROM endpoint_keys
WHERE contract_id = $1
  AND scope_kind IN ('flow','plan')
  AND id = $2
FOR UPDATE;

-- name: ExpireOtherPoolKeys :many
-- Rotation: shorten other active pool keys of the same contract to the
-- overlap boundary (same semantics as the lease ExpireOtherEndpointKeys).
UPDATE endpoint_keys
SET expires_at = LEAST(COALESCE(expires_at, $3::timestamptz), $3::timestamptz)
WHERE contract_id = $1
  AND scope_kind IN ('flow','plan')
  AND id <> $2
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > $3::timestamptz)
RETURNING id, last4;

-- name: RevokePoolKey :execrows
UPDATE endpoint_keys
SET revoked_at = $3::timestamptz
WHERE contract_id = $1
  AND scope_kind IN ('flow','plan')
  AND id = $2
  AND revoked_at IS NULL;

-- name: GetActivePoolKeyByHash :one
-- Session-resolution lookup (B1-07): the unique key_hash is matched against
-- active (not revoked, not expired) pool keys whose contract is a signed
-- flow/plan contract. Unknown, revoked and expired keys all yield no rows
-- (fail-closed, no existence oracle); the join rows are always present via
-- the foreign keys.
SELECT ek.id,
       ek.contract_id,
       ek.scope_kind,
       ek.last4,
       ek.expires_at,
       c.kind,
       c.wallet_id,
       c.agent_id,
       c.region_id,
       c.body,
       c.body_hash,
       a.status AS agent_status,
       w.region_id AS wallet_region_id,
       w.currency AS wallet_currency
FROM endpoint_keys ek
JOIN contracts c ON c.id = ek.contract_id AND c.kind IN ('flow','plan')
JOIN agents a ON a.id = c.agent_id
JOIN wallets w ON w.id = c.wallet_id
WHERE ek.key_hash = $1
  AND ek.scope_kind IN ('flow','plan')
  AND ek.revoked_at IS NULL
  AND (ek.expires_at IS NULL OR ek.expires_at > $2::timestamptz)
  AND c.lessee_sig IS NOT NULL
  AND c.lessor_sig IS NOT NULL
  AND c.ledger_seq IS NOT NULL;

-- name: RevokeTokenSessionsByPoolKey :many
-- B1-01 pinned rule: when a pool key is revoked, every non-revoked,
-- unexpired session of that key is revoked in the same transaction.
-- Already-expired sessions are left untouched and emit no event.
UPDATE token_sessions
SET revoked_at = $2::timestamptz
WHERE pool_key_id = $1
  AND revoked_at IS NULL
  AND expires_at > $2::timestamptz
RETURNING id;

-- name: RevokePlanPoolKeys :many
-- B2-06 plan expiry: revoke every non-revoked pool key of the plan inside
-- the settle transaction (run after the wallet lock — the settle lock
-- order endpoint_keys -> token_sessions is taken last, so no cycle with
-- the ingest/session/pool-key paths). RETURNING supplies the id + last4
-- pairs for the per-key endpoint.key_revoked events (reason plan_expired).
UPDATE endpoint_keys
SET revoked_at = $2::timestamptz
WHERE contract_id = $1
  AND scope_kind IN ('flow','plan')
  AND revoked_at IS NULL
RETURNING id, last4;

-- name: RevokeTokenSessionsForContract :many
-- B2-06 plan expiry: revoke the contract's non-revoked, unexpired sessions
-- inside the settle transaction. Already-expired sessions are left
-- untouched and emit no event (the B1-01 cascade rule). RETURNING supplies
-- the (session, pool_key) pairs for the token_session.revoked events
-- (reason plan_expired).
UPDATE token_sessions
SET revoked_at = $2::timestamptz
WHERE contract_id = $1
  AND revoked_at IS NULL
  AND expires_at > $2::timestamptz
RETURNING id, pool_key_id;
