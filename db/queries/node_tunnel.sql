-- Audit M4: per-node frpc credentials and the frps auth plugin reads.

-- name: UpsertNodeTunnelCredential :one
-- Issue/rotate a node's frpc credential. The plaintext token never reaches
-- the database; callers store only SHA-256(token). Re-issuing replaces the
-- active hash and bumps the version, clearing any prior revocation.
INSERT INTO node_tunnel_credentials (
    node_id, token_hash, credential_version, issued_at, revoked_at
) VALUES (
    sqlc.arg(node_id)::text, sqlc.arg(token_hash), 1, sqlc.arg(issued_at)::timestamptz, NULL
)
ON CONFLICT (node_id) DO UPDATE SET
    token_hash = EXCLUDED.token_hash,
    credential_version = node_tunnel_credentials.credential_version + 1,
    issued_at = EXCLUDED.issued_at,
    revoked_at = NULL
RETURNING credential_version;

-- name: RevokeNodeTunnelCredential :execrows
UPDATE node_tunnel_credentials
SET revoked_at = sqlc.arg(revoked_at)::timestamptz
WHERE node_id = sqlc.arg(node_id)::text AND revoked_at IS NULL;

-- name: GetNodeTunnelCredentialForAuth :one
SELECT c.token_hash, c.credential_version, c.revoked_at, n.status AS node_status
FROM node_tunnel_credentials c
JOIN nodes n ON n.id = c.node_id
WHERE c.node_id = sqlc.arg(node_id)::text;

-- name: ListTunnelScopesForNode :many
-- Domains the node may register with frps: live leases assigned to the node
-- (including suspended/terminating until revocation) and live pool
-- deployments on the node. Terminal/disabled rows are never authorized.
SELECT scope_id, region_id
FROM (
    SELECT l.id AS scope_id, l.region_id
    FROM leases l
    WHERE l.node_id = sqlc.arg(node_id)::text
      AND l.state IN ('provisioning', 'active', 'expiring', 'terminating', 'suspended')
    UNION ALL
    SELECT pd.id AS scope_id, pd.region_id
    FROM pool_deployments pd
    WHERE pd.node_id = sqlc.arg(node_id)::text
      AND pd.status IN ('provisioning', 'active')
) scopes
ORDER BY scope_id ASC;
