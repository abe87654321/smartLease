-- Device flow, passkeys, users, wallets, agents, policies and token issuance.

-- name: InsertDeviceRequest :exec
INSERT INTO device_requests (
    device_code_hash, user_code, agent_name, agent_pubkey, requester_ip,
    status, expires_at, created_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
);

-- name: GetDeviceRequestByCodeHash :one
SELECT device_code_hash, user_code, agent_name, agent_pubkey,
       requester_ip::text AS requester_ip, status, agent_id, expires_at,
       created_at, scopes
FROM device_requests
WHERE device_code_hash = $1;

-- name: GetDeviceRequestByCodeHashForUpdate :one
SELECT device_code_hash, user_code, agent_name, agent_pubkey,
       requester_ip::text AS requester_ip, status, agent_id, expires_at,
       created_at, scopes
FROM device_requests
WHERE device_code_hash = $1
FOR UPDATE;

-- name: GetDeviceRequestByUserCode :one
SELECT device_code_hash, user_code, agent_name, agent_pubkey,
       requester_ip::text AS requester_ip, status, agent_id, expires_at,
       created_at, scopes
FROM device_requests
WHERE user_code = $1;

-- name: GetDeviceRequestByUserCodeForUpdate :one
SELECT device_code_hash, user_code, agent_name, agent_pubkey,
       requester_ip::text AS requester_ip, status, agent_id, expires_at,
       created_at, scopes
FROM device_requests
WHERE user_code = $1
FOR UPDATE;

-- name: MarkDeviceRequestConsumed :exec
UPDATE device_requests
SET status = 'consumed'
WHERE device_code_hash = $1;

-- name: ApproveDeviceRequest :exec
UPDATE device_requests
SET status = 'approved', agent_id = $2, scopes = $3
WHERE user_code = $1 AND status = 'pending';

-- name: MarkDeviceRequestExpired :exec
UPDATE device_requests
SET status = 'expired'
WHERE device_code_hash = $1 AND status = 'pending';

-- name: InsertNonce :execrows
INSERT INTO request_nonces (agent_id, nonce, seen_at)
VALUES ($1, $2, $3)
ON CONFLICT (agent_id, nonce) DO NOTHING;

-- name: DeleteExpiredNonces :execrows
DELETE FROM request_nonces
WHERE seen_at < $1;

-- name: InsertAccessToken :exec
INSERT INTO access_tokens (token_hash, agent_id, scopes, expires_at)
VALUES ($1, $2, $3, $4);

-- name: GetAccessTokenByHash :one
SELECT t.token_hash, t.agent_id, t.scopes, t.expires_at,
       a.wallet_id, a.pubkey AS agent_pubkey, a.status AS agent_status
FROM access_tokens t
JOIN agents a ON a.id = t.agent_id
WHERE t.token_hash = $1;

-- name: ListAgentsByWallet :many
SELECT a.id, a.wallet_id, a.display_name, a.key_fp, a.status,
       a.created_at, a.revoked_at,
       COALESCE(latest.scopes, ARRAY[]::text[]) AS scopes
FROM agents a
LEFT JOIN LATERAL (
    SELECT rt.scopes
    FROM refresh_tokens rt
    WHERE rt.agent_id = a.id
    ORDER BY rt.expires_at DESC, rt.token_hash DESC
    LIMIT 1
) latest ON true
WHERE a.wallet_id = $1
ORDER BY a.created_at, a.id;

-- name: GetAgentForWalletForUpdate :one
SELECT id, wallet_id, status
FROM agents
WHERE id = $1 AND wallet_id = $2
FOR UPDATE;

-- name: RevokeAgent :exec
UPDATE agents
SET status = 'revoked', revoked_at = $3
WHERE id = $1 AND wallet_id = $2 AND status <> 'revoked';

-- name: RevokeRefreshTokensForAgent :exec
UPDATE refresh_tokens
SET used_at = $2
WHERE agent_id = $1 AND used_at IS NULL;

-- name: InsertRefreshToken :exec
INSERT INTO refresh_tokens (token_hash, agent_id, family_id, scopes, expires_at)
VALUES ($1, $2, $3, $4, $5);

-- name: GetRefreshTokenByHash :one
SELECT rt.token_hash, rt.agent_id, rt.family_id, rt.used_at, rt.expires_at, rt.scopes,
       a.pubkey AS agent_pubkey, a.status AS agent_status
FROM refresh_tokens rt
JOIN agents a ON a.id = rt.agent_id
WHERE rt.token_hash = $1;

-- name: GetRefreshTokenByHashForUpdate :one
SELECT rt.token_hash, rt.agent_id, rt.family_id, rt.used_at, rt.expires_at, rt.scopes
FROM refresh_tokens rt
WHERE rt.token_hash = $1
FOR UPDATE;

-- name: GetAgentForRefresh :one
SELECT id, wallet_id, pubkey, status
FROM agents
WHERE id = $1
FOR UPDATE;

-- name: MarkRefreshTokenUsed :exec
UPDATE refresh_tokens
SET used_at = $2
WHERE token_hash = $1 AND used_at IS NULL;

-- name: RevokeRefreshFamily :exec
UPDATE refresh_tokens
SET used_at = $2
WHERE family_id = $1 AND used_at IS NULL;

-- name: FreezeAgentForRefreshReuse :execrows
UPDATE agents
SET status = 'frozen', frozen_reason = $2
WHERE id = $1 AND status = 'active';

-- name: InsertEvent :exec
INSERT INTO events (wallet_id, agent_id, type, payload, created_at)
VALUES ($1, sqlc.narg('agent_id'), $2, $3, $4);

-- name: GetLatestPolicyForAgent :one
SELECT id, version, agent_id, body, body_hash, approved_at
FROM policies
WHERE agent_id = $1
ORDER BY version DESC
LIMIT 1;

-- name: InsertPolicy :exec
INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: InsertAuditLog :exec
INSERT INTO audit_log (agent_id, user_id, action, params_digest, result, ledger_seq, wallet_id, created_at)
VALUES (
    sqlc.narg('agent_id'),
    sqlc.narg('user_id'),
    sqlc.arg('action'),
    sqlc.narg('params_digest'),
    sqlc.narg('result'),
    sqlc.narg('ledger_seq'),
    sqlc.narg('wallet_id'),
    sqlc.arg('created_at')
);

-- name: InsertUser :exec
INSERT INTO users (id, created_at)
VALUES ($1, $2);

-- name: GetUser :one
SELECT id, created_at
FROM users
WHERE id = $1;

-- name: GetUserForUpdate :one
-- AUTH-X: serializes recovery-code regeneration per user.
SELECT id
FROM users
WHERE id = $1
FOR UPDATE;

-- name: InsertPasskey :exec
INSERT INTO passkeys (id, user_id, public_key, sign_count, created_at, credential)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: RevokeUnusedRecoveryCodes :execrows
-- AUTH-X: regenerating recovery codes invalidates every unused old code.
UPDATE recovery_codes
SET used_at = sqlc.arg(now)::timestamptz
WHERE user_id = sqlc.arg(user_id) AND used_at IS NULL;

-- name: InsertRecoveryCode :execrows
INSERT INTO recovery_codes (user_id, code_hash, created_at)
VALUES ($1, $2, $3)
ON CONFLICT (code_hash) DO NOTHING;

-- name: GetActiveRecoveryCodeByHash :one
SELECT id, user_id
FROM recovery_codes
WHERE code_hash = $1 AND used_at IS NULL;

-- name: ConsumeRecoveryCode :execrows
-- Single-use: the guard makes a concurrent second consumption lose (0 rows).
UPDATE recovery_codes
SET used_at = sqlc.arg(now)::timestamptz
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND used_at IS NULL;

-- name: ListPasskeysByUser :many
SELECT id, user_id, public_key, sign_count, created_at, credential
FROM passkeys
WHERE user_id = $1
ORDER BY created_at;

-- name: UpdatePasskeyCredential :exec
UPDATE passkeys
SET public_key = $2, sign_count = $3, credential = $4
WHERE id = $1;

-- name: ListWalletsByUser :many
SELECT id, user_id, region_id, currency, balance::text AS balance, held::text AS held
FROM wallets
WHERE user_id = $1
ORDER BY id;

-- name: GetWalletForUser :one
SELECT id, user_id, region_id, currency, balance::text AS balance, held::text AS held
FROM wallets
WHERE id = $1 AND user_id = $2;

-- name: InsertAgent :exec
INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: DeletePasskeyByUser :execrows
-- C4-04: removing one passkey of a user (caller locks the user row first and
-- refuses the last passkey).
DELETE FROM passkeys
WHERE id = $1 AND user_id = $2;

-- name: CountUnusedRecoveryCodesForUser :one
-- C4-04: Settings shows how many unused recovery codes remain.
SELECT count(*)::bigint AS count
FROM recovery_codes
WHERE user_id = $1 AND used_at IS NULL;

-- name: HighestRecoveryCodeIDForUser :one
-- C4-04: expected state for the recovery_codes account action; checked under
-- the user row lock before rotating codes.
SELECT COALESCE(max(id), 0)::bigint AS highest_id
FROM recovery_codes
WHERE user_id = $1;
