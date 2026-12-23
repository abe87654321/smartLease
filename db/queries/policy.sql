-- Policy reads, proposals, confirmations and human-token approval.

-- name: GetAgentPolicyContext :one
SELECT a.id, a.wallet_id, a.status AS agent_status, w.user_id, w.currency, w.region_id
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1;

-- name: GetOwnerPolicyAgentForUpdate :one
-- C4-02: owner-scoped agent load for a direct limits change. The join checks
-- the agent's wallet belongs to the session user; another user's agent is
-- the same no-row 404. Locks the agent row (first lock) before its policy.
SELECT a.id, a.wallet_id, a.status AS agent_status, w.user_id, w.currency, w.region_id
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1 AND w.user_id = $2
FOR UPDATE OF a;

-- name: GetLatestPolicyForAgentForUpdate :one
SELECT id, version, agent_id, body, body_hash, approved_at
FROM policies
WHERE agent_id = $1
ORDER BY version DESC
LIMIT 1
FOR UPDATE;

-- name: InsertPolicyProposal :exec
INSERT INTO policy_proposals (id, agent_id, body, status, created_at, expires_at)
VALUES ($1, $2, sqlc.arg(body)::text::jsonb, $3, $4, $5);

-- name: InsertPolicyConfirmation :exec
INSERT INTO confirmations (
    id, agent_id, kind, subject, subject_hash, status, deadline, created_at
) VALUES (
    $1, $2, 'policy_change', sqlc.arg(subject)::text::jsonb, $3, 'pending', $4, $5
);

-- name: GetPolicyProposalForUpdate :one
SELECT id, agent_id, body, status, created_at, expires_at
FROM policy_proposals
WHERE id = $1
FOR UPDATE;

-- name: ApprovePolicyProposal :execrows
UPDATE policy_proposals
SET status = 'approved'
WHERE id = $1 AND status = 'pending';

-- name: GetConfirmationForApprovalForUpdate :one
SELECT id, agent_id, kind, subject, subject_hash, status, deadline, approved_at, created_at
FROM confirmations
WHERE id = $1
FOR UPDATE;

-- name: GetHumanTokenForUpdate :one
SELECT token_hash, confirmation_id, user_id, used_at, expires_at
FROM human_tokens
WHERE token_hash = $1
FOR UPDATE;

-- name: MarkHumanTokenUsed :execrows
UPDATE human_tokens
SET used_at = $2
WHERE token_hash = $1 AND used_at IS NULL;

-- name: ConsumeConfirmation :execrows
UPDATE confirmations
SET status = 'consumed'
WHERE id = $1 AND status = 'approved';
