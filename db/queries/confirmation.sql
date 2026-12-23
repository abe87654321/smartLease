-- Confirmation reads and human-token minting.

-- name: GetConfirmationWithAgent :one
SELECT c.id, c.agent_id, c.kind, c.subject, c.subject_hash, c.status,
       c.deadline, c.approved_at, c.created_at,
       a.display_name AS agent_name, a.key_fp AS agent_key_fp,
       w.user_id AS wallet_user_id
FROM confirmations c
JOIN agents a ON a.id = c.agent_id
JOIN wallets w ON w.id = a.wallet_id
WHERE c.id = $1;

-- name: MarkConfirmationApproved :execrows
UPDATE confirmations
SET status = 'approved', approved_at = $2
WHERE id = $1 AND status = 'pending';

-- name: InsertHumanToken :exec
INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
VALUES ($1, $2, $3, $4);

-- name: ListDueConfirmationsForExpiry :many
-- confirmations.expire worker (IMPLEMENTATION §4.2): pending confirmations
-- whose deadline has passed. The agent wallet for the wallet-scoped event is
-- read inside each row's expiry transaction (GetAgentPolicyContext).
SELECT c.id, c.agent_id, c.kind, c.deadline
FROM confirmations c
WHERE c.status = 'pending'
  AND c.deadline <= sqlc.arg(now)::timestamptz
ORDER BY c.id;

-- name: ExpireDueConfirmation :one
-- Guarded status+deadline transition (one winner against a concurrent human
-- approval): only a still-pending, past-deadline confirmation is expired.
UPDATE confirmations
SET status = 'expired'
WHERE id = $1
  AND status = 'pending'
  AND deadline <= sqlc.arg(now)::timestamptz
RETURNING id, agent_id, kind;
