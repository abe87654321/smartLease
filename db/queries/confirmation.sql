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
