-- Wallet-scoped event outbox polling and retention pruning.
-- Events are visible to every active agent in the wallet, so event payloads
-- must never contain show-once secrets (endpoint key plaintext, tokens, etc.).

-- name: ListEventsByWalletAfter :many
SELECT id, wallet_id, agent_id, type, payload, created_at
FROM events
WHERE wallet_id = $1 AND id > $2
ORDER BY id ASC
LIMIT $3;

-- name: DeleteEventsBefore :execrows
DELETE FROM events
WHERE created_at < $1;
