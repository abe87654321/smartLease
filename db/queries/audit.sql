-- Wallet-scoped audit log reads. Rows belong to a wallet through their acting
-- agent (agents.wallet_id), which also pins the wallet's region (hard rule 10).
-- Agent-less rows (global admin/owner actions) cannot be region-attributed from
-- audit_log alone and are excluded. The optional agent filter is ANDed inside
-- the wallet scope so it cannot be used as a cross-wallet oracle.

-- name: ListAuditEntriesForWallet :many
SELECT a.id, a.agent_id, a.action, a.params_digest, a.result, a.ledger_seq, a.created_at
FROM audit_log a
WHERE EXISTS (
    SELECT 1 FROM agents ag
    WHERE ag.id = a.agent_id AND ag.wallet_id = $1
  )
  AND a.created_at >= sqlc.arg(since)::timestamptz
  AND (sqlc.narg(agent_id)::text IS NULL OR a.agent_id = sqlc.narg(agent_id)::text)
  AND a.id > sqlc.arg(after_id)
ORDER BY a.id ASC
LIMIT sqlc.arg(fetch_limit);
