-- Wallet-scoped audit log reads. Rows belong to a wallet through their acting
-- agent (agents.wallet_id), which also pins the wallet's region (hard rule 10),
-- or through an explicit audit_log.wallet_id for owner/system actions with no
-- acting agent (migration 0042). The optional agent filter is ANDed inside the
-- wallet scope so it cannot be used as a cross-wallet oracle.

-- name: ListAuditEntriesForWallet :many
SELECT a.id, a.agent_id, a.action, a.params_digest, a.result, a.ledger_seq, a.created_at
FROM audit_log a
WHERE (
    a.wallet_id = sqlc.arg(wallet_id)::text
    OR EXISTS (
        SELECT 1 FROM agents ag
        WHERE ag.id = a.agent_id AND ag.wallet_id = sqlc.arg(wallet_id)::text
    )
  )
  AND a.created_at >= sqlc.arg(since)::timestamptz
  AND (sqlc.narg(agent_id)::text IS NULL OR a.agent_id = sqlc.narg(agent_id)::text)
  AND a.id > sqlc.arg(after_id)
ORDER BY a.id ASC
LIMIT sqlc.arg(fetch_limit);

-- name: DeleteAuditLogBefore :execrows
DELETE FROM audit_log
WHERE created_at < sqlc.arg(cutoff)::timestamptz;
