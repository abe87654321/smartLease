-- Flow token contract queries (IMPLEMENTATION.md §6.11). Flow/plan contracts
-- own wallet/agent/region directly and carry no lease (migration 0022);
-- lease contracts keep the lease.sql queries (kind fixed to 'lease').

-- name: InsertFlowContract :exec
-- B1 inserts flow contracts only; the kind literal stays explicit so the
-- 0022 owner invariants (kind <-> lease_id XOR) are enforced by the schema.
-- Every parameter is a named arg (no mixed positional $n) so the column
-- binding reads unambiguously.
INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
VALUES (sqlc.arg(id), NULL, 'flow', sqlc.arg(wallet_id), sqlc.arg(agent_id), sqlc.arg(region_id), sqlc.arg(body)::text::jsonb, sqlc.arg(body_hash));

-- name: GetTokenContract :one
SELECT id, kind, lease_id, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE id = $1 AND kind IN ('flow','plan');

-- name: GetTokenContractForUpdate :one
SELECT id, kind, lease_id, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE id = $1 AND kind IN ('flow','plan')
FOR UPDATE;

-- name: UpdateTokenContractSigned :execrows
-- Token contracts have no lease row to transition: signing is detected from
-- the signature columns, and the guard keeps re-signing fail-closed.
UPDATE contracts
SET lessee_sig = $2, lessor_sig = $3, ledger_seq = $4
WHERE id = $1
  AND kind IN ('flow','plan')
  AND lessee_sig IS NULL AND lessor_sig IS NULL AND ledger_seq IS NULL;

-- name: InsertTokenSession :exec
-- Session resolution (B1-07): the row stores the SHA-256 hash of the
-- `qls_` session key plus last4 only (session_key_hash UNIQUE, 0022). The
-- plaintext key exists in exactly one API response; this column set has no
-- field that could hold it.
INSERT INTO token_sessions (
    id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9
);
