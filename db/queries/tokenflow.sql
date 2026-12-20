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

-- name: LockTokenContractForSession :one
-- Session resolution (B1-07 fix): re-verify the token contract under a row
-- lock INSIDE the session transaction. The pre-transaction pool key lookup
-- is an unlocked snapshot; revocation and rotation commit their state
-- changes to rows this transaction must see under lock, or a live session
-- could be created for an already-revoked key (DESIGN.md §3.5: no new
-- sessions resolve once the key is revoked/expired). The lock order matches
-- the revocation path (contracts row before endpoint_keys row; revocation
-- additionally takes the agents row in between, which this path never
-- touches), so concurrent CreateSession and RevokePoolKey transactions
-- cannot form a lock-wait cycle.
SELECT id, kind, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE id = $1 AND kind IN ('flow','plan')
FOR UPDATE;

-- name: LockPoolKeyForSession :one
-- The pool key row under lock: pool scope, bound to the contract, not
-- revoked, not expired — the same predicates as the unlocked lookup, taken
-- under the row lock so a concurrent RevokePoolKey (or rotation expiry)
-- cannot commit between the lookup and the session insert. Any mismatch is
-- a no-row: generic failure, no existence oracle. The selected columns are
-- re-asserted in Go so a future edit cannot silently drop a predicate.
SELECT id, contract_id, scope_kind, revoked_at, expires_at
FROM endpoint_keys
WHERE id = $1
  AND scope_kind IN ('flow','plan')
  AND contract_id = $2
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > $3::timestamptz)
FOR UPDATE;

-- name: GetTokenSessionByContractAndID :one
-- B1-08 ingest validation: a usage batch's session_id must resolve to a
-- token_sessions row of its contract. Expired and revoked sessions are
-- accepted at billing time (DECISIONS B1-06(5)): the usage was metered while
-- the key was valid, so it is legitimate consumption.
SELECT id, contract_id, pool_key_id, deployment_id, region_id, created_at, expires_at, revoked_at
FROM token_sessions
WHERE contract_id = $1
  AND id = $2;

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
