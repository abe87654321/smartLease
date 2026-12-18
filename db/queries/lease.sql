-- Lease drafts, contracts, confirmations and signing queries.

-- name: GetLeaseAgentContext :one
SELECT a.id, a.wallet_id, a.display_name, a.key_fp, a.pubkey, a.status,
       w.user_id, w.region_id, w.currency
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1;

-- name: GetLeaseAgentContextForUpdate :one
SELECT a.id, a.wallet_id, a.display_name, a.key_fp, a.pubkey, a.status,
       w.user_id, w.region_id, w.currency
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1
FOR UPDATE OF a;

-- name: GetLeaseByID :one
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at
FROM leases
WHERE id = $1;

-- name: GetLeaseByIDForUpdate :one
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at
FROM leases
WHERE id = $1
FOR UPDATE;

-- name: InsertLease :exec
INSERT INTO leases (
    id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
    period_start, period_end, version, confirmation_id, created_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
);

-- name: MarkLeaseSigned :execrows
UPDATE leases
SET state = 'signed', version = version + 1
WHERE id = $1 AND state = 'draft' AND version = $2;

-- name: TransitionLeaseState :execrows
UPDATE leases
SET state = $2, version = version + 1
WHERE id = $1 AND state = $3 AND version = $4;

-- name: InsertContract :exec
INSERT INTO contracts (id, lease_id, body, body_hash)
VALUES ($1, $2, sqlc.arg(body)::text::jsonb, $3);

-- name: GetContractByLeaseIDForUpdate :one
SELECT id, lease_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE lease_id = $1
FOR UPDATE;

-- name: UpdateContractSigned :execrows
UPDATE contracts
SET lessee_sig = $2, lessor_sig = $3, ledger_seq = $4
WHERE id = $1 AND lessee_sig IS NULL AND lessor_sig IS NULL AND ledger_seq IS NULL;

-- name: InsertLeaseConfirmation :exec
INSERT INTO confirmations (
    id, agent_id, kind, subject, subject_hash, status, deadline, created_at
) VALUES (
    $1, $2, 'create_lease', sqlc.arg(subject)::text::jsonb, $3, 'pending', $4, $5
);

-- name: ConsumeLeaseConfirmation :execrows
UPDATE confirmations
SET status = 'consumed'
WHERE id = $1
  AND agent_id = $2
  AND kind = 'create_lease'
  AND status = 'approved';
