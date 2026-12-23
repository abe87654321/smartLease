-- Wallet reads and top-up credit.

-- name: GetWalletByID :one
SELECT id, user_id, region_id, currency, balance::text AS balance, held::text AS held
FROM wallets
WHERE id = $1;

-- name: GetWalletByIDForUpdate :one
SELECT id, user_id, region_id, currency, balance::text AS balance, held::text AS held
FROM wallets
WHERE id = $1
FOR UPDATE;

-- name: UpdateWalletBalance :one
UPDATE wallets
SET balance = sqlc.arg(balance)::text::numeric
WHERE id = $1
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;

-- name: ListWalletTransactions :many
-- C2-05 wallet ledger transaction view: money movements of this wallet's
-- leases/contracts in the wallet's own region, newest first by
-- (ledger_seq, id) cursor. Hold/release moves between available and held and
-- are deliberately excluded. The ledger row supplies created_at and the
-- source ref (lease/contract id); topup rows join this once C2-01 records
-- topups in the ledger.
SELECT c.id,
       c.kind,
       c.amount::text AS amount,
       c.currency,
       le.created_at,
       c.ledger_seq,
       le.ref_id AS source_ref
FROM charges c
JOIN wallets w ON w.id = sqlc.arg(wallet_id)
JOIN ledger_entries le ON le.region_id = w.region_id AND le.seq = c.ledger_seq
LEFT JOIN leases l ON l.id = c.lease_id
LEFT JOIN contracts ct ON ct.id = c.contract_id
WHERE c.kind IN ('rental_hour','usage','credit','refund','plan_purchase')
  AND c.currency = w.currency
  AND ((l.wallet_id = w.id) OR (ct.wallet_id = w.id))
  AND (sqlc.narg(from_at)::timestamptz IS NULL OR le.created_at >= sqlc.narg(from_at)::timestamptz)
  AND (sqlc.narg(to_at)::timestamptz IS NULL OR le.created_at < sqlc.narg(to_at)::timestamptz)
  AND (sqlc.arg(before_seq)::bigint = 0
       OR c.ledger_seq < sqlc.arg(before_seq)::bigint
       OR (c.ledger_seq = sqlc.arg(before_seq)::bigint AND c.id < sqlc.arg(before_id)::text))
ORDER BY c.ledger_seq DESC, c.id DESC
LIMIT sqlc.arg(fetch_limit);
