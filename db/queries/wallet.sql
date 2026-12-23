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

-- name: GetWalletTopupByPaymentRef :one
-- C2-01: one payment reference is credited at most once globally (the unique
-- index is (rail, payment_ref) WHERE kind='topup'). The top-up path checks
-- this after locking the wallet and after a concurrent unique violation.
SELECT id, wallet_id, region_id, kind, amount::text AS amount, currency,
       rail, payment_ref, ledger_seq, created_at
FROM wallet_topups
WHERE kind = 'topup'
  AND rail = sqlc.arg(rail)::text
  AND payment_ref = sqlc.arg(payment_ref)::text;

-- name: InsertWalletTopup :exec
INSERT INTO wallet_topups (
    id, wallet_id, region_id, kind, amount, currency,
    rail, payment_ref, ledger_seq, created_at
) VALUES (
    $1, $2, $3, 'topup', sqlc.arg(amount)::text::numeric, $4,
    sqlc.arg(rail)::text, sqlc.arg(payment_ref)::text,
    sqlc.arg(ledger_seq)::bigint, sqlc.arg(created_at)::timestamptz
);

-- name: ListWalletTransactions :many
-- C2-05 wallet ledger transaction view: money movements of this wallet's
-- leases/contracts in the wallet's own region, plus recorded top-ups
-- (C2-01 wallet_topups kind='topup' with their wallet.topup ledger seq),
-- newest first by (ledger_seq, id) cursor. Hold/release moves between
-- available and held and are deliberately excluded. The ledger row supplies
-- created_at for charges; top-up rows carry the same created_at as their
-- ledger entry.
SELECT id, kind, amount, currency, created_at, ledger_seq, source_ref
FROM (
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

    UNION ALL

    SELECT t.id,
           t.kind,
           t.amount::text AS amount,
           t.currency,
           t.created_at,
           t.ledger_seq,
           t.id AS source_ref
    FROM wallet_topups t
    JOIN wallets w ON w.id = sqlc.arg(wallet_id)
    WHERE t.wallet_id = w.id
      AND t.region_id = w.region_id
      AND t.currency = w.currency
      AND t.kind = 'topup'
) entries
WHERE (sqlc.narg(from_at)::timestamptz IS NULL OR entries.created_at >= sqlc.narg(from_at)::timestamptz)
  AND (sqlc.narg(to_at)::timestamptz IS NULL OR entries.created_at < sqlc.narg(to_at)::timestamptz)
  AND (sqlc.arg(before_seq)::bigint = 0
       OR entries.ledger_seq < sqlc.arg(before_seq)::bigint
       OR (entries.ledger_seq = sqlc.arg(before_seq)::bigint AND entries.id < sqlc.arg(before_id)::text))
ORDER BY entries.ledger_seq DESC, entries.id DESC
LIMIT sqlc.arg(fetch_limit);
