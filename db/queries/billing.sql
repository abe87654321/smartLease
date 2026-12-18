-- Billing hold reservation queries (inside the caller's transaction).

-- name: ReserveWalletHold :one
UPDATE wallets
SET balance = balance - sqlc.arg(amount)::text::numeric,
    held = held + sqlc.arg(amount)::text::numeric
WHERE id = $1
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;

-- name: InsertHold :exec
INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status)
VALUES ($1, $2, $3, sqlc.arg(amount)::text::numeric, $4, $5, $6, 'open');
