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
