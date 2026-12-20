-- Billing hold reservation queries (inside the caller's transaction).

-- name: ReserveWalletHold :one
UPDATE wallets
SET balance = balance - sqlc.arg(amount)::text::numeric,
    held = held + sqlc.arg(amount)::text::numeric
WHERE id = $1
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;

-- name: InsertHold :exec
INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status, period_days)
VALUES ($1, $2, $3, sqlc.arg(amount)::text::numeric, $4, $5, $6, 'open', sqlc.arg(period_days));

-- name: ListActiveLeasesForBilling :many
-- v1.2 C-1: suspended leases keep billing (at the retention rate, no TOU).
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at
FROM leases
WHERE state IN ('active', 'expiring', 'suspended')
  AND period_start IS NOT NULL
  AND period_end IS NOT NULL
  AND period_start < sqlc.arg(now)::timestamptz
ORDER BY id;

-- name: ListOpenHoldsByLeaseIDForUpdate :many
SELECT id, lease_id, wallet_id, amount::text AS amount, captured::text AS captured,
       currency, period_start, period_end, status, period_days
FROM holds
WHERE lease_id = $1 AND status = 'open'
ORDER BY period_start ASC, id ASC
FOR UPDATE;

-- name: ListRentalChargeWindows :many
SELECT window_start
FROM charges
WHERE lease_id = $1 AND kind = 'rental_hour'
ORDER BY window_start;

-- name: ListPlatformDownSlaWindowsForLease :many
-- C-5 (DESIGN.md §4.3): platform probe samples with up=false in [from, to).
-- Billing matches each sample against the computed charge windows
-- [window_start, window_end); a window with at least one such sample is not
-- billed. Client samples never suppress billing.
SELECT at
FROM sla_samples
WHERE lease_id = $1
  AND source = 'platform'
  AND up = FALSE
  AND at >= sqlc.arg(window_start)::timestamptz
  AND at < sqlc.arg(window_end)::timestamptz
ORDER BY at;

-- name: InsertCharge :exec
-- Exactly-one owner (0022 CHECK): lease charges carry lease_id with a NULL
-- contract_id; flow contract charges (B1-08) carry contract_id with a NULL
-- lease_id.
INSERT INTO charges (id, lease_id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
VALUES ($1, $2, sqlc.narg(contract_id), $3, sqlc.arg(amount)::text::numeric, $4, $5, $6, $7);

-- name: AddHoldCaptured :execrows
UPDATE holds
SET captured = captured + sqlc.arg(amount)::text::numeric
WHERE id = $1
  AND status = 'open'
  AND captured + sqlc.arg(amount)::text::numeric <= amount;

-- name: CloseHold :execrows
UPDATE holds
SET status = CASE WHEN captured >= amount THEN 'captured' ELSE 'released' END
WHERE id = $1 AND status = 'open';

-- name: CaptureWalletHeld :one
UPDATE wallets
SET held = held - sqlc.arg(amount)::text::numeric
WHERE id = $1 AND held >= sqlc.arg(amount)::text::numeric
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;

-- name: ReleaseWalletHeld :one
UPDATE wallets
SET held = held - sqlc.arg(amount)::text::numeric,
    balance = balance + sqlc.arg(amount)::text::numeric
WHERE id = $1 AND held >= sqlc.arg(amount)::text::numeric
RETURNING id, user_id, region_id, currency, balance::text AS balance, held::text AS held;
