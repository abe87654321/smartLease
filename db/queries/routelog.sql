-- Audit trail of provider changes (docs/PERFORMANCE-BILLBOARD-BUILD.md).
-- Append-only: this file must never contain an UPDATE or DELETE of
-- route_changes or board_changes.

-- name: InsertBoardChange :one
INSERT INTO board_changes (
  region_id, recipe_id, model, request_type, kind, offer_id, from_value, to_value,
  reason_code, reason_text, reason_params, snapshot_before, snapshot_after, created_at
) VALUES (
  sqlc.arg(region_id), sqlc.arg(recipe_id), sqlc.arg(model), sqlc.arg(request_type),
  sqlc.arg(kind), sqlc.narg(offer_id), sqlc.narg(from_value), sqlc.narg(to_value),
  sqlc.arg(reason_code), sqlc.arg(reason_text), sqlc.arg(reason_params),
  sqlc.narg(snapshot_before), sqlc.arg(snapshot_after), sqlc.arg(created_at)
)
RETURNING id;

-- name: ListBoardChanges :many
SELECT * FROM board_changes
WHERE region_id = sqlc.arg(region_id)
  AND model = sqlc.arg(model)
  AND request_type = sqlc.arg(request_type)
  AND (sqlc.arg(before_id)::bigint = 0 OR id < sqlc.arg(before_id)::bigint)
ORDER BY id DESC
LIMIT sqlc.arg(fetch_limit);

-- name: InsertRouteChange :one
INSERT INTO route_changes (
  contract_id, wallet_id, region_id, kind, actor_kind, actor_id,
  from_offer_id, to_offer_id, before, after,
  reason_code, reason_text, reason_params, note, session_id, board_snapshot_id, created_at
) VALUES (
  sqlc.arg(contract_id), sqlc.arg(wallet_id), sqlc.arg(region_id), sqlc.arg(kind),
  sqlc.arg(actor_kind), sqlc.narg(actor_id), sqlc.narg(from_offer_id), sqlc.narg(to_offer_id),
  sqlc.narg(before), sqlc.narg(after), sqlc.arg(reason_code), sqlc.arg(reason_text),
  sqlc.arg(reason_params), sqlc.narg(note), sqlc.narg(session_id), sqlc.narg(board_snapshot_id),
  sqlc.arg(created_at)
)
RETURNING id;

-- name: ListRouteChanges :many
-- Newest first. wallet_id is always filtered, so another wallet's contract
-- returns no rows.
SELECT * FROM route_changes
WHERE wallet_id = sqlc.arg(wallet_id)
  AND contract_id = sqlc.arg(contract_id)
  AND (sqlc.arg(before_id)::bigint = 0 OR id < sqlc.arg(before_id)::bigint)
ORDER BY id DESC
LIMIT sqlc.arg(fetch_limit);

-- name: GetPreviousSessionOffer :one
-- Call it inside the session transaction, after LockTokenContractForSession.
SELECT ts.offer_id, ts.deployment_id
FROM token_sessions ts
WHERE ts.contract_id = $1 AND ts.offer_id IS NOT NULL
ORDER BY ts.created_at DESC, ts.id DESC
LIMIT 1;
