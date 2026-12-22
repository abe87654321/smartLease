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
