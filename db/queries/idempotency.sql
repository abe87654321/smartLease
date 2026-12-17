-- Per-agent idempotency records (DESIGN.md §7 rule 5, IMPLEMENTATION.md §5).

-- name: GetIdempotency :one
SELECT agent_id, key, request_hash, response_status, response_body, created_at
FROM idempotency
WHERE agent_id = $1 AND key = $2;

-- name: InsertIdempotency :execrows
INSERT INTO idempotency (agent_id, key, request_hash, created_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (agent_id, key) DO NOTHING;

-- name: CompleteIdempotency :execrows
UPDATE idempotency
SET response_status = sqlc.arg(response_status),
    response_body = sqlc.narg(response_body)::text::jsonb
WHERE agent_id = $1 AND key = $2
  AND response_status IS NULL;

-- name: DeleteIdempotency :execrows
DELETE FROM idempotency
WHERE agent_id = $1 AND key = $2
  AND created_at = sqlc.arg(created_at);

-- name: DeleteExpiredIdempotency :execrows
DELETE FROM idempotency
WHERE created_at < sqlc.arg(cutoff);
