-- Append-only regional ledger queries.

-- name: RegionExists :one
SELECT EXISTS (SELECT 1 FROM regions WHERE id = $1);

-- Serialize appends per region, including the first (genesis) entry where
-- there is no existing ledger row to lock.
-- name: LockLedgerRegion :exec
SELECT pg_advisory_xact_lock(hashtextextended('ledger:' || sqlc.arg(region_id)::text, 0));

-- name: GetLastLedgerEntryForUpdate :one
-- B3-02: selects the full ledger row (owner_id, 0024) so the result maps to the LedgerEntry model.
SELECT region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id
FROM ledger_entries
WHERE region_id = $1
ORDER BY seq DESC
LIMIT 1
FOR UPDATE;

-- name: GetLedgerEntryBySeq :one
SELECT region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id
FROM ledger_entries
WHERE region_id = $1 AND seq = $2;

-- name: ListRegionIDs :many
SELECT id FROM regions ORDER BY id;

-- name: GetLedgerTailSeq :one
SELECT COALESCE(MAX(seq), 0)::bigint AS tail_seq
FROM ledger_entries
WHERE region_id = $1;

-- name: ListLedgerEntries :many
SELECT region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id
FROM ledger_entries
WHERE region_id = $1 AND seq >= $2 AND seq <= $3
ORDER BY seq ASC;

-- name: InsertLedgerEntry :exec
INSERT INTO ledger_entries (
    region_id, seq, kind, ref_id, body, prev_hash, hash, created_at
) VALUES (
    $1, $2, $3, $4, sqlc.arg(body)::text::jsonb, $5, $6, $7
);
