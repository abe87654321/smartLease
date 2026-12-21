-- C-6 user-run benchmarks (B4-04, DESIGN.md §0.4, IMPLEMENTATION.md §6.20).
--
-- A submission is a measured result for an EXISTING node class + recipe +
-- method; the platform validates it against its own catalog and processes it
-- through the BenchmarkRunner interface (the B4 stub records WITHOUT
-- executing — no model download, no execution of untrusted input).
--
-- Immutability: the benchmark RECORD is append-only (table-local, the ledger
-- principle) — there is deliberately NO UPDATE or DELETE statement for the
-- benchmarks table anywhere in this directory; a correction is a NEW record
-- with a newer measured_at (the router reads the FRESHEST admitted record,
-- §6.18). The submission row IS mutable by design (its status walks
-- submitted -> validated -> recorded | rejected through one-way guarded
-- updates). SI-42 pins the absence of UPDATE/DELETE benchmarks statements.

-- name: GetBenchmarkNode :one
-- The node a benchmark claims to have run on, for the consent gate
-- (owner-submission = the node is the acting owner's OR a platform node;
-- region-scoped to the acting principal's wallet region — a cross-region or
-- foreign node is the no-oracle 404 at the service).
SELECT n.id, n.region_id, n.owner_id, n.node_class, n.status
FROM nodes n
WHERE n.id = $1;

-- name: GetWalletRegion :one
-- The acting principal's wallet region (the hard-rule-10 scope of the
-- consent gate).
SELECT w.region_id
FROM wallets w
WHERE w.id = $1;

-- name: GetWalletOwner :one
-- The acting principal's wallet owner (the users row — the consent identity
-- of an owner submission; decision L, as in the lessor service).
SELECT w.user_id
FROM wallets w
WHERE w.id = $1;

-- name: UpsertRecipeFromCatalog :exec
-- The benchmark_submissions.recipe_id foreign key points at the platform
-- recipes registry (0005): the store keeps that registry in sync FROM THE
-- CATALOG at submission time (the service validated the recipe against the
-- in-memory catalog first — only catalog-valid recipes ever reach the DB).
-- DO NOTHING: an existing registry row is never rewritten.
INSERT INTO recipes (id, model, quant, engine, engine_image, engine_version, mem_required_gb)
VALUES ($1, $2, $3, $4, $5, $6, sqlc.arg(mem_required_gb)::text::numeric)
ON CONFLICT (id) DO NOTHING;

-- name: InsertBenchmarkSubmission :exec
-- The submission row (status 'submitted' at insert; the runner result walks
-- it forward with the guarded updates below). owner_id NULL = platform-run
-- (the node has no owner); reject_reason is server-built and allow-listed
-- (never free text — hard rule 7). decode/ttft are exact decimal strings
-- cast to numeric (hard rule 1: never a float).
INSERT INTO benchmark_submissions (
    id, owner_id, node_id, node_class, recipe_id, method, ctx_in,
    decode_tok_s, ttft_ms, status, created_at, updated_at
) VALUES (
    $1, sqlc.narg('owner_id'), $2, $3, $4, $5, $6,
    sqlc.narg('decode_tok_s')::text::numeric,
    sqlc.narg('ttft_ms')::text::numeric,
    'submitted', $7, $7
);

-- name: MarkBenchmarkSubmissionValidated :execrows
-- Guarded one-way transition (one winner): the runner validated the
-- submission. A concurrent transition or a stale rerun matches 0 rows.
UPDATE benchmark_submissions
SET status = 'validated', updated_at = $2
WHERE id = $1 AND status = 'submitted';

-- name: MarkBenchmarkSubmissionRecorded :execrows
-- Guarded one-way transition (one winner): the immutable benchmark record
-- was written. Only from 'submitted' or 'validated' (a crashed attempt
-- after Validate re-enters; a terminal 'rejected' never re-opens).
UPDATE benchmark_submissions
SET status = 'recorded', updated_at = $2
WHERE id = $1 AND status IN ('submitted','validated');

-- name: MarkBenchmarkSubmissionRejected :execrows
-- Guarded one-way transition (one winner): the runner could not validate
-- the submission. reject_reason is one of the allow-listed server codes
-- (benchmarks.RejectReason*); free text never reaches the column.
UPDATE benchmark_submissions
SET status = 'rejected', reject_reason = $3, updated_at = $2
WHERE id = $1 AND status IN ('submitted','validated');

-- name: InsertBenchmarkRecord :exec
-- The immutable benchmark RECORD (0028 extension): engine_image +
-- engine_version pinned from the recipe (C-4: a benchmark is always "on
-- exactly this engine"), node_id the node it ran on, source platform|owner.
-- APPEND-ONLY: no UPDATE/DELETE exists for this table — a correction is a
-- new row with a newer measured_at.
INSERT INTO benchmarks (
    id, node_class, recipe_id, engine_image, engine_version, method,
    ctx_in, decode_tok_s, ttft_ms, measured_at, node_id, source
) VALUES (
    $1, $2, $3, $4, $5, $6, $7,
    sqlc.arg('decode_tok_s')::text::numeric,
    sqlc.arg('ttft_ms')::text::numeric,
    $8, sqlc.narg('node_id'), $9
);

-- name: ListBenchmarkRecords :many
-- Every recorded benchmark (the platform seed rows and the owner-submitted
-- records), deterministic order for the catalog listing and the router's
-- ranking seam. decode/ttft come back as exact decimal strings (hard rule
-- 1: never float). node_id NULL = platform seed.
SELECT id, node_class, recipe_id, engine_image, engine_version, method,
       ctx_in, decode_tok_s::text AS decode_tok_s, ttft_ms::text AS ttft_ms,
       measured_at, node_id, source
FROM benchmarks
ORDER BY id;
