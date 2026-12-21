-- +goose Up
-- +goose StatementBegin
-- v1.2 Tier 4 (migration 0028_routing_benchmarks.sql): C-6 user-run
-- benchmark submissions + the immutable benchmark record extension + the
-- C-7 market-data reference prices (IMPLEMENTATION.md §5, DESIGN.md §0.4).
--
-- Applied in B4-03 (BEFORE 0029) so the goose version order stays
-- chronological on a fresh database (0001..0029): the B4-03 comparison
-- report reads market_price_refs (the C-7 baseline feed — reference data
-- only, NEVER a billing input), and B4-04 adds the C-6/C-7 services and
-- endpoints on top of this schema.
--
-- C-6: user-run benchmark SUBMISSIONS (the platform validates + records).
-- A submission is a measured result for an EXISTING node class + recipe +
-- method; the platform validates it against the catalog (recipe, engine
-- image/version, ctx, method) and processes it through the BenchmarkRunner
-- interface (stub in B4: records without executing — no model download,
-- no execution of untrusted input, no arbitrary code).
CREATE TABLE benchmark_submissions (
  id text PRIMARY KEY,                              -- 'bsm_…'
  owner_id text REFERENCES users,                   -- NULL = platform-run
  node_id text REFERENCES nodes,                    -- the node it ran on
  node_class text NOT NULL,
  recipe_id text NOT NULL REFERENCES recipes,
  method text NOT NULL,                             -- the catalog method (e.g. 'vllm-bench-serving')
  ctx_in int NOT NULL CHECK (ctx_in > 0),
  decode_tok_s numeric,                             -- measured, exact decimal (never float)
  ttft_ms numeric,                                  -- measured, exact decimal
  status text NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted','validated','recorded','rejected')),
  reject_reason text,                               -- server-built, allow-listed (no free text)
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE INDEX benchmark_submissions_owner_idx ON benchmark_submissions (owner_id, created_at);
CREATE INDEX benchmark_submissions_class_recipe_idx ON benchmark_submissions (node_class, recipe_id, created_at);

-- C-6: the immutable benchmark RECORD extends the 0020 benchmarks table:
-- one row per recorded measurement; the router only READS it (freshness-
-- gated, §6.18); no UPDATE/DELETE query exists for recorded rows — a
-- correction is a NEW record (append-only principle, table-local).
ALTER TABLE benchmarks
  ADD COLUMN engine_image text NOT NULL DEFAULT 'vllm/vllm-openai',
  ADD COLUMN node_id text,                          -- the node it ran on (NULL = platform seed)
  ADD COLUMN source text NOT NULL DEFAULT 'platform' CHECK (source IN ('platform','owner'));
-- (0020 seed rows keep source='platform'; owner-submitted records require
-- the platform's validation gate + owner consent, §6.20)

-- C-7: versioned market-data REFERENCE PRICES (stubbed source in B4 — no
-- live scraping, no live API keys). One version is an immutable import
-- snapshot; a new import writes a new version (+ market_data.updated event),
-- never mutating an existing one. REFERENCE DATA ONLY — never a billing
-- input (billing keeps reading the signed contract's pinned prices).
CREATE TABLE market_price_refs (
  id text PRIMARY KEY,                              -- 'mpr_…'
  version int NOT NULL CHECK (version >= 1),
  source text NOT NULL,                             -- e.g. 'official-api-prices-2026-12' (untrusted: true in output)
  as_of timestamptz NOT NULL,                       -- the data's as-of date (cited by reports)
  region_id text NOT NULL REFERENCES regions,
  model text NOT NULL,
  price_in_1k numeric(20,6) NOT NULL CHECK (price_in_1k >= 0),
  price_out_1k numeric(20,6) NOT NULL CHECK (price_out_1k >= 0),
  imported_at timestamptz NOT NULL,
  UNIQUE (version, region_id, model)
);
CREATE INDEX market_price_refs_region_model_idx ON market_price_refs (region_id, model, version DESC);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse 0028 cleanly (IMPLEMENTATION.md §5): the new tables are dropped
-- with their rows and indexes, and the additive benchmarks columns are
-- dropped (guarded — a plain drop never touches money rows: market_price_refs
-- is reference data, benchmark_submissions/benchmarks are ranking inputs,
-- never billing inputs).
DROP INDEX IF EXISTS market_price_refs_region_model_idx;
DROP TABLE IF EXISTS market_price_refs;
ALTER TABLE benchmarks
  DROP COLUMN IF EXISTS source,
  DROP COLUMN IF EXISTS node_id,
  DROP COLUMN IF EXISTS engine_image;
DROP INDEX IF EXISTS benchmark_submissions_class_recipe_idx;
DROP INDEX IF EXISTS benchmark_submissions_owner_idx;
DROP TABLE IF EXISTS benchmark_submissions;
-- +goose StatementEnd
