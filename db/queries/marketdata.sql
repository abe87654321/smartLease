-- C-7 market-data feed (B4-04, DESIGN.md §0.4, IMPLEMENTATION.md §6.20).
--
-- market_price_refs is REFERENCE DATA ONLY: the comparison report cites the
-- newest version per (region, model) within MARKET_DATA_MAX_AGE_DAYS, and
-- the public catalog endpoint lists the region's newest entry per model.
-- BILLING NEVER READS THIS TABLE (it reads the signed contract's pinned
-- prices — the A0 money invariant). SI-42 pins that the ONLY readers are
-- this file and db/queries/comparison.sql (GetNewestMarketPriceRef).
--
-- Versioning: one import writes ONE new immutable version per (region,
-- model) pair present in the snapshot (version = MAX+1 for that pair,
-- computed inside the import transaction); existing versions are NEVER
-- mutated — there is deliberately no UPDATE or DELETE statement for
-- market_price_refs anywhere in this directory.

-- name: GetMarketPriceRefVersion :one
-- The pair's current highest version (0 when the pair has no entry yet).
SELECT COALESCE(MAX(version), 0)::int AS version
FROM market_price_refs
WHERE region_id = $1 AND model = $2;

-- name: InsertMarketPriceRef :exec
-- One row of one import version. prices are exact decimal strings cast to
-- numeric (hard rule 1: never a float); the UNIQUE (version, region_id,
-- model) constraint makes a concurrent import of the same version a hard
-- failure (one writer at a time — the worker tick holds the
-- worker:marketdata.import advisory lock).
INSERT INTO market_price_refs (
    id, version, source, as_of, region_id, model, price_in_1k, price_out_1k, imported_at
) VALUES (
    $1, $2, $3, $4, $5, $6,
    sqlc.arg('price_in_1k')::text::numeric,
    sqlc.arg('price_out_1k')::text::numeric,
    $7
);

-- name: ListRegionLatestMarketPriceRefs :many
-- The region's newest entry PER MODEL (the public catalog read): for each
-- model with at least one entry, the row at that model's own highest
-- version (versions are per-pair, so different models may carry different
-- versions — every row cites its own version/source/as_of). Exact decimal
-- strings (hard rule 1).
SELECT mpr.id, mpr.version, mpr.source, mpr.as_of, mpr.model,
       mpr.price_in_1k::text AS price_in_1k,
       mpr.price_out_1k::text AS price_out_1k,
       mpr.imported_at
FROM market_price_refs mpr
JOIN (
    SELECT mpr2.model, MAX(mpr2.version) AS version
    FROM market_price_refs AS mpr2
    WHERE mpr2.region_id = $1
    GROUP BY mpr2.model
) latest ON latest.model = mpr.model AND latest.version = mpr.version
WHERE mpr.region_id = $1
ORDER BY mpr.model;
