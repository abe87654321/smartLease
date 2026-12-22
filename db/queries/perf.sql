-- Provider performance billboard queries (docs/PERFORMANCE-BILLBOARD-BUILD.md).
-- perf_samples is append-only: no UPDATE or DELETE of individual rows; the
-- retention delete is the only delete.

-- name: InsertPerfSample :execrows
INSERT INTO perf_samples (
  round_at, request_type, deployment_id, node_id, offer_id, region_id, recipe_id, model,
  outcome, started_at, first_token_ms, total_ms, tokens_in, tokens_out, output_chars,
  http_status, prober
) VALUES (
  sqlc.arg(round_at), sqlc.arg(request_type), sqlc.arg(deployment_id), sqlc.arg(node_id),
  sqlc.arg(offer_id), sqlc.arg(region_id), sqlc.arg(recipe_id), sqlc.arg(model),
  sqlc.arg(outcome), sqlc.arg(started_at), sqlc.narg(first_token_ms), sqlc.narg(total_ms),
  sqlc.narg(tokens_in), sqlc.narg(tokens_out), sqlc.narg(output_chars),
  sqlc.narg(http_status), sqlc.arg(prober)
)
ON CONFLICT (round_at, request_type, deployment_id) DO NOTHING;

-- name: ListOfferDeployments :many
-- Every active pool deployment with what the billboard needs to group it.
-- sellable is the same rule as ListRegionPoolDeploymentsForModel.
SELECT pd.id AS deployment_id, pd.node_id, pd.node_class, pd.region_id, pd.recipe_id, pd.model,
       n.owner_id, lp.display_name,
       (n.status <> 'disabled'
        AND NOT EXISTS (SELECT 1 FROM node_retirements r
                        WHERE r.node_id = n.id AND r.status IN ('notice','retiring')
                          AND r.effective_at > sqlc.arg(now)::timestamptz)
        AND (n.owner_id IS NULL OR COALESCE(lp.status = 'active', false)))::boolean AS sellable,
       dh.up, dh.changed_at AS health_changed_at, dh.checked_at AS health_checked_at
FROM pool_deployments pd
JOIN nodes n ON n.id = pd.node_id
LEFT JOIN lessor_profiles lp ON lp.user_id = n.owner_id
LEFT JOIN deployment_health dh ON dh.deployment_id = pd.id
WHERE pd.status = 'active'
ORDER BY pd.region_id, pd.recipe_id, pd.id;

-- name: ListPerfSamplesForBoard :many
SELECT * FROM perf_samples
WHERE region_id = sqlc.arg(region_id)
  AND recipe_id = sqlc.arg(recipe_id)
  AND request_type = sqlc.arg(request_type)
  AND round_at >= sqlc.arg(since)
ORDER BY round_at, deployment_id;

-- name: GetLatestBoardSnapshot :one
SELECT * FROM board_snapshots
WHERE region_id = sqlc.arg(region_id)
  AND recipe_id = sqlc.arg(recipe_id)
  AND request_type = sqlc.arg(request_type)
ORDER BY id DESC
LIMIT 1;

-- name: InsertBoardSnapshot :one
INSERT INTO board_snapshots (
  region_id, recipe_id, model, request_type, computed_at, window_start,
  settings_version, seed, leader_offer_id, body
) VALUES (
  $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
)
RETURNING id;

-- name: InsertBoardStateIfAbsent :execrows
INSERT INTO board_state (region_id, recipe_id, request_type, updated_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (region_id, recipe_id, request_type) DO NOTHING;

-- name: GetBoardStateForUpdate :one
SELECT region_id, recipe_id, request_type, leader_offer_id, challenger_offer_id,
       challenger_since, updated_at
FROM board_state
WHERE region_id = $1 AND recipe_id = $2 AND request_type = $3
FOR UPDATE;

-- name: UpsertBoardState :execrows
INSERT INTO board_state (
  region_id, recipe_id, request_type, leader_offer_id, challenger_offer_id,
  challenger_since, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (region_id, recipe_id, request_type) DO UPDATE SET
  leader_offer_id = EXCLUDED.leader_offer_id,
  challenger_offer_id = EXCLUDED.challenger_offer_id,
  challenger_since = EXCLUDED.challenger_since,
  updated_at = EXCLUDED.updated_at;

-- name: DeleteOldPerfSamples :execrows
DELETE FROM perf_samples WHERE round_at < sqlc.arg(before);

-- name: DeleteOldBoardSnapshots :execrows
-- A snapshot named by an audit trail row or a session is evidence: keep it.
-- B5-11 adds the route_changes and token_sessions references.
DELETE FROM board_snapshots b
WHERE b.computed_at < sqlc.arg(before)
  AND NOT EXISTS (SELECT 1 FROM board_changes c WHERE c.snapshot_before = b.id)
  AND NOT EXISTS (SELECT 1 FROM board_changes c WHERE c.snapshot_after = b.id)
  AND NOT EXISTS (SELECT 1 FROM route_changes r WHERE r.board_snapshot_id = b.id)
  AND NOT EXISTS (SELECT 1 FROM token_sessions s WHERE s.board_snapshot_id = b.id);

-- name: ListOfferProvidersForVariant :many
-- B5-11 route trail read support: resolve an offer id (computed in Go from
-- region + recipe + owner, perf.OfferID) to the provider display name. All
-- deployments of the variant (including disabled ones) are considered so an
-- old trail row keeps its provider name; lessor display names are third-party
-- text (untrusted: true in every API response).
SELECT DISTINCT n.owner_id, COALESCE(lp.display_name, '')::text AS display_name
FROM pool_deployments pd
JOIN nodes n ON n.id = pd.node_id
LEFT JOIN lessor_profiles lp ON lp.user_id = n.owner_id
WHERE pd.region_id = sqlc.arg(region_id)
  AND pd.recipe_id = sqlc.arg(recipe_id)
ORDER BY n.owner_id;

-- name: ListDeploymentsForPerfHealth :many
-- Active pool deployments with present health and the latest chat failure
-- signals needed by perf.NextHealth (§5.5). health_known=false means there is
-- no deployment_health row yet (unknown: treated as up, not ranked).
SELECT pd.id AS deployment_id, pd.node_id, pd.region_id, pd.recipe_id, pd.model,
       (dh.deployment_id IS NOT NULL)::boolean AS health_known,
       dh.up, dh.misses, dh.hits, dh.changed_at, dh.checked_at,
       COALESCE((
         SELECT ps.outcome IN ('http_5xx','timeout','broken_stream','connect_error')
         FROM perf_samples ps
         WHERE ps.deployment_id = pd.id AND ps.request_type = 'chat'
         ORDER BY ps.round_at DESC, ps.id DESC
         LIMIT 1
       ), false)::boolean AS last_chat_failed,
       COALESCE((
         SELECT bool_and(ps.outcome IN ('http_5xx','timeout','broken_stream','connect_error'))
         FROM (
           SELECT outcome FROM perf_samples
           WHERE deployment_id = pd.id AND request_type = 'chat'
           ORDER BY round_at DESC, id DESC
           LIMIT 2
         ) ps
         HAVING count(*) = 2
       ), false)::boolean AS last_two_chat_failed
FROM pool_deployments pd
LEFT JOIN deployment_health dh ON dh.deployment_id = pd.id
WHERE pd.status = 'active'
ORDER BY pd.id;

-- name: GetDeploymentHealth :one
SELECT deployment_id, up, misses, hits, changed_at, checked_at
FROM deployment_health
WHERE deployment_id = $1;

-- name: UpsertDeploymentHealth :execrows
INSERT INTO deployment_health (
  deployment_id, up, misses, hits, changed_at, checked_at
) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (deployment_id) DO UPDATE SET
  up = EXCLUDED.up,
  misses = EXCLUDED.misses,
  hits = EXCLUDED.hits,
  changed_at = EXCLUDED.changed_at,
  checked_at = EXCLUDED.checked_at;
