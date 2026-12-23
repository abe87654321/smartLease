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

-- name: GetBoardSnapshotByID :one
-- B5-14 history: open the stored ranking referenced by a route_changes row.
SELECT * FROM board_snapshots
WHERE id = $1;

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

-- name: ListLatestBoardSnapshotsForModel :many
-- B5-09 read API: the newest snapshot per recipe (variant) for one model +
-- region + request type. An empty recipe_id returns every variant.
SELECT DISTINCT ON (recipe_id)
       id, region_id, recipe_id, model, request_type, computed_at, window_start,
       settings_version, seed, leader_offer_id, body
FROM board_snapshots
WHERE region_id = sqlc.arg(region_id)
  AND model = sqlc.arg(model)
  AND request_type = sqlc.arg(request_type)
  AND (sqlc.arg(recipe_id)::text = '' OR recipe_id = sqlc.arg(recipe_id)::text)
ORDER BY recipe_id, id DESC;

-- name: ListAccountProviderHours :many
-- C3-02 Models page: 24 hourly bars per offer from the board window. Only
-- the counted outcomes (Appendix B3) are counted; draining/cap_reached/
-- client_error/platform_error produce no check row.
SELECT offer_id,
       floor(extract(epoch FROM round_at - sqlc.arg(since)::timestamptz) / 3600)::int AS hour_index,
       count(*) FILTER (WHERE outcome IN ('ok','short_output','http_5xx','too_busy','timeout','broken_stream','connect_error'))::int AS checks,
       count(*) FILTER (WHERE outcome IN ('http_5xx','too_busy','timeout','broken_stream','connect_error'))::int AS failures
FROM perf_samples
WHERE region_id = sqlc.arg(region_id)::text
  AND recipe_id = sqlc.arg(recipe_id)::text
  AND request_type = 'chat'
  AND round_at >= sqlc.arg(since)::timestamptz
  AND round_at < sqlc.arg(since)::timestamptz + interval '24 hours'
GROUP BY offer_id, hour_index
ORDER BY offer_id, hour_index;

-- name: ListPerfSamplesForOfferEvidence :many
-- B5-09 evidence read: checks for one offer inside the board window, oldest
-- first with an id cursor. Deployment/node ids stay internal for label
-- mapping; probe identity is deliberately not selected.
SELECT id, round_at, started_at, deployment_id, outcome, first_token_ms, total_ms
FROM perf_samples
WHERE offer_id = sqlc.arg(offer_id)
  AND region_id = sqlc.arg(region_id)
  AND recipe_id = sqlc.arg(recipe_id)
  AND request_type = sqlc.arg(request_type)
  AND round_at >= sqlc.arg(since)::timestamptz
  AND round_at <= sqlc.arg(until)::timestamptz
  AND id > sqlc.arg(after_id)
ORDER BY id ASC
LIMIT sqlc.arg(fetch_limit);

-- name: ListWalletMarketContracts :many
-- B5-09 caller context: the wallet's signed token contracts for one model,
-- with the saved pinned choice and the latest session offer (if any). Used
-- only to decide the per-caller current/recommendation/switch fields.
SELECT ct.id,
       COALESCE(ct.body->'workload'->>'recipe_id', '')::text AS recipe_id,
       COALESCE(rp.offer_id, '')::text AS preference_offer_id,
       rp.updated_at AS preference_updated_at,
       COALESCE(ts.offer_id, '')::text AS session_offer_id,
       ts.created_at AS session_offer_at
FROM contracts ct
LEFT JOIN route_preferences rp ON rp.contract_id = ct.id
LEFT JOIN LATERAL (
  SELECT offer_id, created_at
  FROM token_sessions
  WHERE contract_id = ct.id AND offer_id IS NOT NULL
  ORDER BY created_at DESC, id DESC
  LIMIT 1
) ts ON true
WHERE ct.wallet_id = sqlc.arg(wallet_id)
  AND ct.region_id = sqlc.arg(region_id)
  AND ct.kind IN ('flow','plan')
  AND ct.lessee_sig IS NOT NULL
  AND ct.lessor_sig IS NOT NULL
  AND ct.ledger_seq IS NOT NULL
  AND ct.body->'workload'->>'model' = sqlc.arg(model)::text
ORDER BY ct.id;

-- name: ListOfferProvidersForModel :many
-- B5-09 provider names for every offer of a model in a region (including
-- offers with no active deployment so an old trail row keeps its name).
SELECT DISTINCT pd.recipe_id,
       COALESCE(n.owner_id, '')::text AS owner_id,
       COALESCE(lp.display_name, '')::text AS display_name
FROM pool_deployments pd
JOIN nodes n ON n.id = pd.node_id
LEFT JOIN lessor_profiles lp ON lp.user_id = n.owner_id
WHERE pd.region_id = sqlc.arg(region_id)
  AND pd.model = sqlc.arg(model)
ORDER BY pd.recipe_id, COALESCE(n.owner_id, '');

-- name: GetOfferMetaFromSamples :one
-- B5-09 evidence fallback: resolve an offer from its stored probe rows when
-- no active deployment currently represents it. Region-scoped: another
-- region's offer id matches nothing.
SELECT ps.recipe_id, ps.model,
       COALESCE(n.owner_id, '')::text AS owner_id,
       COALESCE(lp.display_name, '')::text AS display_name
FROM perf_samples ps
JOIN pool_deployments pd ON pd.id = ps.deployment_id
JOIN nodes n ON n.id = pd.node_id
LEFT JOIN lessor_profiles lp ON lp.user_id = n.owner_id
WHERE ps.region_id = sqlc.arg(region_id)
  AND ps.offer_id = sqlc.arg(offer_id)
ORDER BY ps.round_at DESC, ps.id DESC
LIMIT 1;

-- name: InsertModelCheck :exec
-- B5-15: one append-only model-check attempt row. scores is the structured
-- counts/summary returned by internal/prober (no model output or key
-- material); returned as JSONB.
INSERT INTO model_checks (
  deployment_id, offer_id, recipe_id, test_version, result, scores, checked_at
) VALUES (
  sqlc.arg(deployment_id), sqlc.arg(offer_id), sqlc.arg(recipe_id),
  sqlc.arg(test_version), sqlc.arg(result), sqlc.arg(scores)::text::jsonb,
  sqlc.arg(checked_at)
);

-- name: ListLatestEffectiveModelChecksForDeployments :many
-- B5-15: the newest decisive ('pass' or 'fail') model check per deployment.
-- 'inconclusive' rows change nothing, so they are skipped and the previous
-- decisive row (if any) remains effective.
SELECT DISTINCT ON (deployment_id)
       deployment_id, result, checked_at
FROM model_checks
WHERE deployment_id = ANY(sqlc.arg(deployment_ids)::text[])
  AND result IN ('pass','fail')
ORDER BY deployment_id, checked_at DESC, id DESC;

-- name: GetLatestEffectiveModelCheck :one
-- B5-15: the newest decisive model check for one deployment.
SELECT deployment_id, result, checked_at
FROM model_checks
WHERE deployment_id = $1
  AND result IN ('pass','fail')
ORDER BY checked_at DESC, id DESC
LIMIT 1;

-- name: ListDownDeploymentsForIDs :many
-- B5-12 fastest/pinned "not down": current deployment_health rows that are
-- down for the candidate deployment ids.
SELECT deployment_id, changed_at
FROM deployment_health
WHERE deployment_id = ANY(sqlc.arg(deployment_ids)::text[])
  AND up = false
ORDER BY deployment_id;

-- name: ListBusyDeploymentsForIDs :many
-- B5-12 fastest "not busy": deployments that refused a real request as too
-- busy (gateway_outcomes.too_busy_count) in the last 5 minutes.
SELECT DISTINCT deployment_id
FROM gateway_outcomes
WHERE deployment_id = ANY(sqlc.arg(deployment_ids)::text[])
  AND too_busy_count > 0
  AND window_end >= sqlc.arg(since)::timestamptz
ORDER BY deployment_id;
