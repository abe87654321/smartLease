-- Webhook subscriptions and outbox delivery queue.

-- name: InsertWebhookSubscription :exec
INSERT INTO webhook_subscriptions (
    id, wallet_id, agent_id, url, secret_hash,
    secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version,
    event_globs, status, after_event_id, created_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
);

-- name: MaxEventID :one
SELECT COALESCE(MAX(id), 0)::bigint AS max_id
FROM events;

-- name: ListWebhookSubscriptionsByWallet :many
SELECT id, wallet_id, agent_id, url, event_globs, status, after_event_id, created_at
FROM webhook_subscriptions
WHERE wallet_id = $1
ORDER BY created_at ASC, id ASC;

-- name: CountActiveWebhookSubscriptions :one
SELECT count(*)::int AS active_count
FROM webhook_subscriptions
WHERE wallet_id = $1 AND status = 'active';

-- name: GetWebhookSubscriptionForWalletForUpdate :one
SELECT id, wallet_id, agent_id, url, event_globs, status, after_event_id, created_at
FROM webhook_subscriptions
WHERE id = $1 AND wallet_id = $2
FOR UPDATE;

-- name: GetWebhookSubscriptionAgentID :one
SELECT agent_id FROM webhook_subscriptions WHERE id = $1;

-- name: RevokeWebhookSubscription :execrows
UPDATE webhook_subscriptions
SET status = 'revoked'
WHERE id = $1 AND wallet_id = $2 AND status = 'active';

-- name: CancelPendingWebhookDeliveries :exec
UPDATE webhook_deliveries
SET status = 'failed', next_at = $2
WHERE subscription_id = $1 AND status = 'pending';

-- name: DeleteResolvedWebhookDeliveriesBefore :execrows
DELETE FROM webhook_deliveries
WHERE status IN ('delivered', 'failed') AND created_at < $1;

-- name: ListActiveWebhookSubscriptions :many
SELECT id, wallet_id, agent_id, url, event_globs, status, after_event_id, created_at
FROM webhook_subscriptions
WHERE status = 'active'
ORDER BY id ASC;

-- name: ListWebhookSubscriptionsNeedingReencrypt :many
SELECT id, secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version
FROM webhook_subscriptions
WHERE (secret_key_id <> sqlc.arg(active_key_id)::text
    OR secret_key_version <> sqlc.arg(active_key_version)::int)
  AND id > sqlc.arg(after_id)::text
ORDER BY id ASC
LIMIT sqlc.arg(row_limit);

-- name: UpdateWebhookSubscriptionSecret :execrows
UPDATE webhook_subscriptions
SET secret_ciphertext = sqlc.arg(secret_ciphertext),
    secret_wrapped_key = sqlc.arg(secret_wrapped_key),
    secret_key_id = sqlc.arg(secret_key_id)::text,
    secret_key_version = sqlc.arg(secret_key_version)::int
WHERE id = sqlc.arg(id)::text
  AND secret_key_id = sqlc.arg(old_secret_key_id)::text
  AND secret_key_version = sqlc.arg(old_secret_key_version)::int;

-- name: AdvanceWebhookCursor :execrows
UPDATE webhook_subscriptions
SET after_event_id = sqlc.arg(new_after_id)::bigint
WHERE id = sqlc.arg(id) AND after_event_id = sqlc.arg(expected_after_id)::bigint;

-- name: InsertWebhookDelivery :exec
INSERT INTO webhook_deliveries (event_id, subscription_id, attempts, next_at, status, created_at)
VALUES ($1, $2, 0, $3, 'pending', $3)
ON CONFLICT (event_id, subscription_id) DO NOTHING;

-- name: ListDueWebhookDeliveries :many
SELECT
    d.event_id,
    d.subscription_id,
    d.attempts,
    d.next_at,
    d.status,
    d.created_at AS delivery_created_at,
    s.url,
    s.secret_ciphertext,
    s.secret_wrapped_key,
    s.secret_key_id,
    s.secret_key_version,
    e.wallet_id,
    e.agent_id,
    e.type,
    e.payload,
    e.created_at AS event_created_at
FROM webhook_deliveries d
JOIN webhook_subscriptions s ON s.id = d.subscription_id
JOIN events e ON e.id = d.event_id
WHERE d.status = 'pending' AND d.next_at <= sqlc.arg(now)::timestamptz AND s.status = 'active'
ORDER BY d.next_at ASC, d.event_id ASC
LIMIT sqlc.arg(row_limit);

-- name: UpdateWebhookDelivery :execrows
UPDATE webhook_deliveries
SET attempts = $3, status = $4, next_at = $5
WHERE event_id = $1 AND subscription_id = $2 AND status = 'pending';
