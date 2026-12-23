-- Notification delivery queries (nightly summary scheduling + idempotency).

-- name: ListLatestNotifyChannels :many
-- One notification channel per wallet: the latest approved policy of the
-- wallet's most recently updated active agent that carries notify.channel_ref.
SELECT DISTINCT ON (a.wallet_id)
    a.wallet_id,
    w.region_id,
    w.currency,
    r.timezone,
    (p.body->'notify'->>'channel_ref')::text AS channel_ref
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
JOIN regions r ON r.id = w.region_id
JOIN LATERAL (
    SELECT body, approved_at
    FROM policies
    WHERE agent_id = a.id
    ORDER BY version DESC
    LIMIT 1
) p ON true
WHERE a.status = 'active'
  AND COALESCE(p.body->'notify'->>'channel_ref', '') <> ''
ORDER BY a.wallet_id, p.approved_at DESC, a.id DESC;

-- name: HasNotifyNightlyDelivery :one
SELECT EXISTS (
    SELECT 1 FROM notify_nightly_deliveries
    WHERE wallet_id = sqlc.arg(wallet_id)::text
      AND local_date = sqlc.arg(local_date)::date
) AS delivered;

-- name: RecordNotifyNightlyDelivery :exec
INSERT INTO notify_nightly_deliveries (wallet_id, local_date, channel_ref, delivered_at)
VALUES (
    sqlc.arg(wallet_id)::text,
    sqlc.arg(local_date)::date,
    sqlc.arg(channel_ref)::text,
    sqlc.arg(delivered_at)::timestamptz
)
ON CONFLICT (wallet_id, local_date) DO NOTHING;
