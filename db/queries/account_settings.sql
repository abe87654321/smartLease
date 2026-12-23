-- Customer account console Settings (C4-02/C4-03): owner-scoped agent
-- disconnect and running-rental listing. Every query joins through the
-- session user's own wallet (hard rule 10).

-- name: GetOwnerAgentForUpdate :one
-- C4-03: owner-scoped agent lock for disconnect; another user's or unknown
-- agent is the same no-row 404.
SELECT a.id, a.wallet_id, a.status
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1 AND w.user_id = $2
FOR UPDATE OF a;

-- name: ListRunningLeasesForOwnerAgent :many
-- Rentals that are still running for one owned agent. Disconnecting the agent
-- does not end these leases and their charges continue.
SELECT l.id, l.state, l.period_start, l.period_end,
       COALESCE((SELECT c.body->'workload'->>'model' FROM contracts c
                 WHERE c.lease_id = l.id ORDER BY c.id LIMIT 1), '')::text AS model
FROM leases l
JOIN wallets w ON w.id = l.wallet_id
WHERE l.agent_id = $1
  AND w.user_id = $2
  AND l.region_id = w.region_id
  AND l.state IN ('signed', 'provisioning', 'active', 'expiring', 'terminating', 'suspended')
ORDER BY l.period_end NULLS LAST, l.id;
