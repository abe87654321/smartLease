-- Lease drafts, contracts, confirmations and signing queries.

-- name: GetLeaseAgentContext :one
SELECT a.id, a.wallet_id, a.display_name, a.key_fp, a.pubkey, a.status,
       w.user_id, w.region_id, w.currency
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1;

-- name: GetLeaseAgentContextForUpdate :one
SELECT a.id, a.wallet_id, a.display_name, a.key_fp, a.pubkey, a.status,
       w.user_id, w.region_id, w.currency
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1
FOR UPDATE OF a;

-- name: GetLeaseByID :one
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days, usage_throttled,
       suspended_at, suspend_release_at, period_hours
FROM leases
WHERE id = $1;

-- name: GetLeaseByIDForUpdate :one
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days, usage_throttled,
       suspended_at, suspend_release_at, period_hours
FROM leases
WHERE id = $1
FOR UPDATE;

-- name: InsertLease :exec
-- period_hours is NULL for day-based leases; short-slot rows (B3-05) carry
-- the slot length in whole hours (period_days keeps ceil(period_hours/24)).
INSERT INTO leases (
    id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
    period_start, period_end, version, confirmation_id, created_at, period_days, period_hours
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15
);

-- name: MarkLeaseSigned :execrows
UPDATE leases
SET state = 'signed', version = version + 1
WHERE id = $1 AND state = 'draft' AND version = $2;

-- name: TransitionLeaseState :execrows
UPDATE leases
SET state = $2, version = version + 1
WHERE id = $1 AND state = $3 AND version = $4;

-- name: InsertContract :exec
-- Lease contracts are inserted with their owner columns populated from the
-- lease row (0022 made wallet/agent/region NOT NULL); kind is fixed to
-- 'lease' here — flow/plan contracts are inserted by the token-contract
-- service (B1-04).
INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
VALUES ($1, $2, 'lease', $3, $4, $5, sqlc.arg(body)::text::jsonb, $6);

-- name: ListLeasesByAgent :many
SELECT l.id, l.wallet_id, l.agent_id, l.region_id, l.node_id, l.contract_id, l.state, l.sla_status,
       l.period_start, l.period_end, l.version, l.confirmation_id, l.created_at, l.period_days, l.usage_throttled,
       l.suspended_at, l.suspend_release_at, l.period_hours,
       c.body AS contract_body
FROM leases l
LEFT JOIN contracts c ON c.lease_id = l.id
WHERE l.agent_id = $1 AND l.wallet_id = $2
ORDER BY l.created_at DESC, l.id DESC;

-- name: SetLeaseSuspensionWindow :exec
-- Sets the suspension window after the lease row has already transitioned to
-- 'suspended' (version already bumped by TransitionLeaseState).
UPDATE leases
SET suspended_at = $2, suspend_release_at = $3
WHERE id = $1 AND state = 'suspended' AND version = $4;

-- name: ClearLeaseSuspension :exec
-- Clears the suspension window after the lease row has already transitioned
-- back to 'active' (version already bumped by TransitionLeaseState).
UPDATE leases
SET suspended_at = NULL, suspend_release_at = NULL
WHERE id = $1 AND state = 'active' AND version = $2;

-- name: ClearLeaseSuspensionOnCancel :exec
-- Clears the suspension window after a suspended lease has been cancelled
-- (already transitioned suspended -> terminating, version already bumped).
UPDATE leases
SET suspended_at = NULL, suspend_release_at = NULL
WHERE id = $1 AND state = 'terminating' AND version = $2;

-- name: ClearLeaseSuspensionOnRelease :exec
-- Clears the suspension window after the release worker has terminated a
-- suspended lease (suspended -> terminated via suspend_expired, version
-- already bumped). Mirrors ClearLeaseSuspensionOnCancel so a terminated
-- lease never carries a live-looking suspension window.
UPDATE leases
SET suspended_at = NULL, suspend_release_at = NULL
WHERE id = $1 AND state = 'terminated' AND version = $2;

-- name: ListDeployStagesForLease :many
SELECT (payload->>'stage')::text AS stage, created_at
FROM events
WHERE type = 'deploy.stage' AND payload->>'lease_id' = sqlc.arg(lease_id)::text
ORDER BY created_at ASC, id ASC;

-- name: GetContractByLeaseID :one
SELECT id, lease_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE lease_id = $1;

-- name: GetContractByLeaseIDForUpdate :one
SELECT id, lease_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
FROM contracts
WHERE lease_id = $1
FOR UPDATE;

-- name: UpdateContractSigned :execrows
UPDATE contracts
SET lessee_sig = $2, lessor_sig = $3, ledger_seq = $4
WHERE id = $1 AND lessee_sig IS NULL AND lessor_sig IS NULL AND ledger_seq IS NULL;

-- name: InsertLeaseConfirmation :exec
INSERT INTO confirmations (
    id, agent_id, kind, subject, subject_hash, status, deadline, created_at
) VALUES (
    $1, $2, 'create_lease', sqlc.arg(subject)::text::jsonb, $3, 'pending', $4, $5
);

-- name: ConsumeLeaseConfirmation :execrows
UPDATE confirmations
SET status = 'consumed'
WHERE id = $1
  AND agent_id = $2
  AND kind = 'create_lease'
  AND status = 'approved';

-- name: ListActiveLeasesForRenewal :many
SELECT l.id, l.wallet_id, l.agent_id, l.region_id, l.node_id, l.contract_id, l.state, l.sla_status,
       l.period_start, l.period_end, l.version, l.confirmation_id, l.created_at, l.period_days, l.period_hours
FROM leases l
JOIN contracts c ON c.lease_id = l.id
WHERE l.state = 'active'
  AND l.period_start IS NOT NULL
  AND l.period_end IS NOT NULL
  AND l.period_end - make_interval(hours => GREATEST(COALESCE((c.body->'term'->'renewal'->>'notice_hours_before_expiry')::int, 24), 0)) <= sqlc.arg(now)::timestamptz
ORDER BY l.id;

-- name: GetPreviousHoldForLease :one
SELECT id, lease_id, wallet_id, amount::text AS amount, captured::text AS captured,
       currency, period_start, period_end, status, period_days
FROM holds
WHERE lease_id = $1 AND period_end = $2
ORDER BY period_start DESC, id DESC
LIMIT 1;

-- name: ListExpiringLeasesForTimers :many
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days, period_hours
FROM leases
WHERE state = 'expiring'
  AND period_end IS NOT NULL
ORDER BY id;

-- name: ListSuspendedLeasesForRelease :many
-- v1.2 C-1 (DESIGN.md §4.3): suspended leases whose suspend_release_at has
-- been reached are settled at the retention rate and terminated by the lease
-- timer (B0-07).
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days, period_hours
FROM leases
WHERE state = 'suspended'
  AND suspend_release_at IS NOT NULL
  AND suspend_release_at <= sqlc.arg(now)::timestamptz
ORDER BY id;

-- name: ListSignedSlotLeasesForTimers :many
-- B3-05 fix round 1: signed SHORT-SLOT leases whose window has started
-- (period_start <= now) can never be picked up — the heartbeat pickup skips
-- elapsed slot windows deterministically (and overlapping ones), so without
-- resolution they would sit signed forever with an OPEN prepay hold (frozen
-- wallet.held + cap headroom). The lease timer resolves them: signed ->
-- failed (scheduling_fail) with the hold released in full. Day-based signed
-- leases are NOT listed here: a late pickup before period_end is still valid;
-- once period_end has passed they are listed by ListSignedDayLeasesForTimers.
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days, period_hours
FROM leases
WHERE state = 'signed'
  AND period_hours IS NOT NULL
  AND node_id IS NULL
  AND period_start <= sqlc.arg(now)::timestamptz
ORDER BY id;

-- name: ListSignedDayLeasesForTimers :many
-- B5-LEASE-EXPIRE (owner money rule 2026-12-22): a signed DAY-BASED lease
-- that never started (node_id IS NULL) whose period has ended
-- (period_end <= now) can no longer be picked up (the heartbeat pickup
-- excludes it at the period_end boundary) and has no cancel route; the lease
-- timer resolves it: signed -> failed (scheduling_fail) with the prepay hold
-- released in full. The boundary is period_end, not period_start — a late
-- pickup before period_end remains valid.
SELECT id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
       period_start, period_end, version, confirmation_id, created_at, period_days, period_hours
FROM leases
WHERE state = 'signed'
  AND period_hours IS NULL
  AND node_id IS NULL
  AND period_end IS NOT NULL
  AND period_end <= sqlc.arg(now)::timestamptz
ORDER BY id;

-- name: ListProvisioningLeasesForTimers :many
-- Provisioning timeout sweep (IMPLEMENTATION §4.2 lease.timers): leases stuck
-- in provisioning past the configured timeout, measured from the
-- lease.provisioning ledger transition timestamp. The lease timer fails them
-- (provisioning -> failed) and releases the prepay hold in full.
SELECT l.id, l.wallet_id, l.agent_id, l.region_id, l.node_id, l.contract_id, l.state, l.sla_status,
       l.period_start, l.period_end, l.version, l.confirmation_id, l.created_at, l.period_days, l.period_hours
FROM leases l
WHERE l.state = 'provisioning'
  AND EXISTS (
    SELECT 1 FROM ledger_entries le
    WHERE le.region_id = l.region_id
      AND le.kind = 'lease.provisioning'
      AND le.ref_id = l.id
      AND le.created_at <= sqlc.arg(cutoff)::timestamptz
  )
ORDER BY l.id;

-- name: UpdateLeaseRenewed :execrows
UPDATE leases
SET state = 'active',
    period_end = $2,
    period_days = $3,
    version = version + 1
WHERE id = $1
  AND state = $4
  AND version = $5;

-- name: InsertRenewalConfirmation :exec
INSERT INTO confirmations (
    id, agent_id, kind, subject, subject_hash, status, deadline, created_at
) VALUES (
    $1, $2, 'renew', sqlc.arg(subject)::text::jsonb, $3, 'pending', $4, $5
);

-- name: GetLatestRenewalConfirmationForLease :one
SELECT id, agent_id, kind, subject, subject_hash, status, deadline, approved_at, created_at
FROM confirmations
WHERE agent_id = $1
  AND kind = 'renew'
  AND subject->>'lease_id' = sqlc.arg(lease_id)::text
  AND subject->>'current_period_end' = sqlc.arg(current_period_end)::text
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: ConsumeRenewalConfirmation :execrows
UPDATE confirmations
SET status = 'consumed'
WHERE id = $1
  AND agent_id = $2
  AND kind = 'renew'
  AND status = 'approved';

-- name: GetLeaseRentalChargesInWindow :one
SELECT COALESCE(SUM(amount), 0)::text AS total
FROM charges
WHERE lease_id = $1
  AND kind = 'rental_hour'
  AND currency = $2
  AND window_start >= $3
  AND window_start < $4;

-- name: GetLeaseSLARolling7d :one
SELECT COUNT(*)::bigint AS samples,
       COALESCE(AVG(CASE WHEN up THEN 1 ELSE 0 END), 0)::text AS uptime
FROM sla_samples
WHERE lease_id = $1
  AND at >= $2
  AND at <= $3;

-- name: HasPendingContractProposal :one
SELECT EXISTS (
    SELECT 1 FROM contract_proposals
    WHERE lease_id = $1 AND status = 'pending'
);

-- name: InsertContractChangeConfirmation :exec
INSERT INTO confirmations (
    id, agent_id, kind, subject, subject_hash, status, deadline, created_at
) VALUES (
    $1, $2, 'contract_change', sqlc.arg(subject)::text::jsonb, $3, 'pending', $4, $5
);

-- name: InsertContractProposal :exec
INSERT INTO contract_proposals (id, lease_id, body, status, deadline, created_at)
VALUES ($1, $2, sqlc.arg(body)::text::jsonb, 'pending', $3, $4);

-- name: MarkContractProposalApproved :execrows
UPDATE contract_proposals
SET status = 'approved'
WHERE id = $1 AND status = 'pending';

-- name: MarkContractProposalExpired :execrows
UPDATE contract_proposals
SET status = 'expired'
WHERE id = $1 AND status = 'pending';
