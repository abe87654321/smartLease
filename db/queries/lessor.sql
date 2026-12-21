-- Lessor onboarding, profiles, node ownership and owner revenue (B3-03).
-- Decision L: the lessor is the acting agent's wallet owner (users row), not
-- a new principal; the lessor id IS the user id.

-- name: GetLessorActorContext :one
-- The acting agent's owner (user) + wallet context, resolved agent -> wallet
-- -> user (the Principal carries only agent/wallet ids).
SELECT a.id AS agent_id, a.wallet_id, a.status AS agent_status,
       w.user_id, w.region_id, w.currency
FROM agents a
JOIN wallets w ON w.id = a.wallet_id
WHERE a.id = $1;

-- name: GetLessorProfileByUser :one
SELECT user_id, display_name, region_id, status, hardware_summary,
       reputation_score, uptime_pct, created_at, updated_at
FROM lessor_profiles
WHERE user_id = $1;

-- name: GetLessorProfileByUserForUpdate :one
SELECT user_id, display_name, region_id, status, hardware_summary,
       reputation_score, uptime_pct, created_at, updated_at
FROM lessor_profiles
WHERE user_id = $1
FOR UPDATE;

-- name: HasLessorRole :one
SELECT EXISTS (
    SELECT 1 FROM user_roles WHERE user_id = $1 AND role = 'lessor'
)::boolean AS has_role;

-- name: InsertLessorProfilePending :exec
-- Created pending at Apply; activated by the onboarding approval tx.
INSERT INTO lessor_profiles (
    user_id, display_name, region_id, status, hardware_summary, created_at, updated_at
) VALUES (
    $1, $2, $3, 'pending', sqlc.narg('hardware_summary'), $4, $4
);

-- name: ActivateLessorProfile :execrows
-- Guarded pending -> active transition (the onboarding approval tx).
UPDATE lessor_profiles
SET status = 'active',
    updated_at = $2
WHERE user_id = $1
  AND status = 'pending';

-- name: GrantLessorRole :exec
-- ON CONFLICT DO NOTHING: a racing or re-run grant never fails the
-- transaction; the one-shot confirmation guard makes a second approval
-- impossible regardless.
INSERT INTO user_roles (user_id, role, granted_at, granted_by)
VALUES ($1, 'lessor', $2, sqlc.narg('granted_by'))
ON CONFLICT (user_id, role) DO NOTHING;

-- name: InsertLessorOnboardingConfirmation :exec
INSERT INTO confirmations (
    id, agent_id, kind, subject, subject_hash, status, deadline, created_at
) VALUES (
    $1, $2, 'lessor_onboarding', sqlc.arg(subject)::text::jsonb, $3, 'pending', $4, $5
);

-- name: UpdateLessorProfileFields :execrows
-- Owner profile update: any non-expired profile state may edit its public
-- fields; the status column is server-owned (never set here).
UPDATE lessor_profiles
SET display_name = $2,
    hardware_summary = sqlc.narg('hardware_summary'),
    updated_at = $3
WHERE user_id = $1
  AND status IN ('pending', 'active', 'suspended');

-- name: ListOwnerActiveNodeClasses :many
-- Derived public-profile `recipes` input (§6.15): the owner's non-offline,
-- non-disabled, non-retiring nodes in the profile region (hard rule 10:
-- only the profile region's nodes count).
SELECT DISTINCT n.node_class
FROM nodes n
WHERE n.owner_id = sqlc.arg(owner_id)::text
  AND n.region_id = sqlc.arg(region_id)::text
  AND n.status IN ('available', 'assigned', 'active')
  AND NOT EXISTS (
      SELECT 1 FROM node_retirements r
      WHERE r.node_id = n.id
        AND r.status IN ('notice', 'retiring')
        AND r.effective_at > sqlc.arg(now)::timestamptz
  )
ORDER BY n.node_class ASC;

-- name: ListOwnerNodes :many
-- The owner's own nodes only (cross-owner reads are 404 no-oracle at the
-- service layer). Cert fingerprints and heartbeats never leave the registry.
SELECT n.id, n.region_id, n.node_class, n.location_class, n.trust, n.status,
       CASE WHEN EXISTS (
           SELECT 1 FROM node_retirements r
           WHERE r.node_id = n.id
             AND r.status IN ('notice', 'retiring')
             AND r.effective_at > sqlc.arg(now)::timestamptz
       ) THEN true ELSE false END AS retiring
FROM nodes n
WHERE n.owner_id = $1
ORDER BY n.id ASC;

-- name: ClaimNodeForOwner :execrows
-- Guarded claim (§9.3): only an unowned node in 'available' status can be
-- claimed; a claimed node becomes a community node (node with an owner is a
-- community node — DESIGN §9.3). 'available' is the only status in which a
-- node holds no contract: a leased node is 'assigned'/'active' (and an
-- offline one 'offline'), and the tx additionally verifies no active
-- lease/pool deployment row before the UPDATE (defense in depth — trust must
-- never flip under an active contract, fix F4). A concurrent claim or a
-- state flip gets 0 rows (no steal, no oracle).
UPDATE nodes
SET owner_id = $2,
    trust = 'community'
WHERE id = $1
  AND owner_id IS NULL
  AND status = 'available';

-- name: NodeHasActiveLease :one
-- Claim guard (fix F4): the platform's active-assignment predicate — the
-- same lease state set as GetAssignmentForNode. A node under any of these
-- leases is occupied by a contract and must not become a community node.
SELECT EXISTS (
    SELECT 1 FROM leases
    WHERE node_id = $1
      AND state IN ('provisioning', 'active', 'expiring', 'terminating', 'suspended')
)::boolean AS has_lease;

-- name: NodeHasActivePoolDeployment :one
-- Claim guard (fix F4): a live pool deployment occupies the node (same
-- predicate shape as GetPoolDeploymentByNode).
SELECT EXISTS (
    SELECT 1 FROM pool_deployments
    WHERE node_id = $1
      AND status IN ('provisioning', 'active')
)::boolean AS has_deployment;

-- name: GetNodeRetirementByNode :one
SELECT node_id, announced_at, effective_at, status, created_at, updated_at
FROM node_retirements
WHERE node_id = $1;

-- name: NodeIsRetiring :one
-- The B3-07 retirement predicate: notice/retiring with effective_at > now.
SELECT EXISTS (
    SELECT 1 FROM node_retirements r
    WHERE r.node_id = $1
      AND r.status IN ('notice','retiring')
      AND r.effective_at > $2
)::boolean AS retiring;

-- name: ListOwnerLessorAccounts :many
-- Owner-scoped balance reads only (hard rule 10); the account is a
-- balance-sheet line — it may be negative (tracked owner liability, §6.16).
SELECT owner_id, region_id, currency, balance::text AS balance, updated_at
FROM lessor_accounts
WHERE owner_id = $1
ORDER BY region_id ASC, currency ASC;

-- name: ListOwnerRevenueByMonth :many
-- Owner-scoped revenue read (§6.16): the ledger is the source of the
-- accrual/reversal amounts. The ledger has no amount column — amounts are
-- exact decimal strings in the server-built body (owner_amount); a missing
-- field is NULL and sums to 0. Months are region-local (hard rule 10:
-- billing-month boundaries use the region timezone).
SELECT e.region_id,
       r.currency,
       to_char(e.created_at AT TIME ZONE r.timezone, 'YYYY-MM') AS month,
       COALESCE(SUM(CASE WHEN e.kind = 'owner.revenue_accrual'
                         THEN (e.body->>'owner_amount')::numeric END), 0)::text AS accrued,
       COALESCE(SUM(CASE WHEN e.kind = 'owner.revenue_reversal'
                         THEN (e.body->>'owner_amount')::numeric END), 0)::text AS reversed
FROM ledger_entries e
JOIN regions r ON r.id = e.region_id
WHERE e.owner_id = $1
  AND e.kind IN ('owner.revenue_accrual', 'owner.revenue_reversal')
GROUP BY e.region_id, r.currency, to_char(e.created_at AT TIME ZONE r.timezone, 'YYYY-MM')
ORDER BY e.region_id ASC, month ASC;
