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

-- name: UpsertNodeClaimCode :exec
-- One live claim code per node: a new code replaces the previous one, used or
-- not. Only the SHA-256 of the code is stored.
INSERT INTO node_claim_codes (node_id, code_hash, created_at, expires_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (node_id) DO UPDATE
SET code_hash = EXCLUDED.code_hash,
    created_at = EXCLUDED.created_at,
    expires_at = EXCLUDED.expires_at;

-- name: GetNodeClaimCode :one
-- Read by the claim transaction under the node row lock, which also guards
-- issuing, so no lock on this row is needed.
SELECT node_id, code_hash, created_at, expires_at
FROM node_claim_codes
WHERE node_id = $1;

-- name: DeleteNodeClaimCode :execrows
-- Consumes the code in the claim transaction (single use).
DELETE FROM node_claim_codes
WHERE node_id = $1;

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

-- name: UpsertLessorAccountBalance :exec
-- B3-08: the owner revenue account update, run in the SAME transaction as
-- the charge/refund it mirrors (§6.16). The balance has NO zero floor:
-- a reversal may drive it negative — a tracked owner liability, exact
-- decimal (0024 deliberately has no CHECK (balance >= 0)). Delta is an
-- exact decimal string (never a float — SI-1); the ON CONFLICT row is
-- locked by the upsert for the transaction, so concurrent accruals for the
-- same (owner, region, currency) serialize.
INSERT INTO lessor_accounts (owner_id, region_id, currency, balance, updated_at)
VALUES ($1, $2, $3, sqlc.arg(delta)::text::numeric, $4)
ON CONFLICT (owner_id, region_id, currency) DO UPDATE
SET balance = lessor_accounts.balance + EXCLUDED.balance,
    updated_at = $4;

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

-- ---------------------------------------------------------------------------
-- Sale calendar, admission and self-use drain (B3-04, §6.15).
-- Window validity CHECKs live in migration 0024; every state transition
-- below is a guarded UPDATE (one winner, reruns are no-ops). weekday and the
-- wall-clock columns are exchanged as text (NULL <-> '' / 'HH24:MI:SS') so
-- the Go side never touches driver time-of-day types.

-- name: GetNodeForCalendarUpdate :one
-- Declare tx: locks the node row so the owner, region and retirement
-- predicates are re-checked under the same lock the admission paths rely on
-- (hard rule 10). The region timezone is the authoritative IANA zone for
-- weekly wall-clock expansion (fetched here, never client-supplied).
SELECT n.id, n.region_id, n.status, n.owner_id, r.timezone,
       CASE WHEN EXISTS (
           SELECT 1 FROM node_retirements rt
           WHERE rt.node_id = n.id
             AND rt.status IN ('notice', 'retiring')
             AND rt.effective_at > sqlc.arg(now)::timestamptz
       ) THEN true ELSE false END AS retiring
FROM nodes n
JOIN regions r ON r.id = n.region_id
WHERE n.id = sqlc.arg(node_id)::text
FOR UPDATE;

-- name: ListNodeCalendarWindows :many
-- The node's non-cancelled calendar windows (deterministic order).
SELECT w.id, w.node_id, w.owner_id, w.kind,
       COALESCE(w.weekday::text, '')::text AS weekday,
       COALESCE(to_char(w.start_local, 'HH24:MI:SS'), '')::text AS start_local,
       COALESCE(to_char(w.end_local, 'HH24:MI:SS'), '')::text AS end_local,
       w.starts_at, w.ends_at, w.status, w.min_lead_hours,
       w.created_at, w.updated_at
FROM node_availability w
WHERE w.node_id = $1
  AND w.status <> 'cancelled'
ORDER BY w.created_at ASC, w.id ASC;

-- name: ListOwnedSlotCandidateNodes :many
-- B3-05 short-slot create/sign pre-check (ADVISORY, lock-free): the owned
-- nodes of one region/node class that may sell a slot — sellable-status
-- (available/assigned/active; an assigned/active node whose current lease
-- ends before the slot can still sell it, so it is a candidate), not
-- retiring, and without a live pool deployment (a pool node can never serve
-- a whole-node lease). The region join carries the authoritative IANA zone
-- (hard rule 10). Region isolation is structural: the WHERE clause filters
-- by region_id (hard rule 10).
SELECT n.id AS node_id, n.status, n.owner_id, r.timezone,
       CASE WHEN EXISTS (
           SELECT 1 FROM node_retirements rt
           WHERE rt.node_id = n.id
             AND rt.status IN ('notice', 'retiring')
             AND rt.effective_at > sqlc.arg(now)::timestamptz
       ) THEN true ELSE false END AS retiring
FROM nodes n
JOIN regions r ON r.id = n.region_id
WHERE n.region_id = sqlc.arg(region_id)::text
  AND n.node_class = sqlc.arg(node_class)::text
  AND n.owner_id IS NOT NULL
  AND n.status IN ('available', 'assigned', 'active')
  AND NOT EXISTS (
      SELECT 1 FROM pool_deployments pd
      WHERE pd.node_id = n.id
        AND pd.status IN ('provisioning', 'active')
  )
ORDER BY n.id ASC;

-- name: ListOwnerCalendarWindows :many
-- Owner-only calendar read (non-cancelled, deterministic order; cross-owner
-- rows are simply absent — the query is owner-scoped, no oracle).
SELECT w.id, w.node_id, w.owner_id, w.kind,
       COALESCE(w.weekday::text, '')::text AS weekday,
       COALESCE(to_char(w.start_local, 'HH24:MI:SS'), '')::text AS start_local,
       COALESCE(to_char(w.end_local, 'HH24:MI:SS'), '')::text AS end_local,
       w.starts_at, w.ends_at, w.status, w.min_lead_hours,
       w.created_at, w.updated_at
FROM node_availability w
WHERE w.owner_id = $1
  AND w.status <> 'cancelled'
ORDER BY w.node_id ASC, w.created_at ASC, w.id ASC;

-- name: InsertCalendarWindow :one
-- New window, always 'declared' (the worker and the control channel move the
-- state forward; the owner cannot skip the drain).
INSERT INTO node_availability (
    id, node_id, owner_id, kind,
    weekday, start_local, end_local, starts_at, ends_at,
    status, min_lead_hours, created_at, updated_at
) VALUES (
    $1, $2, $3, $4,
    NULLIF(sqlc.narg('weekday')::text, '')::smallint,
    NULLIF(sqlc.narg('start_local')::text, '')::time,
    NULLIF(sqlc.narg('end_local')::text, '')::time,
    sqlc.narg('starts_at')::timestamptz,
    sqlc.narg('ends_at')::timestamptz,
    'declared', $5, $6, $6
)
RETURNING id, node_id, owner_id, kind,
          COALESCE(weekday::text, '')::text AS weekday,
          COALESCE(to_char(start_local, 'HH24:MI:SS'), '')::text AS start_local,
          COALESCE(to_char(end_local, 'HH24:MI:SS'), '')::text AS end_local,
          starts_at, ends_at, status, min_lead_hours,
          created_at, updated_at;

-- name: GetCalendarWindowForUpdate :one
-- Window row plus the node's region (event payloads), locking the WINDOW row
-- only (drain/control txs never take the node lock — no contention with
-- heartbeats).
SELECT w.id, w.node_id, w.owner_id, w.kind,
       COALESCE(w.weekday::text, '')::text AS weekday,
       COALESCE(to_char(w.start_local, 'HH24:MI:SS'), '')::text AS start_local,
       COALESCE(to_char(w.end_local, 'HH24:MI:SS'), '')::text AS end_local,
       w.starts_at, w.ends_at, w.status, w.min_lead_hours,
       n.region_id, r.timezone, w.created_at, w.updated_at
FROM node_availability w
JOIN nodes n ON n.id = w.node_id
JOIN regions r ON r.id = n.region_id
WHERE w.id = $1
FOR UPDATE OF w;

-- name: CancelCalendarWindow :execrows
-- Guarded cancel: only a 'declared' window can be cancelled; the lead-boundary
-- lock is enforced by the caller (the service) under this same window lock.
UPDATE node_availability
SET status = 'cancelled',
    updated_at = $2
WHERE id = $1
  AND status = 'declared';

-- name: GetNodeAdmissionContext :one
-- Shared §6.15 admission state for one node: the node row (existence, status,
-- owner, trust — the §9.3 confidential gate is admission, B4-02), the region
-- IANA timezone (weekly wall-clock expansion) and the B3-07 retirement
-- predicate. Lock-free read.
SELECT n.id AS node_id, n.region_id, n.status, n.owner_id, r.timezone, n.trust,
       CASE WHEN EXISTS (
           SELECT 1 FROM node_retirements rt
           WHERE rt.node_id = n.id
             AND rt.status IN ('notice', 'retiring')
             AND rt.effective_at > sqlc.arg(now)::timestamptz
       ) THEN true ELSE false END AS retiring
FROM nodes n
JOIN regions r ON r.id = n.region_id
WHERE n.id = sqlc.arg(node_id)::text;

-- name: GetNodeAdmissionContextForUpdate :one
-- Same as GetNodeAdmissionContext but locking the node row: the session
-- transaction uses it as its final calendar gate (a concurrent calendar
-- declare holds this lock while inserting its window, so the session sees
-- the calendar state under lock). B4-02: the session transaction locks ALL
-- its candidate node rows (deterministic deployment-id order) before the
-- strategy router selects, so this is the admission state the router ranks
-- on.
SELECT n.id AS node_id, n.region_id, n.status, n.owner_id, r.timezone, n.trust,
       CASE WHEN EXISTS (
           SELECT 1 FROM node_retirements rt
           WHERE rt.node_id = n.id
             AND rt.status IN ('notice', 'retiring')
             AND rt.effective_at > sqlc.arg(now)::timestamptz
       ) THEN true ELSE false END AS retiring
FROM nodes n
JOIN regions r ON r.id = n.region_id
WHERE n.id = sqlc.arg(node_id)::text
FOR UPDATE OF n;

-- name: GetNodeActiveDrainWindow :one
-- The self-use drain the node gateway must enforce: a self_use window that
-- is draining, drained or active (the whole pre-sale/owner-use span). At most
-- one exists (ad-hoc windows never overlap).
SELECT id, node_id, kind, status, starts_at, ends_at
FROM node_availability
WHERE node_id = $1
  AND kind = 'self_use'
  AND status IN ('draining', 'drained', 'active')
ORDER BY starts_at ASC
LIMIT 1;

-- name: ListDueDrainWindows :many
-- calendar.drain tick (1): 'declared' self_use windows whose drain deadline
-- (starts_at - drain_lead) has arrived.
SELECT id, node_id, kind, status, starts_at, ends_at
FROM node_availability
WHERE kind = 'self_use'
  AND status = 'declared'
  AND starts_at - sqlc.arg(drain_lead)::text::interval <= sqlc.arg(now)::timestamptz
ORDER BY starts_at ASC, id ASC;

-- name: MarkWindowDraining :execrows
-- calendar.drain tick (1) transition: guarded declared -> draining (one
-- winner; a concurrent tick or an already-moved window gets 0 rows).
UPDATE node_availability
SET status = 'draining',
    updated_at = $2
WHERE id = $1
  AND status = 'declared';

-- name: ListSelfUseStarting :many
-- calendar.drain tick (2): self_use windows whose starts_at has arrived
-- (any pre-active state: a missed drain tick must not block the start).
SELECT id, node_id, kind, status, starts_at, ends_at
FROM node_availability
WHERE kind = 'self_use'
  AND status IN ('declared', 'draining', 'drained')
  AND starts_at <= sqlc.arg(now)::timestamptz
ORDER BY starts_at ASC, id ASC;

-- name: MarkSelfUseActive :execrows
-- calendar.drain tick (2) transition: guarded -> active at starts_at.
UPDATE node_availability
SET status = 'active',
    updated_at = $2
WHERE id = $1
  AND status IN ('declared', 'draining', 'drained');

-- name: ListSelfUseEnding :many
-- calendar.drain tick (3): self_use windows whose ends_at has arrived (the
-- node returns to sale; every state cancels — a window that never drained
-- still closes).
SELECT id, node_id, kind, status, starts_at, ends_at
FROM node_availability
WHERE kind = 'self_use'
  AND status IN ('declared', 'draining', 'drained', 'active')
  AND ends_at <= sqlc.arg(now)::timestamptz
ORDER BY ends_at ASC, id ASC;

-- name: MarkSelfUseCancelled :execrows
-- calendar.drain tick (3) transition: guarded -> cancelled at ends_at.
UPDATE node_availability
SET status = 'cancelled',
    updated_at = $2
WHERE id = $1
  AND status IN ('declared', 'draining', 'drained', 'active');

-- name: ReportDrainCompleteWindow :execrows
-- Control channel drain_complete: guarded declared/draining -> drained
-- (the node reports it stopped serving; a late report for an already
-- active/cancelled window gets 0 rows and is answered idempotently).
UPDATE node_availability
SET status = 'drained',
    updated_at = $2
WHERE id = $1
  AND status IN ('declared', 'draining');

-- name: HasUndeclaredSelfUseViolation :one
-- Undeclared self-use dedupe: at most one 'violation' reputation row per
-- (owner, node, usage batch) — a replayed batch never double-counts.
SELECT EXISTS (
    SELECT 1 FROM lessor_reputation_events
    WHERE owner_id = $1
      AND node_id = $2
      AND kind = 'violation'
      AND ref_id = $3
)::boolean AS "exists";

-- name: InsertUndeclaredSelfUseViolation :exec
-- Undeclared self-use record: the fixed 'violation' weight is written at
-- record time (B3-06 recomputes the rolling score from these rows).
INSERT INTO lessor_reputation_events (
    owner_id, node_id, kind, delta, ref_id, created_at
) VALUES (
    $1, $2, 'violation', sqlc.arg(delta)::text::numeric, $3, $4
);

-- name: HasReputationEvent :one
-- Reputation record dedupe (B3-06): at most one row per
-- (owner, node, kind, ref_id) — a replayed transition or rerun never
-- double-counts (the B3-04 HasUndeclaredSelfUseViolation pattern, generic
-- over kinds).
SELECT EXISTS (
    SELECT 1 FROM lessor_reputation_events
    WHERE owner_id = $1
      AND node_id IS NOT DISTINCT FROM $2
      AND kind = $3
      AND ref_id = $4
)::boolean AS "exists";

-- name: InsertReputationEvent :exec
-- One deduped reputation event; the fixed kind weight (delta) is written at
-- record time (B3-06 recomputes the rolling score from these rows).
INSERT INTO lessor_reputation_events (
    owner_id, node_id, kind, delta, ref_id, created_at
) VALUES (
    $1, $2, $3, sqlc.arg(delta)::text::numeric, $4, $5
);

-- name: ListLessorProfileOwners :many
-- lessor.reputation worker tick scan: every profile row, deterministic order.
SELECT user_id FROM lessor_profiles ORDER BY user_id ASC;

-- name: GetLessorProfileReputation :one
-- The stored score/uptime pair (the guarded no-change recheck).
SELECT reputation_score, uptime_pct FROM lessor_profiles WHERE user_id = $1;

-- name: UpdateLessorReputation :execrows
-- The recompute write: both columns + updated_at. reputation_score is the
-- EXACT clamped decimal (the lessor layer's ClampReputationScore string —
-- never a float); an empty uptime_pct string encodes NULL (no declared
-- sellable seconds).
UPDATE lessor_profiles
SET reputation_score = $2::text::numeric,
    uptime_pct = CASE WHEN $3 = '' THEN NULL ELSE $3::numeric END,
    updated_at = $4
WHERE user_id = $1;

-- name: SumOwnerReputationDelta :one
-- The rolling 30-day raw sum, exact decimal as text (never a float — hard
-- rule 1); the worker clamps it (MIN(100, MAX(0, raw))).
SELECT COALESCE(SUM(delta), 0)::text AS total
FROM lessor_reputation_events
WHERE owner_id = $1
  AND created_at >= $2;

-- name: ListOwnerReputationNodes :many
-- The owner's nodes + region IANA timezone (the weekly wall-clock expansion
-- zone, hard rule 10).
SELECT n.id AS node_id, r.timezone AS timezone
FROM nodes n
JOIN regions r ON r.id = n.region_id
WHERE n.owner_id = $1
ORDER BY n.id ASC;

-- name: ListOwnerReputationWindows :many
-- The owner's non-cancelled calendar windows (every kind; the uptime math
-- filters to the declared sellable ones in the lessor layer — cancelled
-- windows withdraw their coverage, DECISIONS B3-04 fix round 2).
SELECT w.id, w.node_id, w.owner_id, w.kind,
       COALESCE(w.weekday::text, '')::text AS weekday,
       COALESCE(to_char(w.start_local, 'HH24:MI:SS'), '')::text AS start_local,
       COALESCE(to_char(w.end_local, 'HH24:MI:SS'), '')::text AS end_local,
       w.starts_at, w.ends_at, w.status
FROM node_availability w
WHERE w.owner_id = $1
  AND w.status <> 'cancelled'
ORDER BY w.node_id ASC, w.id ASC;

-- name: ListOwnerReputationNoShowWindows :many
-- The self_use windows whose no_show event was recorded INSIDE the recompute
-- window: their declared [starts_at, ends_at) blocks uptime availability
-- (the "no_show drain" of the DECISIONS B3-01 fix round 1 formula).
SELECT w.id, w.node_id, w.starts_at, w.ends_at
FROM node_availability w
JOIN lessor_reputation_events e
  ON e.owner_id = w.owner_id
 AND e.kind = 'no_show'
 AND e.ref_id = w.id
WHERE w.owner_id = $1
  AND w.kind = 'self_use'
  AND e.created_at >= $2
ORDER BY w.node_id ASC, w.id ASC;

-- name: ListOwnerReputationOfflineSamples :many
-- The platform probe samples behind the offline seconds: per-lease rows with
-- the next sample time on the SAME lease (LEAD, any state — the moment the
-- node was observed again), restricted to the owner's nodes over the
-- recompute window. The lessor layer turns down samples into coverage
-- ([at, min(next, at + 5 m tail)]).
SELECT l.node_id AS node_id, s.at AS at, s.up AS up,
       LEAD(s.at) OVER (PARTITION BY s.lease_id ORDER BY s.at) AS next_at
FROM sla_samples s
JOIN leases l ON l.id = s.lease_id
WHERE l.node_id IN (SELECT id FROM nodes WHERE owner_id = $1::text)
  AND s.source = 'platform'
  AND s.at >= $2
  AND s.at < $3
ORDER BY l.node_id ASC, s.lease_id ASC, s.at ASC;

-- ---------------------------------------------------------------------------
-- Node retirement (B3-07, section 6.17). 30-day notice with a
-- SERVER-COMPUTED effective_at (the client never sets it - DESIGN section
-- 9.3); every status move is a guarded UPDATE (one winner, reruns are
-- no-ops). The NodeIsRetiring predicate above is shared with the admission
-- paths: a notice/retiring row with effective_at > now blocks admission.

-- name: GetNodeRetirementByNodeForUpdate :one
-- The retire request and the effective-time tick lock the row so the owner
-- predicate (request) and the status claim (tick) are re-checked under the
-- same lock.
SELECT node_id, announced_at, effective_at, status, created_at, updated_at
FROM node_retirements
WHERE node_id = $1
FOR UPDATE;

-- name: InsertNodeRetirement :exec
-- The new notice: the status is server-owned ('notice') and the effective
-- time server-computed (parameter $3) - no client field ever reaches this
-- table's status/effective_at columns.
INSERT INTO node_retirements (
    node_id, announced_at, effective_at, status, created_at, updated_at
) VALUES (
    $1, $2, $3, 'notice', $2, $2
);

-- name: MarkRetirementRetiring :execrows
-- node.retire tick claim: guarded notice -> retiring (one winner; a racing
-- tick or a row already moved past 'notice' gets 0 rows).
UPDATE node_retirements
SET status = 'retiring',
    updated_at = $2
WHERE node_id = $1
  AND status = 'notice';

-- name: MarkRetirementRetired :execrows
-- node.retire tick completion: guarded retiring -> retired (one winner; the
-- terminal state - no route or worker can move it back).
UPDATE node_retirements
SET status = 'retired',
    updated_at = $2
WHERE node_id = $1
  AND status = 'retiring';

-- name: ListDueRetirements :many
-- node.retire worker tick scan (deterministic order): notice rows whose
-- effective_at has arrived, plus 'retiring' rows - a 'retiring' row is a
-- crashed attempt and re-enters so the next tick completes it (every fan-
-- out step below is idempotent).
SELECT node_id, announced_at, effective_at, status, created_at, updated_at
FROM node_retirements
WHERE status IN ('notice', 'retiring')
  AND effective_at <= sqlc.arg(now)::timestamptz
ORDER BY effective_at ASC, node_id ASC;

-- name: ListActiveLeasesOnNode :many
-- The effective-time fan-out targets: the node's active leases
-- (deterministic order). The lease state is re-checked under the lease row
-- lock inside the offer step (a lease that moved since the scan is skipped,
-- never failed).
SELECT id, wallet_id, agent_id, region_id, state, version
FROM leases
WHERE node_id = $1
  AND state = 'active'
ORDER BY id ASC;

-- name: RevokeEndpointKeysForNode :many
-- Effective-time cascade (B3-07, the B2-06 plan-expiry pattern): revoke
-- every NON-revoked endpoint key that belongs to a lease of the node inside
-- the retirement transaction. RETURNING supplies the (key, lease) pairs for
-- the per-key endpoint.key_revoked events (reason node_retired).
-- Already-revoked keys are left untouched and emit no event (the B1-01
-- cascade rule - no double event on a rerun).
UPDATE endpoint_keys k
SET revoked_at = sqlc.arg(now)::timestamptz
FROM leases l
WHERE l.id = k.lease_id
  AND l.node_id = sqlc.arg(node_id)::text
  AND k.revoked_at IS NULL
RETURNING k.id, k.lease_id, k.last4, l.wallet_id, l.agent_id, l.region_id;

-- name: RevokeTokenSessionsForNode :many
-- Effective-time cascade (B3-07): revoke the node's pool-deployment live
-- (non-revoked, unexpired) sessions inside the retirement transaction.
-- Already-expired sessions are left untouched and emit no event (the B1-01
-- cascade rule). RETURNING supplies the (session, pool_key, contract)
-- pairs for the token_session.revoked events (reason node_retired); the
-- contract join scopes the events to the contract's wallet/agent.
UPDATE token_sessions s
SET revoked_at = sqlc.arg(now)::timestamptz
FROM pool_deployments pd, contracts c
WHERE pd.id = s.deployment_id
  AND c.id = s.contract_id
  AND pd.node_id = sqlc.arg(node_id)::text
  AND s.revoked_at IS NULL
  AND s.expires_at > sqlc.arg(now)::timestamptz
RETURNING s.id, s.contract_id, s.pool_key_id, s.region_id, c.wallet_id, c.agent_id;

-- name: InsertPayout :one
-- B3-08 payout stub (IMPLEMENTATION §6.16, SI-39): records the request
-- ONLY — a 'pending' row, no rail, no real money. The status moves to
-- paid/failed out-of-band when a real rail lands (launch gate); nothing in
-- B3 transitions it, and no statement in this repository debits
-- lessor_accounts or a wallet from the payouts path. Amount is an exact
-- decimal string (never a float — SI-1); the 0024 CHECK (amount >= 0) is
-- the backstop. idempotency_key (0027) dedupes a re-posted owner-console
-- request to the recorded row (the unique index is the backstop, not an
-- application check).
INSERT INTO payouts (id, owner_id, region_id, currency, amount, idempotency_key, status, created_at)
VALUES ($1, $2, $3, $4, sqlc.arg(amount)::text::numeric, sqlc.arg(idempotency_key), 'pending', $5)
RETURNING id, owner_id, region_id, currency, amount::text AS amount, status, created_at;

-- name: GetPayoutByIDempotencyKey :one
-- B3-09 dedupe read: the recorded payout for one (owner, idempotency_key).
-- The owner-console payout form is rendered once with a server-issued key; a
-- re-posted form replays the key and returns this row instead of inserting a
-- second one (the 0027 unique index is the concurrent backstop).
SELECT id, owner_id, region_id, currency, amount::text AS amount, status, created_at
FROM payouts
WHERE owner_id = $1
  AND idempotency_key = $2;

-- ---------------------------------------------------------------------------
-- Owner console + audited admin actions (B3-09, §6.16/§6.17). Every admin
-- write carries the ACTING ADMIN in its params: the audit row's principal is
-- the actor, never the affected owner (DECISIONS B3-01 ruling 8 — admin
-- audit is separate from usage logs). Reads are role-gated at the service
-- boundary (fail closed) before the query runs.

-- name: HasAdminRole :one
-- The admin console gate (0024 user_roles): does the user hold the 'admin'
-- role? Mirrors HasLessorRole.
SELECT EXISTS (
    SELECT 1 FROM user_roles WHERE user_id = $1 AND role = 'admin'
)::boolean AS has_role;

-- name: GetOwnerWalletByRegion :one
-- The owner's wallet in the region (one wallet per (user, region); the region
-- determines the currency). Console (human session) writes scope their event
-- to this wallet — events are wallet-scoped and wallet_id is NOT NULL.
SELECT id FROM wallets WHERE user_id = $1 AND region_id = $2;

-- name: GetRegionCurrency :one
-- The region's settlement currency (hard rule 10: a wallet, node, schedule
-- and contract share one region — and one currency). Payout requests bind
-- their currency to this (B3-09 fix round 1): a client-supplied currency
-- that disagrees is a region mismatch (rejected, never converted), and an
-- unresolvable region fails closed the same way.
SELECT currency FROM regions WHERE id = $1;

-- name: ReopenLessorProfilePending :execrows
-- Re-apply after an admin deny: guarded rejected -> pending (one winner; a
-- racing re-apply or a profile that moved gets 0 rows). The new onboarding
-- confirmation is inserted by the caller in the same transaction.
UPDATE lessor_profiles
SET status = 'pending',
    updated_at = $2
WHERE user_id = $1
  AND status = 'rejected';

-- name: RejectLessorProfile :execrows
-- The admin deny action: guarded pending -> rejected (one winner). Closes the
-- denied onboarding application so the owner may re-apply.
UPDATE lessor_profiles
SET status = 'rejected',
    updated_at = $2
WHERE user_id = $1
  AND status = 'pending';

-- name: DenyOnboardingConfirmation :execrows
-- The admin deny action: guarded pending -> denied on the lessor_onboarding
-- confirmation (one winner; a non-pending or wrong-kind confirmation gets 0
-- rows). Only a human passkey step-up reaches this (hard rule 3).
UPDATE confirmations
SET status = 'denied'
WHERE id = $1
  AND kind = 'lessor_onboarding'
  AND status = 'pending';

-- name: SuspendLessorProfile :execrows
-- The admin suspend action: guarded active -> suspended (one winner; a
-- non-active profile or a re-suspend gets 0 rows). A missing profile is the
-- no-oracle ErrProfileNotFound at the caller.
UPDATE lessor_profiles
SET status = 'suspended',
    updated_at = $2
WHERE user_id = $1
  AND status = 'active';

-- name: ShortenNodeRetirement :execrows
-- The admin emergency-shorten action (§6.17): under the node_retirements row
-- lock (taken by the caller's FOR UPDATE read), a guarded UPDATE pins the new
-- effective time STRICTLY EARLIER than the current one and in the future
-- (old > new, old > now, new >= now) — one winner, an already-shortened or
-- already-in-effect row gets 0 rows.
UPDATE node_retirements
SET effective_at = $2,
    updated_at = $3
WHERE node_id = $1
  AND status IN ('notice', 'retiring')
  AND effective_at > $3
  AND effective_at > $2
  AND $2 >= $3;

-- name: ListPendingOnboardings :many
-- Admin console read: every pending lessor_onboarding confirmation joined
-- with its agent (the display name is agent-supplied — the console renders
-- it escaped + labelled, hard rule 8) and the agent's wallet owner/region.
SELECT c.id AS confirmation_id, c.agent_id,
       a.display_name AS agent_display_name,
       a.key_fp AS agent_key_fp,
       w.user_id, w.region_id,
       c.created_at, c.deadline
FROM confirmations c
JOIN agents a ON a.id = c.agent_id
JOIN wallets w ON w.id = a.wallet_id
WHERE c.kind = 'lessor_onboarding'
  AND c.status = 'pending'
ORDER BY c.created_at ASC, c.id ASC;

-- name: ListAdminLessorProfiles :many
-- Admin console read: every lessor profile (deterministic order).
SELECT user_id, display_name, region_id, status,
       reputation_score, uptime_pct, created_at, updated_at
FROM lessor_profiles
ORDER BY user_id ASC;

-- name: ListAdminRetirements :many
-- Admin console read: every node_retirements row joined with its node
-- (deterministic order; all fields server-owned).
SELECT r.node_id, n.owner_id, n.region_id, n.node_class,
       n.status AS node_status,
       r.status, r.announced_at, r.effective_at
FROM node_retirements r
JOIN nodes n ON n.id = r.node_id
ORDER BY r.effective_at ASC, r.node_id ASC;
