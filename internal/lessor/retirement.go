// Node retirement (v1.2 Tier 3, B3-07 — DESIGN.md §9.3/§10.1,
// IMPLEMENTATION.md §6.17).
//
// The owner retires one of their own nodes with a 30-day notice. The
// server computes effective_at = now + notice (default 30 days, env
// NODE_RETIREMENT_NOTICE_DAYS) — the request carries no body and the owner
// never sets the effective time (emergency shortening is a separate audited
// admin action, B3-09). During the notice no new admission (leases/sessions/
// plans) is granted on the node — the shared §6.15 predicate (NodeRetiring)
// plus the pool deployment exclusions — while active leases keep running.
// At effective the node.retire worker (advisory lock worker:node.retire)
// runs the fan-out in ONE idempotent transaction: same-region migration
// offers for the node's active leases (lease.migration_offered, deduped per
// lease/node/effective_at), the node disabled (the control channel rejects
// disabled nodes — the credential revocation of the platform-side
// retirement), the node's pool deployment disabled, its leases' endpoint
// keys and the deployment's live token sessions cascade-revoked, and the
// row closed to 'retired'. The owner cannot un-retire silently: no route
// cancels a retirement (B3-09 owns any explicit, audited cancellation).
package lessor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultRetirementNotice is the default retirement notice period
	// (DESIGN §9.3: 30 days, configurable server-side via
	// NODE_RETIREMENT_NOTICE_DAYS).
	DefaultRetirementNotice = 30 * 24 * time.Hour

	// Retirement row statuses (node_retirements.status, migration 0024):
	// notice (announced, in the notice period) -> retiring (the
	// effective-time fan-out is in flight; a crashed attempt lands here and
	// the next tick completes it) -> retired (terminal).
	RetirementStatusNotice   = "notice"
	RetirementStatusRetiring = "retiring"
	RetirementStatusRetired  = "retired"

	// RetirementReasonNodeRetirement is the server-owned reason code
	// recorded in the retirement migration offer rows (migration_offers
	// .reason). Retirement offers are a platform guarantee at the owner's
	// withdrawal, not the contract SLA site-outage offer (SITE_OUTAGE).
	RetirementReasonNodeRetirement = "NODE_RETIREMENT"

	// RetirementRevokeReason is the pinned reason for the cascade
	// endpoint.key_revoked / token_session.revoked events of the
	// retirement (the B2-06 plan_expired pattern).
	RetirementRevokeReason = "node_retired"
)

var (
	// ErrRetirementNotFound is the no-oracle sentinel for retirement
	// requests: unknown node, cross-owner node, platform node (no owner),
	// region mismatch, or an already-retired node. Every case maps to the
	// same 404 (existence is never revealed).
	ErrRetirementNotFound = errors.New("lessor: node retirement not found")
	// ErrAlreadyRetiring is returned when the node already has a
	// retirement row in notice/retiring status. Maps to 409
	// INVALID_STATE_TRANSITION.
	ErrAlreadyRetiring = errors.New("lessor: node retirement already in progress")
)

// Retirement is a node_retirements row plus the node attributes at
// announcement (no secrets: cert fingerprints and tunnel credentials never
// leave the registry).
type Retirement struct {
	NodeID      string
	OwnerID     string
	RegionID    string
	NodeClass   string
	Trust       string
	NodeStatus  string
	AnnouncedAt time.Time
	EffectiveAt time.Time
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// RetireParams is passed to Store.RequestRetirement atomically. The acting
// wallet + agent scope the node.retiring event and the audit row.
// EffectiveAt is server-computed (now + notice period) — never
// client-supplied.
type RetireParams struct {
	NodeID         string
	OwnerID        string
	WalletID       string
	AgentID        string
	ExpectedRegion string
	Now            time.Time
	EffectiveAt    time.Time
}

// RetiredNodeResult reports the effective-time fan-out for one node.
type RetiredNodeResult struct {
	NodeID                 string
	MigrationOffers        int
	RevokedEndpointKeys    int
	RevokedSessions        int
	PoolDeploymentDisabled int
}

// RetirementTickResult reports one node.retire worker tick.
type RetirementTickResult struct {
	Retired                int
	MigrationOffers        int
	RevokedEndpointKeys    int
	RevokedSessions        int
	PoolDeploymentDisabled int
}

// RequestRetirement starts the 30-day retirement notice for the acting
// lessor's own node. effective_at is always server-computed (now + notice
// period — DESIGN §9.3: the owner can never set the effective time). The
// store transaction locks the node row and re-checks the owner/region
// predicates under the lock (no-oracle 404); an existing notice/retiring
// row is a 409.
func (s *Service) RequestRetirement(ctx context.Context, agentID, nodeID string) (Retirement, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return Retirement{}, err
	}
	if strings.TrimSpace(nodeID) == "" {
		return Retirement{}, ErrRetirementNotFound
	}
	// The same no-oracle gate as the other "my nodes" operations: not being
	// an active lessor looks exactly like the node not existing.
	profile, err := s.store.GetProfile(ctx, actor.UserID)
	if err != nil {
		if errors.Is(err, ErrProfileNotFound) {
			return Retirement{}, ErrRetirementNotFound
		}
		return Retirement{}, err
	}
	hasRole, err := s.store.HasLessorRole(ctx, actor.UserID)
	if err != nil {
		return Retirement{}, err
	}
	if !hasRole || profile.Status != ProfileActive {
		return Retirement{}, ErrRetirementNotFound
	}
	now := s.now().UTC()
	return s.store.RequestRetirement(ctx, RetireParams{
		NodeID:         strings.TrimSpace(nodeID),
		OwnerID:        actor.UserID,
		WalletID:       actor.WalletID,
		AgentID:        actor.AgentID,
		ExpectedRegion: actor.RegionID,
		Now:            now,
		EffectiveAt:    now.Add(s.retirementNotice),
	})
}

// RunNodeRetire is one tick of the 'node.retire' worker (advisory lock
// worker:node.retire, IMPLEMENTATION §6.17): for every retirement row whose
// effective_at has arrived (status notice or retiring) the effective-time
// fan-out runs in one idempotent store transaction — same-region migration
// offers for the node's active leases (once per lease/node/effective_at),
// the node disabled, the node's pool deployment disabled, the node's lease
// endpoint keys and the deployment's live token sessions cascade-revoked,
// and the row closed to 'retired'. A node already 'retired' is a no-op
// (idempotent rerun); a node stuck at 'retiring' (a crashed attempt) is
// completed by the retry. A per-node failure reports an error without
// blocking the healthy nodes.
func (s *Service) RunNodeRetire(ctx context.Context) (RetirementTickResult, error) {
	now := s.now().UTC()
	res := RetirementTickResult{}
	due, err := s.store.ListDueRetirements(ctx, now)
	if err != nil {
		return RetirementTickResult{}, err
	}
	var errs []error
	for i := range due {
		item, ok, err := s.store.RetireNode(ctx, due[i].NodeID, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("node %s: %w", due[i].NodeID, err))
			continue
		}
		if !ok {
			continue
		}
		res.Retired++
		res.MigrationOffers += item.MigrationOffers
		res.RevokedEndpointKeys += item.RevokedEndpointKeys
		res.RevokedSessions += item.RevokedSessions
		res.PoolDeploymentDisabled += item.PoolDeploymentDisabled
	}
	return res, errors.Join(errs...)
}
