package lessor

import (
	"context"
	"errors"
	"strings"
)

// ListNodesForOwner returns the acting lessor's own nodes only. A
// non-lessor gets the no-oracle ErrProfileNotFound (404); another owner's
// nodes are simply not in the result (the query is owner-scoped, so a
// cross-owner probe cannot distinguish "not mine" from "does not exist").
func (s *Service) ListNodesForOwner(ctx context.Context, agentID string) ([]OwnerNode, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if _, err := s.store.GetProfile(ctx, actor.UserID); err != nil {
		return nil, err
	}
	return s.store.ListOwnerNodes(ctx, actor.UserID, s.now().UTC())
}

// AssignNode claims a platform node for the acting lessor (DESIGN §9.3):
// the node becomes a community node owned by the user. claimCode is the
// one-time code the node obtained over its mTLS control channel: it proves
// that the caller controls the machine, a node id alone proves nothing.
// Preconditions:
//   - the acting user is an ACTIVE lessor (lessor role + active profile);
//     a non-lessor or pending lessor gets the no-oracle ErrNodeNotFound (404);
//   - the node exists, is unowned, and is in 'available' status — a cross-
//     owner claim is the same 404 as an unknown node (no steal, no oracle).
//     'available' is the only status in which a node holds no contract: a
//     node under an active lease or pool deployment is 'assigned'/'active'
//     (or 'offline'), so a claim can never flip trust under an active
//     contract (fix F4);
//   - the node's region equals the profile region (hard rule 10);
//   - the node is not retiring (no node_retirements row in notice/retiring
//     with effective_at > now — the B3-07 predicate);
//   - claimCode is the node's current, unexpired claim code; a missing, wrong,
//     expired or used code is the same 404 as an unknown node;
//   - the node's class is offered for its region (the §9.3 community-node
//     eligibility rule, read from the pricing catalog). This typed 409 is
//     only reported to a caller with a valid code.
//
// The claim itself is a guarded UPDATE (owner_id IS NULL AND status =
// 'available') inside the store transaction, which additionally re-verifies
// no active lease or pool deployment row exists under the node row lock
// (fix F4 defense in depth): a concurrent claim or a state flip gets 0 rows
// and rolls back — one winner, no oracle.
func (s *Service) AssignNode(ctx context.Context, agentID, nodeID, claimCode string) (OwnerNode, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return OwnerNode{}, err
	}
	claimCode = strings.TrimSpace(claimCode)
	if strings.TrimSpace(nodeID) == "" || claimCode == "" {
		return OwnerNode{}, ErrNodeNotFound
	}
	profile, err := s.store.GetProfile(ctx, actor.UserID)
	if err != nil {
		// No oracle: not being a lessor looks exactly like the node not
		// existing (existence is never revealed to non-active lessors).
		if errors.Is(err, ErrProfileNotFound) {
			return OwnerNode{}, ErrNodeNotFound
		}
		return OwnerNode{}, err
	}
	hasRole, err := s.store.HasLessorRole(ctx, actor.UserID)
	if err != nil {
		return OwnerNode{}, err
	}
	if !hasRole || profile.Status != ProfileActive {
		// No oracle: not being an active lessor looks exactly like the node
		// not existing (existence is never revealed to non-active lessors).
		return OwnerNode{}, ErrNodeNotFound
	}
	// Lock-free pre-reads for precise error typing; the store transaction
	// re-checks every predicate under the node row lock and the guarded
	// UPDATE is the authoritative gate.
	node, err := s.store.GetNode(ctx, nodeID, s.now().UTC())
	if err != nil {
		return OwnerNode{}, err
	}
	if node.OwnerID != "" {
		return OwnerNode{}, ErrNodeNotFound
	}
	// Only 'available' nodes are claimable: a node under an active lease or
	// pool deployment is 'assigned'/'active' (or 'offline') and must not
	// have its trust flipped under a contract (fix F4). The store tx
	// re-checks the status plus the lease/pool rows under the row lock.
	if node.Status != "available" || node.Retiring {
		return OwnerNode{}, ErrNodeNotFound
	}
	if node.RegionID != profile.RegionID {
		return OwnerNode{}, ErrNodeNotFound
	}
	return s.store.AssignNode(ctx, AssignNodeParams{
		NodeID:         nodeID,
		OwnerID:        actor.UserID,
		WalletID:       actor.WalletID,
		AgentID:        actor.AgentID,
		ExpectedRegion: profile.RegionID,
		ClaimCodeHash:  HashClaimCode(claimCode),
		ClassOffered:   s.catalogOffersClass(node.RegionID, node.NodeClass),
		Now:            s.now().UTC(),
	})
}

// catalogOffersClass reports whether the catalog offers the node class in
// the region (a community node must sit on a real regional offering —
// §9.3). The store transaction's guarded UPDATE remains the authority for
// ownership state; this gate types the 409 NO_CAPACITY answer.
func (s *Service) catalogOffersClass(regionID, nodeClass string) bool {
	return s.catalog.OffersClass(regionID, nodeClass)
}

// trust values, mirroring nodes.Trust (the wire enum). Declared here rather
// than imported: internal/nodes already imports internal/db, and this
// package is imported by internal/db (Store implementation) — an import
// through nodes would cycle.
const (
	TrustPlatform  = "platform"
	TrustCommunity = "community"
)
