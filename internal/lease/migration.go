package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/nodes"
)

// ErrMigrationPlacementBlocked is returned when a migration offer has no
// usable same-region target node (no capacity at offer time, or the offered
// target became unavailable/retired/draining/offline before acceptance).
var ErrMigrationPlacementBlocked = errors.New("lease: migration target node unavailable")

// acceptPendingMigrationOffer accepts and performs the latest unplaced
// same-region migration offer for the lease when one exists: it locks the
// target/source nodes (sorted id order) then the lease, verifies the stored
// contract and the target node (same region/node class/trust/location class,
// available, heartbeat fresh enough, not retiring/draining), re-points the
// lease at the target node (active stays active, version bumped), marks the
// offer placed, releases the source node if it was active/assigned, and
// writes the lease.migrated ledger/event/audit row atomically. Returns
// handled=false when the lease has no pending offer (the caller records a
// lessee-requested migration offer as before).
func (s *Service) acceptPendingMigrationOffer(ctx context.Context, tx pgx.Tx, q *db.Queries, pre db.Lease, now time.Time) (TransitionResult, bool, error) {
	offer, err := q.FindPendingMigrationOfferForLease(ctx, pre.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, false, nil
		}
		return TransitionResult{}, true, err
	}
	if !offer.TargetNodeID.Valid || strings.TrimSpace(offer.TargetNodeID.String) == "" {
		return TransitionResult{}, true, fmt.Errorf("%w: offer has no target node", ErrMigrationPlacementBlocked)
	}
	targetID := strings.TrimSpace(offer.TargetNodeID.String)
	sourceID := strings.TrimSpace(offer.NodeID)
	if targetID == sourceID {
		return TransitionResult{}, true, fmt.Errorf("%w: target equals source node", ErrMigrationPlacementBlocked)
	}
	// Lock node rows in sorted id order (node -> lease matches heartbeat and
	// the other node control paths, and a deterministic two-node order avoids
	// deadlocks with concurrent placement/retirement on the two nodes).
	nodeIDs := []string{targetID}
	if sourceID != "" {
		nodeIDs = append(nodeIDs, sourceID)
	}
	sort.Strings(nodeIDs)
	var targetRow db.Node
	for _, id := range nodeIDs {
		row, err := q.GetNodeByIDForUpdate(ctx, id)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if id == targetID {
					return TransitionResult{}, true, fmt.Errorf("%w: target node %s not found", ErrMigrationPlacementBlocked, targetID)
				}
				continue
			}
			return TransitionResult{}, true, err
		}
		if id == targetID {
			targetRow = row
		}
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, pre.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, true, ErrLeaseNotFound
		}
		return TransitionResult{}, true, err
	}
	if leaseRow.State != StateActive {
		return TransitionResult{}, true, ErrInvalidStateTransition
	}
	if !leaseRow.NodeID.Valid || leaseRow.NodeID.String != sourceID {
		return TransitionResult{}, true, ErrVersionConflict
	}
	lockedOffer, err := q.GetMigrationOfferByIDForUpdate(ctx, offer.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, true, ErrVersionConflict
		}
		return TransitionResult{}, true, err
	}
	if lockedOffer.PlacedAt.Valid || !lockedOffer.TargetNodeID.Valid || lockedOffer.TargetNodeID.String != targetID {
		return TransitionResult{}, true, ErrVersionConflict
	}
	c, _, err := loadVerifiedContractRead(ctx, q, leaseRow)
	if err != nil {
		return TransitionResult{}, true, err
	}
	if c.Region != leaseRow.RegionID {
		return TransitionResult{}, true, fmt.Errorf("%w: contract region mismatch", ErrContractInvalid)
	}
	if c.Parties.Lessee.Wallet != leaseRow.WalletID || c.Parties.Lessee.Agent != leaseRow.AgentID {
		return TransitionResult{}, true, fmt.Errorf("%w: contract parties mismatch", ErrContractInvalid)
	}
	if targetRow.RegionID != leaseRow.RegionID ||
		targetRow.NodeClass != c.Parties.Lessor.NodeClass ||
		string(targetRow.Trust) != c.Parties.Lessor.NodeTrust ||
		string(targetRow.LocationClass) != c.Node.LocationClass ||
		targetRow.Status != nodes.NodeStatusAvailable {
		return TransitionResult{}, true, fmt.Errorf("%w: target node does not match the contract or is not available", ErrMigrationPlacementBlocked)
	}
	lastHeartbeat := timeFrom(targetRow.LastHeartbeat)
	if lastHeartbeat.IsZero() || lastHeartbeat.Before(now.Add(-s.nodeOfflineTmo)) {
		return TransitionResult{}, true, fmt.Errorf("%w: target node heartbeat is stale", ErrMigrationPlacementBlocked)
	}
	blocked, err := q.NodeMigrationPlacementBlocked(ctx, db.NodeMigrationPlacementBlockedParams{NodeID: targetID, Column2: ts(now)})
	if err != nil {
		return TransitionResult{}, true, err
	}
	if blocked.Bool {
		return TransitionResult{}, true, fmt.Errorf("%w: target node is retiring or draining", ErrMigrationPlacementBlocked)
	}
	rows, err := q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: targetID, Status: nodes.NodeStatusAvailable, Status_2: nodes.NodeStatusAssigned,
	})
	if err != nil {
		return TransitionResult{}, true, err
	}
	if rows != 1 {
		return TransitionResult{}, true, fmt.Errorf("%w: target node status changed", ErrMigrationPlacementBlocked)
	}
	rows, err = q.ReassignLeaseNode(ctx, db.ReassignLeaseNodeParams{
		ID: leaseRow.ID, NodeID: nullableText(targetID), NodeID_2: nullableText(sourceID), Version: leaseRow.Version,
	})
	if err != nil {
		return TransitionResult{}, true, err
	}
	if rows != 1 {
		return TransitionResult{}, true, ErrVersionConflict
	}
	if rows, err := q.MarkMigrationOfferPlaced(ctx, db.MarkMigrationOfferPlacedParams{
		ID: lockedOffer.ID, AcceptedAt: ts(now),
	}); err != nil {
		return TransitionResult{}, true, err
	} else if rows != 1 {
		return TransitionResult{}, true, ErrVersionConflict
	}
	if sourceID != "" {
		if err := q.ReleaseMigratedSourceNode(ctx, sourceID); err != nil {
			return TransitionResult{}, true, err
		}
	}
	nextVersion := int(leaseRow.Version) + 1
	payload, err := json.Marshal(struct {
		LeaseID    string `json:"lease_id"`
		OfferID    string `json:"offer_id"`
		FromNodeID string `json:"from_node_id"`
		ToNodeID   string `json:"to_node_id"`
		Version    int    `json:"version"`
		Trigger    string `json:"trigger"`
	}{
		LeaseID: leaseRow.ID, OfferID: lockedOffer.ID,
		FromNodeID: sourceID, ToNodeID: targetID,
		Version: nextVersion, Trigger: "migration_placed",
	})
	if err != nil {
		return TransitionResult{}, true, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      "lease.migrated",
		RefID:     leaseRow.ID,
		Body:      payload,
		CreatedAt: now,
	})
	if err != nil {
		return TransitionResult{}, true, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  leaseRow.WalletID,
		AgentID:   nullableText(leaseRow.AgentID),
		Type:      "lease.migrated",
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return TransitionResult{}, true, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(leaseRow.AgentID),
		UserID:       pgtype.Text{},
		Action:       "lease.migrated",
		ParamsDigest: entry.Hash[:],
		Result:       nullableText("migration_placed"),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return TransitionResult{}, true, err
	}
	return TransitionResult{
		LeaseID:   leaseRow.ID,
		From:      State(leaseRow.State),
		To:        StateActive,
		Version:   nextVersion,
		EventType: "lease.migrated",
		LedgerSeq: entry.Seq,
	}, true, nil
}
