// Self-use drain control channel (B3-04 — DESIGN.md §9.3/§10.1,
// IMPLEMENTATION.md §6.15).
//
// The owner's self-use window walks declared -> draining -> drained ->
// active -> cancelled (worker 'calendar.drain' + this control endpoint).
// The node agent enforces the drain at its gateway (503 NODE_DRAINING for
// every authenticated request, in-flight finish, no metering on refusals)
// and reports drain-complete here when it stops accepting new work. The
// report is a guarded UPDATE — a late or duplicate report for a window that
// already moved past 'drained' is an idempotent no-op, never an error.
package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
)

// DrainCompleteResult is the ack of POST /node/v1/drain-complete.
type DrainCompleteResult struct {
	SpecVersion string `json:"spec_version"`
	NodeID      string `json:"node_id"`
	// WindowID is the self_use window the report applied to (empty when the
	// node had no active drain window).
	WindowID string `json:"window_id,omitempty"`
	// Status is 'drained' when the report moved the window, 'no_active_drain'
	// when the node has no drain window to report (late/duplicate report —
	// the idempotent no-op ack).
	Status string `json:"status"`
}

// Drain-complete status values.
const (
	DrainCompleteStatusDrained       = "drained"
	DrainCompleteStatusNoActiveDrain = "no_active_drain"
)

// ReportDrainComplete implements ControlBackend: the node agent reports it
// stopped accepting new requests for its self-use drain. The guarded
// declared/draining -> drained transition plus the node.drain_completed
// event/audit commit in one transaction. The identity is the verified mTLS
// client certificate (node.ID) — the body carries no identity fields.
func (s *Service) ReportDrainComplete(ctx context.Context, nodeID string) (DrainCompleteResult, error) {
	if nodeID == "" {
		return DrainCompleteResult{}, ErrNodeNotFound
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return DrainCompleteResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	drain, err := q.GetNodeActiveDrainWindow(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.Commit(ctx); err != nil {
				return DrainCompleteResult{}, err
			}
			return DrainCompleteResult{
				SpecVersion: SpecVersion, NodeID: nodeID,
				Status: DrainCompleteStatusNoActiveDrain,
			}, nil
		}
		return DrainCompleteResult{}, err
	}
	rows, err := q.ReportDrainCompleteWindow(ctx, db.ReportDrainCompleteWindowParams{
		ID: drain.ID, UpdatedAt: ts(now),
	})
	if err != nil {
		return DrainCompleteResult{}, err
	}
	if rows != 1 {
		// Already drained (duplicate report) or already active/cancelled
		// (late report): idempotent no-op ack — the node keeps draining
		// until the window ends, and re-reporting is safe.
		if err := tx.Commit(ctx); err != nil {
			return DrainCompleteResult{}, err
		}
		return DrainCompleteResult{
			SpecVersion: SpecVersion, NodeID: nodeID, WindowID: drain.ID,
			Status: DrainCompleteStatusNoActiveDrain,
		}, nil
	}
	// The guarded UPDATE locked the window row; read its fields for the
	// event payload (owner is the audit principal).
	w, err := q.GetCalendarWindowForUpdate(ctx, drain.ID)
	if err != nil {
		return DrainCompleteResult{}, err
	}
	payload, err := json.Marshal(struct {
		WindowID string `json:"window_id"`
		NodeID   string `json:"node_id"`
		OwnerID  string `json:"owner_id"`
		Kind     string `json:"kind"`
		RegionID string `json:"region_id"`
		Status   string `json:"status"`
	}{
		WindowID: w.ID, NodeID: w.NodeID, OwnerID: w.OwnerID,
		Kind: w.Kind, RegionID: w.RegionID, Status: w.Status,
	})
	if err != nil {
		return DrainCompleteResult{}, err
	}
	if err := writeDrainLifecycleEvent(ctx, q, "node.drain_completed", w.OwnerID, payload, now); err != nil {
		return DrainCompleteResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return DrainCompleteResult{}, err
	}
	return DrainCompleteResult{
		SpecVersion: SpecVersion, NodeID: nodeID, WindowID: drain.ID,
		Status: DrainCompleteStatusDrained,
	}, nil
}

// writeDrainLifecycleEvent records a platform-scoped self-use lifecycle
// event plus an audit row whose principal is the window owner (the
// writePoolDeploymentEvent precedent; the drain is a platform operation
// driven by the owner's calendar — no acting agent, no wallet stream).
func writeDrainLifecycleEvent(ctx context.Context, q *db.Queries, eventType, ownerID string, payload []byte, now time.Time) error {
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  "",
		AgentID:   pgtype.Text{},
		Type:      eventType,
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	return q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       nullableText(ownerID),
		Action:       eventType,
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(now),
	})
}
