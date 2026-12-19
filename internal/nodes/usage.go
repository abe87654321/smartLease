package nodes

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/region"
)

const (
	maxUsageTokensPerBatch = int64(1_000_000_000)
	maxUsageBatchWindow    = 24 * time.Hour
)

var usageBatchIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// UsageBatchInput is one metered usage batch pushed by a node gateway
// (IMPLEMENTATION.md §4.5, §6.6). NodeID is never taken from the body; it is
// derived from the authenticated client certificate by the control channel.
type UsageBatchInput struct {
	BatchID     string    `json:"batch_id"`
	LeaseID     string    `json:"lease_id"`
	TokensIn    int64     `json:"tokens_in"`
	TokensOut   int64     `json:"tokens_out"`
	TokensCache int64     `json:"tokens_cache"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// Validate checks the batch structural invariants before storage.
func (in UsageBatchInput) Validate() error {
	if !usageBatchIDPattern.MatchString(in.BatchID) {
		return fmt.Errorf("%w: bad batch_id", ErrInvalidNode)
	}
	if strings.TrimSpace(in.LeaseID) == "" || len(in.LeaseID) > 128 {
		return fmt.Errorf("%w: lease_id is required", ErrInvalidNode)
	}
	if in.TokensIn < 0 || in.TokensOut < 0 || in.TokensCache < 0 {
		return fmt.Errorf("%w: token counts must not be negative", ErrInvalidNode)
	}
	if in.TokensIn > maxUsageTokensPerBatch || in.TokensOut > maxUsageTokensPerBatch || in.TokensCache > maxUsageTokensPerBatch {
		return fmt.Errorf("%w: token counts exceed the per-batch limit", ErrInvalidNode)
	}
	if in.TokensCache > in.TokensIn {
		return fmt.Errorf("%w: tokens_cache must not exceed tokens_in", ErrInvalidNode)
	}
	if in.WindowStart.IsZero() || in.WindowEnd.IsZero() || in.WindowEnd.Before(in.WindowStart) ||
		in.WindowEnd.Sub(in.WindowStart) > maxUsageBatchWindow {
		return fmt.Errorf("%w: invalid usage window", ErrInvalidNode)
	}
	return nil
}

// UsageBatchResult reports whether a batch was newly stored or was an
// idempotent duplicate for (node_id, batch_id).
type UsageBatchResult struct {
	SpecVersion string `json:"spec_version"`
	LeaseID     string `json:"lease_id"`
	BatchID     string `json:"batch_id"`
	Accepted    bool   `json:"accepted"`
	Duplicate   bool   `json:"duplicate"`
}

// ReportUsageBatch stores a metered usage batch for the node's assigned lease
// into usage_batches. Insert is idempotent on (node_id, batch_id); the worker
// usage.ingest prices and charges pending rows.
func (s *Service) ReportUsageBatch(ctx context.Context, nodeID string, in UsageBatchInput) (UsageBatchResult, error) {
	if strings.TrimSpace(nodeID) == "" {
		return UsageBatchResult{}, fmt.Errorf("%w: node_id is required", ErrInvalidNode)
	}
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	if err := in.Validate(); err != nil {
		return UsageBatchResult{}, err
	}
	if in.WindowEnd.After(s.now().UTC().Add(5 * time.Minute)) {
		return UsageBatchResult{}, fmt.Errorf("%w: usage window is too far in the future", ErrInvalidNode)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return UsageBatchResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	nodeRow, err := q.GetNodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UsageBatchResult{}, ErrNodeNotFound
		}
		return UsageBatchResult{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return UsageBatchResult{}, ErrNodeDisabled
	}
	leaseRow, err := q.GetLeaseByID(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UsageBatchResult{}, ErrAssignmentNotFound
		}
		return UsageBatchResult{}, err
	}
	if !leaseRow.NodeID.Valid || leaseRow.NodeID.String != node.ID {
		return UsageBatchResult{}, ErrNodeNotAssigned
	}
	if leaseRow.RegionID != node.RegionID {
		return UsageBatchResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leaseRow.RegionID}
	}
	if leaseRow.PeriodStart.Valid && in.WindowStart.Before(leaseRow.PeriodStart.Time) {
		return UsageBatchResult{}, fmt.Errorf("%w: usage window starts before the lease period", ErrInvalidNode)
	}
	switch leaseRow.State {
	case "provisioning", "active", "expiring", "terminating":
	default:
		return UsageBatchResult{}, ErrInvalidStateTransition
	}
	rows, err := q.InsertUsageBatch(ctx, db.InsertUsageBatchParams{
		NodeID:      node.ID,
		BatchID:     in.BatchID,
		LeaseID:     pgtype.Text{String: leaseRow.ID, Valid: true},
		TokensIn:    pgtype.Int8{Int64: in.TokensIn, Valid: true},
		TokensOut:   pgtype.Int8{Int64: in.TokensOut, Valid: true},
		TokensCache: pgtype.Int8{Int64: in.TokensCache, Valid: true},
		WindowStart: ts(in.WindowStart),
		WindowEnd:   ts(in.WindowEnd),
	})
	if err != nil {
		return UsageBatchResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return UsageBatchResult{}, err
	}
	return UsageBatchResult{
		SpecVersion: SpecVersion,
		LeaseID:     leaseRow.ID,
		BatchID:     in.BatchID,
		Accepted:    rows == 1,
		Duplicate:   rows == 0,
	}, nil
}

// UsageBatchWindowNow is a small helper for tests/callers building gateway
// batches with a UTC window.
func UsageBatchWindowNow(now time.Time) (time.Time, time.Time) {
	start := now.UTC()
	return start, start.Add(time.Second)
}
