package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/pricing"
)

// Suspend suspends an active lease (v1.2 C-1, DESIGN.md §4.2/§4.3). The lease
// keeps its hold and node; from this point it bills the signed
// pricing.retention rate instead of the rental rate. The suspension window
// (suspended_at, suspend_release_at = suspended_at +
// contract.pricing.retention.release_after_hours) is written in the same
// transaction as the state transition, ledger entry, event and audit row.
// Only the owning agent may suspend; any other agent/wallet sees the lease as
// not found.
func (s *Service) Suspend(ctx context.Context, leaseID, agentID string) (TransitionResult, error) {
	leaseID = strings.TrimSpace(leaseID)
	agentID = strings.TrimSpace(agentID)
	if leaseID == "" || agentID == "" {
		return TransitionResult{}, fmt.Errorf("%w: lease_id and agent_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	row, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if row.AgentID != agentID {
		return TransitionResult{}, ErrLeaseNotFound
	}
	if State(row.State) != StateActive {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	hours, err := retentionReleaseHours(ctx, q, row)
	if err != nil {
		return TransitionResult{}, err
	}
	tr, err := transitionLocked(ctx, tx, row, TriggerSuspend, "", nil, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := q.SetLeaseSuspensionWindow(ctx, db.SetLeaseSuspensionWindowParams{
		ID:               row.ID,
		SuspendedAt:      ts(now),
		SuspendReleaseAt: ts(now.Add(time.Duration(hours) * time.Hour)),
		Version:          int32(tr.Version),
	}); err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return tr, nil
}

// Resume resumes a suspended lease (v1.2 C-1). The lease returns to active
// and bills the full rental rate again; the suspension window is cleared in
// the same transaction as the state transition, ledger entry, event and audit
// row.
func (s *Service) Resume(ctx context.Context, leaseID, agentID string) (TransitionResult, error) {
	leaseID = strings.TrimSpace(leaseID)
	agentID = strings.TrimSpace(agentID)
	if leaseID == "" || agentID == "" {
		return TransitionResult{}, fmt.Errorf("%w: lease_id and agent_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	row, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if row.AgentID != agentID {
		return TransitionResult{}, ErrLeaseNotFound
	}
	if State(row.State) != StateSuspended {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	tr, err := transitionLocked(ctx, tx, row, TriggerResume, "", nil, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := q.ClearLeaseSuspension(ctx, db.ClearLeaseSuspensionParams{
		ID:      row.ID,
		Version: int32(tr.Version),
	}); err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return tr, nil
}

// retentionReleaseHours reads the signed suspension window from the lease's
// contract. Pre-v1.2 contracts (spec_version 1.1, no pricing.retention term)
// fall back to the platform default so suspension keeps working for leases
// signed before the C-1 term existed.
func retentionReleaseHours(ctx context.Context, q *db.Queries, row db.Lease) (int, error) {
	if !row.ContractID.Valid || strings.TrimSpace(row.ContractID.String) == "" {
		return pricing.DefaultSuspendReleaseHours, nil
	}
	contractRow, err := q.GetContractByLeaseID(ctx, row.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pricing.DefaultSuspendReleaseHours, nil
		}
		return 0, err
	}
	var c contract.Contract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return 0, fmt.Errorf("%w: decode retention term: %v", ErrContractInvalid, err)
	}
	if c.Pricing.Retention == nil || c.Pricing.Retention.ReleaseAfterHours < 1 {
		return pricing.DefaultSuspendReleaseHours, nil
	}
	return c.Pricing.Retention.ReleaseAfterHours, nil
}
