package lease

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/pricing"
)

// Suspend suspends an active lease (v1.2 C-1, DESIGN.md §4.2/§4.3). The lease
// keeps its hold and node; from this point it bills the signed
// pricing.retention rate instead of the rental rate. The suspension window
// (suspended_at, suspend_release_at = suspended_at +
// contract.pricing.retention.release_after_hours) is written in the same
// transaction as the state transition, ledger entry, event and audit row, and
// returned on the TransitionResult so the API never re-reads the row.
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
	c, err := verifyContractLocked(ctx, q, row)
	if err != nil {
		return TransitionResult{}, err
	}
	releaseAt := now.Add(time.Duration(retentionReleaseHours(c)) * time.Hour)
	tr, err := transitionLocked(ctx, tx, row, TriggerSuspend, "", nil, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := q.SetLeaseSuspensionWindow(ctx, db.SetLeaseSuspensionWindowParams{
		ID:               row.ID,
		SuspendedAt:      ts(now),
		SuspendReleaseAt: ts(releaseAt),
		Version:          int32(tr.Version),
	}); err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	tr.SuspendedAt = &now
	tr.SuspendReleaseAt = &releaseAt
	return tr, nil
}

// Resume resumes a suspended lease (v1.2 C-1). The lease returns to active
// and bills the full rental rate again; the suspension window is cleared in
// the same transaction as the state transition, ledger entry, event and audit
// row.
//
// Once suspend_release_at has been reached or passed, Resume is rejected with
// ErrInvalidStateTransition: the lease stays suspended until the release
// worker settles and terminates it (B0-07). Resume must never terminate the
// lease itself — that would bypass hold settlement and endpoint key
// revocation, which the worker owns. The deadline check runs under the lease
// row lock, so a concurrent release cannot race it.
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
	if suspensionExpired(now, row.SuspendReleaseAt) {
		return TransitionResult{}, fmt.Errorf("%w: suspend release deadline has passed; the lease will be settled and terminated", ErrInvalidStateTransition)
	}
	if _, err := verifyContractLocked(ctx, q, row); err != nil {
		return TransitionResult{}, err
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

// verifyContractLocked loads the lease's signed contract with FOR UPDATE
// inside the caller's transaction and re-verifies its integrity before the
// suspension window is computed from it: the body must decode, validate,
// carry the matching contract id and hash to the stored body_hash in
// constant time (SI-12 parity with the read and billing paths). Any mismatch
// fails closed with ErrContractInvalid before anything is written.
func verifyContractLocked(ctx context.Context, q *db.Queries, leaseRow db.Lease) (contract.Contract, error) {
	if !leaseRow.ContractID.Valid || strings.TrimSpace(leaseRow.ContractID.String) == "" {
		return contract.Contract{}, ErrContractNotFound
	}
	row, err := q.GetContractByLeaseIDForUpdate(ctx, leaseRow.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.Contract{}, ErrContractNotFound
		}
		return contract.Contract{}, err
	}
	if row.ID != leaseRow.ContractID.String {
		return contract.Contract{}, ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(row.Body, &c); err != nil {
		return contract.Contract{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return contract.Contract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != row.ID {
		return contract.Contract{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputed, err := contract.Hash(c)
	if err != nil {
		return contract.Contract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(row.BodyHash) != 32 || subtle.ConstantTimeCompare(recomputed[:], row.BodyHash) != 1 {
		return contract.Contract{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	return c, nil
}

// retentionReleaseHours reads the signed suspension window from the lease's
// contract. Pre-v1.2 contracts (spec_version 1.1, no pricing.retention term)
// fall back to the platform default so suspension keeps working for leases
// signed before the C-1 term existed.
func retentionReleaseHours(c contract.Contract) int {
	if c.Pricing.Retention != nil && c.Pricing.Retention.ReleaseAfterHours >= 1 {
		return c.Pricing.Retention.ReleaseAfterHours
	}
	return pricing.DefaultSuspendReleaseHours
}

// suspensionExpired reports whether a suspension window's release deadline has
// been reached or passed. Past the deadline the lease can only be settled and
// terminated by the release worker (B0-07), not resumed. A missing window is
// not expired (defensive; a suspended lease always has one).
func suspensionExpired(now time.Time, releaseAt pgtype.Timestamptz) bool {
	return releaseAt.Valid && !now.Before(releaseAt.Time)
}
