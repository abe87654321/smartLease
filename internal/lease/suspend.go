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
//
// Suspension requires a signed lease-contract/1.2 retention term (v1.2 B0-07
// ruling): a contract without a usable
// pricing.retention.release_after_hours term is rejected with
// ErrInvalidStateTransition (HTTP 409) and the lease stays active — there is
// no platform-default window fallback.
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
	hours, err := retentionReleaseHours(c)
	if err != nil {
		// v1.2 B0-07 ruling (DECISIONS.md): the suspended state and the
		// pricing.retention term are lease-contract/1.2 concepts. A contract
		// without a signed retention term keeps its signed meaning and cannot
		// be suspended — reject like any other illegal state transition, with
		// no state change, no window write and no ledger entry. Cancel and
		// auto-release of a SUSPENDED lease are therefore always a lease whose
		// signed contract carries a usable retention term (they fail closed
		// otherwise).
		return TransitionResult{}, fmt.Errorf("%w: contract has no signed pricing.retention term; suspend requires lease-contract/1.2", ErrInvalidStateTransition)
	}
	releaseAt := now.Add(time.Duration(hours) * time.Hour)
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
	row, err := q.GetContractByLeaseIDForUpdate(ctx, nullableText(leaseRow.ID))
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

// retentionReleaseHours reads the signed release deadline (hours) from the
// lease's contract. The suspension window is a signed lease-contract/1.2 term
// (DESIGN.md §4.3): a contract without a usable
// pricing.retention.release_after_hours term fails closed with
// ErrContractInvalid — there is no platform-default fallback, so suspend,
// retention billing and auto-release of a suspended lease always run on
// signed numbers.
func retentionReleaseHours(c contract.Contract) (int, error) {
	if c.Pricing.Retention != nil && c.Pricing.Retention.ReleaseAfterHours >= 1 {
		return c.Pricing.Retention.ReleaseAfterHours, nil
	}
	return 0, fmt.Errorf("%w: contract has no usable pricing.retention.release_after_hours term", ErrContractInvalid)
}

// suspensionExpired reports whether a suspension window's release deadline has
// been reached or passed. Past the deadline the lease can only be settled and
// terminated by the release worker (B0-07), not resumed. A missing window is
// not expired (defensive; a suspended lease always has one).
func suspensionExpired(now time.Time, releaseAt pgtype.Timestamptz) bool {
	return releaseAt.Valid && !now.Before(releaseAt.Time)
}
