package lease_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
)

// rewriteStoredLeaseContract mutates the lease's stored contract body. With
// updateHash the body_hash is recomputed from the new canonical body (a
// consistent rewrite, used to simulate a stored pre-v1.2 contract); without
// it the old body_hash is kept (a tamper: body and hash no longer match).
func rewriteStoredLeaseContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string, updateHash bool, mutate func(*contract.Contract)) {
	t.Helper()
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE lease_id = $1`, leaseID).Scan(&body); err != nil {
		t.Fatalf("query contract body: %v", err)
	}
	var c contract.Contract
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatalf("decode contract body: %v", err)
	}
	mutate(&c)
	canonical, err := contract.CanonicalBody(c)
	if err != nil {
		t.Fatalf("CanonicalBody mutated contract: %v", err)
	}
	if !updateHash {
		if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $1 WHERE lease_id = $2`, canonical, leaseID); err != nil {
			t.Fatalf("update contract body: %v", err)
		}
		return
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatalf("Hash mutated contract: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $1, body_hash = $2 WHERE lease_id = $3`, canonical, hash[:], leaseID); err != nil {
		t.Fatalf("update contract: %v", err)
	}
}

func TestInt_B006SuspendResumeCancel(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("b006_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	clockNow := now
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })

	created, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || created.Pending {
		t.Fatalf("Create = %+v err=%v", created, err)
	}
	sig := lesseeSignature(t, created.Contract, f.lesseePriv, now)
	if _, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: created.LeaseID, AgentID: f.agentID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	detail, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	tr1, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: detail.Version, Trigger: lease.TriggerSchedulingOK,
	})
	if err != nil {
		t.Fatalf("Transition scheduling: %v", err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: tr1.Version, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatalf("Transition healthcheck: %v", err)
	}

	leaseState := func(t *testing.T, leaseID string) (state string, version int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, leaseID).Scan(&state, &version); err != nil {
			t.Fatalf("query lease state: %v", err)
		}
		return state, version
	}
	suspensionWindow := func(t *testing.T, leaseID string) (suspendedAt, releaseAt *time.Time) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT suspended_at, suspend_release_at FROM leases WHERE id = $1`, leaseID).Scan(&suspendedAt, &releaseAt); err != nil {
			t.Fatalf("query suspension window: %v", err)
		}
		return suspendedAt, releaseAt
	}
	assertTransitionRecorded := func(t *testing.T, kind, leaseID string) {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM ledger_entries WHERE kind = $1 AND ref_id = $2`, kind, leaseID).Scan(&n); err != nil {
			t.Fatalf("count ledger %s: %v", kind, err)
		}
		if n != 1 {
			t.Fatalf("ledger entries for %s/%s = %d, want 1", kind, leaseID, n)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM events WHERE type = $1 AND payload->>'lease_id' = $2`, kind, leaseID).Scan(&n); err != nil {
			t.Fatalf("count events %s: %v", kind, err)
		}
		if n != 1 {
			t.Fatalf("events for %s/%s = %d, want 1", kind, leaseID, n)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM audit_log WHERE action = $1 AND ledger_seq IN (SELECT seq FROM ledger_entries WHERE kind = $2 AND ref_id = $3)`, kind, kind, leaseID).Scan(&n); err != nil {
			t.Fatalf("count audit %s: %v", kind, err)
		}
		if n != 1 {
			t.Fatalf("audit rows for %s/%s = %d, want 1", kind, leaseID, n)
		}
	}

	state, version := leaseState(t, created.LeaseID)
	if state != string(lease.StateActive) {
		t.Fatalf("lease state = %q, want active", state)
	}

	// Resume on an active lease is not allowed.
	if _, err := svc.Resume(ctx, created.LeaseID, f.agentID); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("Resume on active err = %v, want ErrInvalidStateTransition", err)
	}

	// Suspend: active -> suspended, window set from the signed retention term
	// (48h in the test fixture), version bumped, ledger/event/audit written.
	res, err := svc.Suspend(ctx, created.LeaseID, f.agentID)
	if err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	if res.From != lease.StateActive || res.To != lease.StateSuspended || res.EventType != "lease.suspended" ||
		res.Version != version+1 || res.LedgerSeq == 0 {
		t.Fatalf("suspend result = %+v", res)
	}
	state, version = leaseState(t, created.LeaseID)
	if state != string(lease.StateSuspended) || version != res.Version {
		t.Fatalf("lease after suspend = %s v%d, want suspended v%d", state, version, res.Version)
	}
	suspendedAt, releaseAt := suspensionWindow(t, created.LeaseID)
	if suspendedAt == nil || !suspendedAt.Equal(now) {
		t.Fatalf("suspended_at = %v, want %v", suspendedAt, now)
	}
	if releaseAt == nil || !releaseAt.Equal(now.Add(48*time.Hour)) {
		t.Fatalf("suspend_release_at = %v, want %v", releaseAt, now.Add(48*time.Hour))
	}
	assertTransitionRecorded(t, "lease.suspended", created.LeaseID)

	// Duplicate suspend on a suspended lease is an invalid state transition.
	if _, err := svc.Suspend(ctx, created.LeaseID, f.agentID); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("second Suspend err = %v, want ErrInvalidStateTransition", err)
	}

	// Resume: suspended -> active, window cleared, lease.resumed recorded.
	res, err = svc.Resume(ctx, created.LeaseID, f.agentID)
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if res.From != lease.StateSuspended || res.To != lease.StateActive || res.EventType != "lease.resumed" ||
		res.Version != version+1 {
		t.Fatalf("resume result = %+v", res)
	}
	state, _ = leaseState(t, created.LeaseID)
	if state != string(lease.StateActive) {
		t.Fatalf("lease after resume = %q, want active", state)
	}
	if suspendedAt, releaseAt := suspensionWindow(t, created.LeaseID); suspendedAt != nil || releaseAt != nil {
		t.Fatalf("suspension window after resume = %v/%v, want nil/nil", suspendedAt, releaseAt)
	}
	assertTransitionRecorded(t, "lease.resumed", created.LeaseID)

	// Foreign agent: not found, no state change.
	if _, err := svc.Suspend(ctx, created.LeaseID, "ag_other"); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("foreign Suspend err = %v, want ErrLeaseNotFound", err)
	}
	if _, err := svc.Resume(ctx, created.LeaseID, "ag_other"); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("foreign Resume err = %v, want ErrLeaseNotFound", err)
	}
	state, _ = leaseState(t, created.LeaseID)
	if state != string(lease.StateActive) {
		t.Fatalf("lease state after foreign calls = %q, want active", state)
	}

	// Cancel while suspended: suspended -> terminating -> terminated and the
	// hold settles (minimum billable hour captured, unused part released).
	res, err = svc.Suspend(ctx, created.LeaseID, f.agentID)
	if err != nil {
		t.Fatalf("Suspend for cancel: %v", err)
	}
	cancel, err := svc.Cancel(ctx, lease.CancelInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Cancel while suspended: %v", err)
	}
	if cancel.State != lease.StateTerminated || !cancel.Captured.IsPositive() || !cancel.Released.IsPositive() ||
		cancel.Version != res.Version+2 {
		t.Fatalf("cancel = %+v", cancel)
	}
	state, _ = leaseState(t, created.LeaseID)
	if state != string(lease.StateTerminated) {
		t.Fatalf("lease after cancel = %q, want terminated", state)
	}
	if suspendedAt, releaseAt := suspensionWindow(t, created.LeaseID); suspendedAt != nil || releaseAt != nil {
		t.Fatalf("suspension window after cancel = %v/%v, want nil/nil", suspendedAt, releaseAt)
	}
}

func TestInt_B006SuspendExpiredTerminates(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("b006x_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	svc, _ := newLeaseService(t, pool, func() time.Time { return now })

	created, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || created.Pending {
		t.Fatalf("Create = %+v err=%v", created, err)
	}
	sig := lesseeSignature(t, created.Contract, f.lesseePriv, now)
	if _, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: created.LeaseID, AgentID: f.agentID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	detail, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	tr1, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: detail.Version, Trigger: lease.TriggerSchedulingOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: tr1.Version, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Suspend(ctx, created.LeaseID, f.agentID)
	if err != nil {
		t.Fatalf("Suspend: %v", err)
	}

	// The suspension window elapses: suspend_expired terminates the lease
	// directly (no terminating intermediate state).
	tr, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: res.Version, Trigger: lease.TriggerSuspendExpired,
	})
	if err != nil {
		t.Fatalf("Transition suspend_expired: %v", err)
	}
	if tr.From != lease.StateSuspended || tr.To != lease.StateTerminated || tr.EventType != "lease.terminated" {
		t.Fatalf("suspend_expired = %+v", tr)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, created.LeaseID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != string(lease.StateTerminated) {
		t.Fatalf("lease state = %q, want terminated", state)
	}
}

func seedActiveLeaseB006(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string) (leaseFixture, *lease.Service, string, time.Time, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	clockNow := now
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	created, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || created.Pending {
		t.Fatalf("Create = %+v err=%v", created, err)
	}
	sig := lesseeSignature(t, created.Contract, f.lesseePriv, now)
	if _, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: created.LeaseID, AgentID: f.agentID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	detail, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	tr1, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: detail.Version, Trigger: lease.TriggerSchedulingOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: tr1.Version, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatal(err)
	}
	state, _, _, _ := leaseRowB006(t, ctx, pool, created.LeaseID)
	if state != string(lease.StateActive) {
		t.Fatalf("lease state = %q, want active", state)
	}
	return f, svc, created.LeaseID, now, &clockNow
}

// leaseRowB006 reads the lease state, version and suspension window.
func leaseRowB006(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string) (string, int, *time.Time, *time.Time) {
	t.Helper()
	var state string
	var version int
	var suspendedAt, releaseAt *time.Time
	if err := pool.QueryRow(ctx,
		`SELECT state, version, suspended_at, suspend_release_at FROM leases WHERE id = $1`, leaseID).
		Scan(&state, &version, &suspendedAt, &releaseAt); err != nil {
		t.Fatalf("query lease row: %v", err)
	}
	return state, version, suspendedAt, releaseAt
}

// TestInt_B007SuspendV11ContractRejected (v1.2 B0-07 ruling, DECISIONS.md):
// the suspended state and the pricing.retention term are lease-contract/1.2
// concepts. A stored lease-contract/1.1 has no retention term, so Suspend
// rejects it with ErrInvalidStateTransition (HTTP 409) — no state change, no
// version bump, no suspension window, no ledger entry. The lease keeps its
// signed 1.1 meaning; suspension is simply not available for it. Cancel and
// auto-release of a SUSPENDED lease are therefore always a lease whose signed
// contract carries a usable retention term (both fail closed otherwise).
func TestInt_B007SuspendV11ContractRejected(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("b007v11_%d", time.Now().UnixNano())
	f, svc, leaseID, _, _ := seedActiveLeaseB006(t, ctx, pool, suffix)

	// Downgrade the stored contract to lease-contract/1.1 (no retention term,
	// consistent body + hash) — same rewrite the old fallback test used.
	rewriteStoredLeaseContract(t, ctx, pool, leaseID, true, func(c *contract.Contract) {
		c.SpecVersion = contract.SpecVersionV11
		c.Pricing.Billing.Downtime = ""
		c.Pricing.Retention = nil
		c.Workload.EngineVersion = ""
		c.Workload.EngineImage = ""
	})
	state, versionBefore, suspendedAt, releaseAt := leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateActive) || suspendedAt != nil || releaseAt != nil {
		t.Fatalf("precondition = %s v%d %v/%v, want active with no window", state, versionBefore, suspendedAt, releaseAt)
	}

	_, err := svc.Suspend(ctx, leaseID, f.agentID)
	if !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("Suspend on 1.1 contract err = %v, want ErrInvalidStateTransition", err)
	}

	// No state change: still active, same version, no suspension window...
	state, version, suspendedAt, releaseAt := leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateActive) {
		t.Fatalf("lease state after rejected suspend = %q, want active", state)
	}
	if version != versionBefore {
		t.Fatalf("lease version = %d, want unchanged %d", version, versionBefore)
	}
	if suspendedAt != nil || releaseAt != nil {
		t.Fatalf("suspension window after rejected suspend = %v/%v, want nil/nil", suspendedAt, releaseAt)
	}
	// ...and no suspension was recorded anywhere.
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT count(*)::int FROM ledger_entries WHERE kind IN ('lease.suspended', 'billing.released') AND ref_id = $1`, leaseID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("suspension/release ledger entries = %d, want 0", n)
	}
	if err := pool.QueryRow(ctx,
		`SELECT count(*)::int FROM events WHERE type = 'lease.suspended' AND payload->>'lease_id' = $1`, leaseID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("lease.suspended events = %d, want 0", n)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM audit_log WHERE action = 'lease.suspended' AND agent_id = $1`, f.agentID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("lease.suspended audit rows = %d, want 0", n)
	}
}

// TestInt_B006ResumeAfterReleaseAtRejected pins the B0-06 ruling: a lessee
// cannot hold a suspended lease (and its node and open hold) past the signed
// release window and resume at their convenience. Once suspend_release_at has
// been reached or passed, Resume is rejected with ErrInvalidStateTransition;
// the lease stays suspended until the release worker settles and terminates it
// (B0-07). Resume must NOT terminate the lease itself (that would bypass hold
// settlement and key revocation).
func TestInt_B006ResumeAfterReleaseAtRejected(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("b006dl_%d", time.Now().UnixNano())
	f, svc, leaseID, now, clockNow := seedActiveLeaseB006(t, ctx, pool, suffix)

	res, err := svc.Suspend(ctx, leaseID, f.agentID)
	if err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	state, version, suspendedAt, releaseAt := leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateSuspended) || suspendedAt == nil || releaseAt == nil {
		t.Fatalf("after suspend = %s v%d %v/%v, want suspended with window", state, version, suspendedAt, releaseAt)
	}

	// The release deadline (48h) passes.
	*clockNow = now.Add(49 * time.Hour)
	if _, err := svc.Resume(ctx, leaseID, f.agentID); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("Resume after release_at err = %v, want ErrInvalidStateTransition", err)
	}
	state, version, suspendedAt, releaseAt = leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateSuspended) {
		t.Fatalf("lease state after rejected resume = %q, want suspended (worker owns termination)", state)
	}
	if version != res.Version {
		t.Fatalf("lease version after rejected resume = %d, want unchanged %d", version, res.Version)
	}
	if suspendedAt == nil || releaseAt == nil || !releaseAt.Equal(now.Add(48*time.Hour)) {
		t.Fatalf("window after rejected resume = %v/%v, want unchanged %v/now+48h", suspendedAt, releaseAt, now)
	}
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT count(*)::int FROM ledger_entries WHERE kind = 'lease.resumed' AND ref_id = $1`, leaseID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("lease.resumed ledger entries = %d, want 0", n)
	}
}

// TestInt_B006TamperedContractRejectedOnSuspendAndResume: a stored contract
// whose body no longer matches its body_hash fails closed with
// ErrContractInvalid on both suspend and resume — no state change, no window
// write, no ledger entry. Both actions re-verify the locked contract row's
// hash in their own transaction (SI-12 read/billing parity).
func TestInt_B006TamperedContractRejectedOnSuspendAndResume(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("b006tp_%d", time.Now().UnixNano())
	f, svc, leaseID, _, _ := seedActiveLeaseB006(t, ctx, pool, suffix)

	var origBody, origHash []byte
	if err := pool.QueryRow(ctx,
		`SELECT body, body_hash FROM contracts WHERE lease_id = $1`, leaseID).Scan(&origBody, &origHash); err != nil {
		t.Fatalf("read stored contract: %v", err)
	}
	state, activeVersion, suspendedAt, releaseAt := leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateActive) || suspendedAt != nil || releaseAt != nil {
		t.Fatalf("before tamper = %s v%d %v/%v, want active with no window", state, activeVersion, suspendedAt, releaseAt)
	}

	tamper := func(c *contract.Contract) {
		c.Pricing.Retention.RatePerDay = contract.MustDecimal("99.99")
	}

	// Tampered before suspend: the rate changed but the hash was not updated.
	rewriteStoredLeaseContract(t, ctx, pool, leaseID, false, tamper)
	if _, err := svc.Suspend(ctx, leaseID, f.agentID); !errors.Is(err, lease.ErrContractInvalid) {
		t.Fatalf("Suspend with tampered contract err = %v, want ErrContractInvalid", err)
	}
	var version int
	state, version, suspendedAt, releaseAt = leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateActive) || version != activeVersion || suspendedAt != nil || releaseAt != nil {
		t.Fatalf("after failed suspend = %s v%d %v/%v, want active v%d with no window", state, version, suspendedAt, releaseAt, activeVersion)
	}
	countLedger := func(t *testing.T, kind string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx,
			`SELECT count(*)::int FROM ledger_entries WHERE kind = $1 AND ref_id = $2`, kind, leaseID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countLedger(t, "lease.suspended"); n != 0 {
		t.Fatalf("lease.suspended ledger entries after failed suspend = %d, want 0", n)
	}

	// Restore the valid body + hash byte-for-byte: suspend succeeds again.
	if _, err := pool.Exec(ctx,
		`UPDATE contracts SET body = $1, body_hash = $2 WHERE lease_id = $3`, origBody, origHash, leaseID); err != nil {
		t.Fatalf("restore contract: %v", err)
	}
	res, err := svc.Suspend(ctx, leaseID, f.agentID)
	if err != nil || res.To != lease.StateSuspended {
		t.Fatalf("Suspend after restore = %+v err=%v, want suspended", res, err)
	}

	// Tampered while suspended: resume must fail closed and leave the lease
	// suspended with the window intact.
	rewriteStoredLeaseContract(t, ctx, pool, leaseID, false, tamper)
	if _, err := svc.Resume(ctx, leaseID, f.agentID); !errors.Is(err, lease.ErrContractInvalid) {
		t.Fatalf("Resume with tampered contract err = %v, want ErrContractInvalid", err)
	}
	state, version, suspendedAt, releaseAt = leaseRowB006(t, ctx, pool, leaseID)
	if state != string(lease.StateSuspended) || version != res.Version || suspendedAt == nil || releaseAt == nil {
		t.Fatalf("after failed resume = %s v%d %v/%v, want suspended v%d with window", state, version, suspendedAt, releaseAt, res.Version)
	}
	if n := countLedger(t, "lease.resumed"); n != 0 {
		t.Fatalf("lease.resumed ledger entries after failed resume = %d, want 0", n)
	}
}
