package lease_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/lease"
)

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
