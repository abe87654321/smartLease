package lease_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/nodes"
)

// TestInt_DaySignedLeaseExpiredSweepResolvesHold pins the B5-LEASE-EXPIRE
// money rule (owner directive, DECISIONS 2026-12-22): a day-based lease in
// `signed` state that never started (node_id IS NULL) whose period has ended
// (period_end <= now) is resolved by the lease timer — signed -> failed
// (scheduling_fail, reason SCHEDULING_FAILED) with the prepay hold released
// in full (NO charge: the lease never activated), one ledger `billing.released`
// row, event and audit row, atomically and idempotently. The boundary is
// period_end, NOT period_start: one second before period_end the timer leaves
// the lease signed with its hold open (a late pickup remains valid).
func TestInt_DaySignedLeaseExpiredSweepResolvesHold(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("dayexp%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	draft, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v, want draft", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var periodEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT period_end FROM leases WHERE id = $1`, draft.LeaseID).Scan(&periodEnd); err != nil {
		t.Fatalf("query period_end: %v", err)
	}
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")

	// One second before period_end the lease is NOT expired: the timer leaves
	// it signed with the hold still open (a late pickup before period_end is
	// still valid).
	clockNow = periodEnd.Add(-time.Second)
	timerSvc := newRenewalService(t, pool, func() time.Time { return clockNow })
	if results, err := timerSvc.RunLeaseTimers(ctx); err != nil || len(results) != 0 {
		t.Fatalf("RunLeaseTimers before period_end = %+v err=%v, want none", results, err)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateSigned, 1, 0, "")
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")

	// At the period_end boundary the lease timer resolves it: signed -> failed
	// (scheduling_fail) with the hold released in full — no charge.
	clockNow = periodEnd
	results, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil {
		t.Fatalf("RunLeaseTimers at period_end: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("RunLeaseTimers = %+v, want exactly 1 (the expired signed day lease)", results)
	}
	res := results[0]
	if res.LeaseID != draft.LeaseID || res.From != lease.StateSigned || res.To != lease.StateFailed || res.Version != 2 || res.EventType != "lease.failed" {
		t.Fatalf("sweep result = %+v, want signed->failed v2 lease.failed", res)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateFailed, 2, 0, "")
	assertRenewalHold(t, ctx, pool, signed.HoldID, "released", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")

	// No charge was billed for the never-started day lease...
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, draft.LeaseID).Scan(&charges); err != nil {
		t.Fatal(err)
	}
	if charges != 0 {
		t.Fatalf("charges for the failed day lease = %d, want 0 (the lease never activated)", charges)
	}
	// ...and the ledger carries the sign, the hold release and the failed
	// transition (with the allow-listed reason + remediation) — each once.
	var failedBody, releasedBody string
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.failed'`, draft.LeaseID).Scan(&failedBody); err != nil {
		t.Fatalf("lease.failed ledger: %v", err)
	}
	if !strings.Contains(failedBody, "SCHEDULING_FAILED") || !strings.Contains(failedBody, "create a new lease") {
		t.Fatalf("lease.failed body = %s, want the SCHEDULING_FAILED reason + remediation", failedBody)
	}
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, draft.LeaseID).Scan(&releasedBody); err != nil {
		t.Fatalf("billing.released ledger: %v", err)
	}
	if !strings.Contains(releasedBody, "scheduling_failed") {
		t.Fatalf("billing.released body = %s, want reason scheduling_failed", releasedBody)
	}
	var ledgerRows, events, audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerRows); err != nil {
		t.Fatal(err)
	}
	if ledgerRows != 3 {
		t.Fatalf("ledger rows for the lease = %d, want 3 (lease.signed + billing.released + lease.failed — each once)", ledgerRows)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type IN ('lease.signed', 'lease.failed', 'invoice.issued')`, f.walletID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 3 {
		t.Fatalf("events for the wallet = %d, want 3 (lease.signed + lease.failed + invoice.issued — each once)", events)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE ledger_seq IN (SELECT seq FROM ledger_entries WHERE ref_id = $1)`, draft.LeaseID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 3 {
		t.Fatalf("audit rows for the lease = %d, want 3 (one per ledger entry — each once)", audits)
	}

	// Rerun is a no-op: the resolution is idempotent by the state guard.
	again, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("rerun RunLeaseTimers = %+v err=%v, want none (idempotent)", again, err)
	}
}

// TestInt_DaySignedLeasePickupBoundaryAtPeriodEnd pins the pickup side of the
// same rule: a signed day lease is still pickable one second before
// period_end (a late pickup remains valid), but at/after period_end the
// heartbeat must NOT assign it — the timer resolves it instead.
func TestInt_DaySignedLeasePickupBoundaryAtPeriodEnd(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	// Register seeds a node before signDayLease seeds the fixture region, so
	// the region must exist in a fresh CI database up front.
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}

	registerPlatformNode := func(t *testing.T, id string) {
		t.Helper()
		sum := sha256.Sum256([]byte("dayexp-node:" + id))
		nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now0 }})
		if err != nil {
			t.Fatalf("nodes.NewService: %v", err)
		}
		if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
			ID:            id,
			RegionID:      "cn-gd",
			NodeClass:     "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity,
			Trust:         nodes.TrustPlatform,
			CertFp:        "sha256:" + hex.EncodeToString(sum[:]),
		}); err != nil {
			t.Fatalf("Register %s: %v", id, err)
		}
	}
	signDayLease := func(t *testing.T, suffix string, clockNow *time.Time) (string, time.Time) {
		t.Helper()
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)
		svc, _ := newLeaseService(t, pool, func() time.Time { return *clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v, want draft", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, *clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		var periodEnd time.Time
		if err := pool.QueryRow(ctx, `SELECT period_end FROM leases WHERE id = $1`, draft.LeaseID).Scan(&periodEnd); err != nil {
			t.Fatalf("query period_end: %v", err)
		}
		return draft.LeaseID, periodEnd
	}

	t.Run("before period_end pickup remains valid", func(t *testing.T) {
		suffix := fmt.Sprintf("daypickpre%d", time.Now().UnixNano())
		clockNow := now0
		nodeID := "nd_" + suffix
		registerPlatformNode(t, nodeID)
		leaseID, periodEnd := signDayLease(t, suffix, &clockNow)
		clockNow = periodEnd.Add(-time.Second)
		nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
		if err != nil {
			t.Fatalf("nodes.NewService: %v", err)
		}
		st, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
		if err != nil || st.Assignment == nil || st.Assignment.LeaseID != leaseID {
			t.Fatalf("Heartbeat before period_end = %+v err=%v, want the late pickup (lease %s)", st, err, leaseID)
		}
		assertLeaseSlotRow(t, ctx, pool, leaseID, lease.StateProvisioning, 2, 0, nodeID)
	})

	t.Run("at period_end pickup is refused and the timer resolves the lease", func(t *testing.T) {
		suffix := fmt.Sprintf("daypickend%d", time.Now().UnixNano())
		clockNow := now0
		nodeID := "nd_" + suffix
		registerPlatformNode(t, nodeID)
		leaseID, periodEnd := signDayLease(t, suffix, &clockNow)
		clockNow = periodEnd
		nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
		if err != nil {
			t.Fatalf("nodes.NewService: %v", err)
		}
		st, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
		if err != nil || st.Assignment != nil {
			t.Fatalf("Heartbeat at period_end = %+v err=%v, want no assignment (an expired day lease is not pickable)", st, err)
		}
		assertLeaseSlotRow(t, ctx, pool, leaseID, lease.StateSigned, 1, 0, "")

		timerSvc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := timerSvc.RunLeaseTimers(ctx)
		if err != nil || len(results) != 1 || results[0].LeaseID != leaseID {
			t.Fatalf("RunLeaseTimers = %+v err=%v, want the expired lease %s resolved", results, err, leaseID)
		}
		assertLeaseSlotRow(t, ctx, pool, leaseID, lease.StateFailed, 2, 0, "")
	})
}

// TestInt_DaySignedLeaseExpiredSweepConcurrentTimersIsOneWriter pins the
// concurrency idempotency of the day-lease expiry sweep: two lease timers
// racing on the same expired signed day lease produce exactly one
// signed -> failed result and one hold release / ledger trail (the loser
// skips on the state guard with its transaction rolled back).
func TestInt_DaySignedLeaseExpiredSweepConcurrentTimersIsOneWriter(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("dayexprace%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	draft, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v, want draft", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var periodEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT period_end FROM leases WHERE id = $1`, draft.LeaseID).Scan(&periodEnd); err != nil {
		t.Fatalf("query period_end: %v", err)
	}
	clockNow = periodEnd
	timerSvc := newRenewalService(t, pool, func() time.Time { return clockNow })

	var wg sync.WaitGroup
	resultsCh := make(chan []lease.TransitionResult, 2)
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := timerSvc.RunLeaseTimers(ctx)
			resultsCh <- res
			errCh <- err
		}()
	}
	wg.Wait()
	close(resultsCh)
	close(errCh)

	resolved := 0
	for res := range resultsCh {
		for _, tr := range res {
			if tr.LeaseID == draft.LeaseID {
				resolved++
				if tr.From != lease.StateSigned || tr.To != lease.StateFailed || tr.Version != 2 {
					t.Fatalf("concurrent sweep result = %+v, want signed->failed v2", tr)
				}
			}
		}
	}
	var errs []error
	for err := range errCh {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if resolved != 1 {
		t.Fatalf("concurrent RunLeaseTimers resolved lease %s %d times, want exactly 1 (errs=%v)", draft.LeaseID, resolved, errs)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateFailed, 2, 0, "")
	assertRenewalHold(t, ctx, pool, signed.HoldID, "released", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	var ledgerRows, releasedRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerRows); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, draft.LeaseID).Scan(&releasedRows); err != nil {
		t.Fatal(err)
	}
	if ledgerRows != 3 || releasedRows != 1 {
		t.Fatalf("concurrent ledger rows = %d (billing.released = %d), want 3 / 1 (one writer)", ledgerRows, releasedRows)
	}
}

// TestInt_DaySignedLeaseExpiredSweepLeavesAssignedLease pins the "never
// started" condition: a signed lease that already carries a node_id is not
// swept by the day-expiry sweep (only node_id IS NULL).
func TestInt_DaySignedLeaseExpiredSweepLeavesAssignedLease(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("dayexpnode%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	draft, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v, want draft", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var periodEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT period_end FROM leases WHERE id = $1`, draft.LeaseID).Scan(&periodEnd); err != nil {
		t.Fatalf("query period_end: %v", err)
	}
	nodeID := "nd_" + suffix
	sum := sha256.Sum256([]byte("dayexp-node:" + nodeID))
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID:            nodeID,
		RegionID:      "cn-gd",
		NodeClass:     "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity,
		Trust:         nodes.TrustPlatform,
		CertFp:        "sha256:" + hex.EncodeToString(sum[:]),
	}); err != nil {
		t.Fatalf("Register %s: %v", nodeID, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $2 WHERE id = $1`, draft.LeaseID, nodeID); err != nil {
		t.Fatalf("set node_id: %v", err)
	}

	clockNow = periodEnd
	timerSvc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil {
		t.Fatalf("RunLeaseTimers: %v", err)
	}
	for _, tr := range results {
		if tr.LeaseID == draft.LeaseID {
			t.Fatalf("RunLeaseTimers resolved assigned lease %s: %+v, want skipped (node_id IS NULL only)", draft.LeaseID, tr)
		}
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateSigned, 1, 0, nodeID)
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
}
