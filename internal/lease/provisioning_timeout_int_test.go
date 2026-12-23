package lease_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
)

// TestInt_ProvisioningTimeoutFailsLeaseAndReleasesHold pins the
// lease.timers provisioning timeout: a lease stuck in provisioning past the
// configured timeout fails (provisioning -> failed, weights_pull_fail, reason
// PROVISIONING_TIMEOUT) with its prepay hold released in FULL (no charge: the
// lease never became active), the assigned node released back to available,
// and the whole move atomic/idempotent. Before the timeout nothing moves.
func TestInt_ProvisioningTimeoutFailsLeaseAndReleasesHold(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("provtmo%d", time.Now().UnixNano())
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
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")

	nodeID := "nd_provtmo_" + suffix
	sum := sha256.Sum256([]byte("provtmo-node:" + suffix))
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
		t.Fatalf("Register node: %v", err)
	}
	state, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
	if err != nil || state.Assignment == nil || state.Assignment.LeaseID != draft.LeaseID {
		t.Fatalf("Heartbeat = %+v err=%v, want lease %s assigned", state, err, draft.LeaseID)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateProvisioning, 2, 0, nodeID)
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")

	timerSvc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
		AppBaseURL:          "https://app.ql.example",
		Now:                 func() time.Time { return clockNow },
		ProvisioningTimeout: 30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("lease.NewRenewalService: %v", err)
	}

	// One second before the timeout the lease is untouched: still provisioning,
	// hold open, node assigned, wallet held.
	clockNow = now0.Add(30*time.Minute - time.Second)
	if results, err := timerSvc.RunLeaseTimers(ctx); err != nil || len(results) != 0 {
		t.Fatalf("RunLeaseTimers before provisioning timeout = %+v err=%v, want none", results, err)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateProvisioning, 2, 0, nodeID)
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusAssigned {
		t.Fatalf("node status before timeout = %q err=%v, want assigned", nodeStatus, err)
	}

	// At the timeout boundary: provisioning -> failed (version 3), full hold
	// released, node back to available, no charge.
	clockNow = now0.Add(30 * time.Minute)
	results, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil {
		t.Fatalf("RunLeaseTimers at provisioning timeout: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("RunLeaseTimers = %+v, want exactly 1 (the timed-out provisioning lease)", results)
	}
	res := results[0]
	if res.LeaseID != draft.LeaseID || res.From != lease.StateProvisioning || res.To != lease.StateFailed ||
		res.Version != 3 || res.EventType != "lease.failed" {
		t.Fatalf("timeout result = %+v, want provisioning->failed v3 lease.failed", res)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateFailed, 3, 0, nodeID)
	assertRenewalHold(t, ctx, pool, signed.HoldID, "released", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusAvailable {
		t.Fatalf("node status after timeout = %q err=%v, want available", nodeStatus, err)
	}
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, draft.LeaseID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("charges for the timed-out provisioning lease = %d err=%v, want 0", charges, err)
	}
	var failedBody, releasedBody string
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.failed'`, draft.LeaseID).Scan(&failedBody); err != nil {
		t.Fatalf("lease.failed ledger: %v", err)
	}
	if !strings.Contains(failedBody, "PROVISIONING_TIMEOUT") || !strings.Contains(failedBody, "create a new lease") {
		t.Fatalf("lease.failed body = %s, want PROVISIONING_TIMEOUT reason + remediation", failedBody)
	}
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, draft.LeaseID).Scan(&releasedBody); err != nil {
		t.Fatalf("billing.released ledger: %v", err)
	}
	if !strings.Contains(releasedBody, "provisioning_failed") {
		t.Fatalf("billing.released body = %s, want reason provisioning_failed", releasedBody)
	}
	var ledgerRows, events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerRows); err != nil {
		t.Fatal(err)
	}
	if ledgerRows != 4 {
		t.Fatalf("ledger rows for the lease = %d, want 4 (lease.signed + lease.provisioning + billing.released + lease.failed)", ledgerRows)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type IN ('lease.provisioning', 'lease.failed', 'invoice.issued')`, f.walletID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 3 {
		t.Fatalf("events for the wallet = %d, want 3 (lease.provisioning + lease.failed + invoice.issued)", events)
	}

	// Rerun is a no-op (idempotent by the state guard), and a late healthcheck
	// pass cannot activate a failed lease.
	again, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("rerun RunLeaseTimers = %+v err=%v, want none", again, err)
	}
	if _, err := nodesSvc.ReportHealthcheck(ctx, nodeID, draft.LeaseID, true); !errors.Is(err, nodes.ErrInvalidStateTransition) {
		t.Fatalf("late healthcheck pass err = %v, want ErrInvalidStateTransition", err)
	}
}
