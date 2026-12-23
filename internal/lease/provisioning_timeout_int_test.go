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

// TestInt_ProvisioningTimeoutOfflineNodeAndNoOpenHold covers the remaining
// provisioning-timeout corners:
//   - a node that went offline before the timeout: the lease still fails and
//     releases the full hold, the node stays offline (not clobbered) and a
//     later heartbeat restores it to available with no assignment;
//   - a provisioning lease with no open hold anymore: the timeout still fails
//     the lease with exactly one lease.failed ledger row and no
//     billing.released / invoice.issued money writes.
func TestInt_ProvisioningTimeoutOfflineNodeAndNoOpenHold(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("provtmo2%d", time.Now().UnixNano())

	setupProvisioning := func(t *testing.T, tag string, clock *time.Time) (leaseFixture, string, string, *nodes.Service, *lease.Service, string) {
		t.Helper()
		*clock = now0
		tagSuffix := suffix + "_" + tag
		f := seedLeaseFixture(t, ctx, pool, tagSuffix, "1000.00", leaseTestPolicy(), now0)
		svc, _ := newLeaseService(t, pool, func() time.Time { return *clock })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v, want draft", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, *clock)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		var holdID string
		if err := pool.QueryRow(ctx, `SELECT id FROM holds WHERE lease_id = $1`, draft.LeaseID).Scan(&holdID); err != nil {
			t.Fatalf("query hold id: %v", err)
		}
		nodeID := "nd_pt2_" + tagSuffix
		sum := sha256.Sum256([]byte("provtmo-node:" + tagSuffix))
		nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return *clock }})
		if err != nil {
			t.Fatalf("nodes.NewService: %v", err)
		}
		if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
			ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
			CertFp: "sha256:" + hex.EncodeToString(sum[:]),
		}); err != nil {
			t.Fatalf("Register node: %v", err)
		}
		state, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
		if err != nil || state.Assignment == nil || state.Assignment.LeaseID != draft.LeaseID {
			t.Fatalf("Heartbeat = %+v err=%v, want lease %s assigned", state, err, draft.LeaseID)
		}
		timerSvc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
			AppBaseURL:          "https://app.ql.example",
			Now:                 func() time.Time { return *clock },
			ProvisioningTimeout: 30 * time.Minute,
		})
		if err != nil {
			t.Fatalf("lease.NewRenewalService: %v", err)
		}
		return f, draft.LeaseID, nodeID, nodesSvc, timerSvc, holdID
	}

	t.Run("offline_node_left_offline_then_heartbeat_recovers", func(t *testing.T) {
		var clock time.Time
		f, leaseID, nodeID, nodesSvc, timerSvc, holdID := setupProvisioning(t, "offline", &clock)
		if _, err := pool.Exec(ctx, `UPDATE nodes SET status = 'offline' WHERE id = $1`, nodeID); err != nil {
			t.Fatalf("mark node offline: %v", err)
		}
		clock = now0.Add(30 * time.Minute)
		results, err := timerSvc.RunLeaseTimers(ctx)
		if err != nil {
			t.Fatalf("RunLeaseTimers: %v", err)
		}
		if len(results) != 1 || results[0].LeaseID != leaseID || results[0].To != lease.StateFailed {
			t.Fatalf("RunLeaseTimers = %+v, want the timed-out lease %s failed", results, leaseID)
		}
		assertLeaseSlotRow(t, ctx, pool, leaseID, lease.StateFailed, 3, 0, nodeID)
		assertRenewalHold(t, ctx, pool, holdID, "released", "69.000000", "0.000000")
		assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&status); err != nil || status != nodes.NodeStatusOffline {
			t.Fatalf("offline node status after timeout = %q err=%v, want offline (not clobbered)", status, err)
		}
		// A later heartbeat recovers the offline node to available with no assignment.
		hb, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
		if err != nil {
			t.Fatalf("Heartbeat after timeout: %v", err)
		}
		if hb.Assignment != nil {
			t.Fatalf("Heartbeat assignment = %+v, want none (lease failed)", hb.Assignment)
		}
		if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&status); err != nil || status != nodes.NodeStatusAvailable {
			t.Fatalf("node status after heartbeat = %q err=%v, want available", status, err)
		}
	})

	t.Run("no_open_hold_fails_lease_without_money_writes", func(t *testing.T) {
		var clock time.Time
		f, leaseID, _, _, timerSvc, _ := setupProvisioning(t, "nohold", &clock)
		// Simulate the hold already being gone (closed/absent) and the wallet
		// restored: timeout must still fail the lease with NO release/charge writes.
		if _, err := pool.Exec(ctx, `DELETE FROM holds WHERE lease_id = $1`, leaseID); err != nil {
			t.Fatalf("delete hold: %v", err)
		}
		if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 1000, held = 0 WHERE id = $1`, f.walletID); err != nil {
			t.Fatalf("restore wallet: %v", err)
		}
		clock = now0.Add(30 * time.Minute)
		results, err := timerSvc.RunLeaseTimers(ctx)
		if err != nil {
			t.Fatalf("RunLeaseTimers: %v", err)
		}
		if len(results) != 1 || results[0].LeaseID != leaseID || results[0].To != lease.StateFailed {
			t.Fatalf("RunLeaseTimers = %+v, want the timed-out lease %s failed", results, leaseID)
		}
		assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
		var failedRows, releasedRows, invoices int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.failed'`, leaseID).Scan(&failedRows); err != nil || failedRows != 1 {
			t.Fatalf("lease.failed ledger rows = %d err=%v, want 1", failedRows, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, leaseID).Scan(&releasedRows); err != nil || releasedRows != 0 {
			t.Fatalf("billing.released ledger rows = %d err=%v, want 0 (no open hold)", releasedRows, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = 'invoice.issued'`, f.walletID).Scan(&invoices); err != nil || invoices != 0 {
			t.Fatalf("invoice.issued events = %d err=%v, want 0 (no open hold)", invoices, err)
		}
	})
}
