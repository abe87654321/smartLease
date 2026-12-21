package sla

// B3-08 integration test (Docker/testcontainers; `make test-int`): an SLA
// credit on a lease whose node has an owner REVERSES the owner accrual in
// the same transaction as the renter credit — same rounding on the
// reversed amount, ref = the credit charge id, and the lessor account
// balance is reduced (no zero floor; SI-39).

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
)

func TestInt_SLAOwnerRevenueReversal(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	periodEnd := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Renter with a 100.00 charged rental for the period (25% tier at
	// 97/100 uptime -> 25.00 credit).
	seed := seedSLALease(t, ctx, pool, suffix, "50", periodStart, periodEnd, "released", "100.00")
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(time.Hour), 97, true)
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(50*time.Minute), 3, false)

	// The lease's node has an owner, and billing already accrued the
	// rental in its own transaction (100.00 x 70% -> 70.00 owner / 30.00
	// platform residual).
	ownerID := "u_owner_" + suffix
	nodeID := "nd_own_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, ownerID, periodStart); err != nil {
		t.Fatalf("seed owner user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO nodes
		(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', $2, 'active', NULL, $3)`,
		nodeID, "sha256:sla_owner_"+suffix, ownerID); err != nil {
		t.Fatalf("seed owned node: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $2 WHERE id = $1`, seed.leaseID, nodeID); err != nil {
		t.Fatalf("point lease at owned node: %v", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	_, ok, err := billing.AppendOwnerRevenue(ctx, tx, billing.OwnerRevenueWrite{
		NodeID:     nodeID,
		RegionID:   "cn-gd",
		Currency:   "CNY",
		Amount:     money.MustParse("100.00", "CNY"),
		Kind:       billing.LedgerOwnerRevenueAccrual,
		RefID:      "ch_rent_" + suffix,
		SourceKind: "rental_hour",
		ShareBPS:   7000,
		CreatedAt:  periodStart.Add(time.Hour),
	})
	if err != nil || !ok {
		t.Fatalf("pre-seed accrual ok=%v err=%v, want ok", ok, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit accrual: %v", err)
	}
	var accrued string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM lessor_accounts WHERE owner_id = $1`, ownerID).Scan(&accrued); err != nil || accrued != "70.000000" {
		t.Fatalf("pre-settlement account balance = %q err=%v, want 70.000000", accrued, err)
	}

	svc, err := NewService(pool, Config{
		Now:                  func() time.Time { return now },
		OwnerRevenueShareBPS: 7000,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	results, err := svc.RunSettlement(ctx)
	if err != nil {
		t.Fatalf("RunSettlement: %v", err)
	}
	var r SettlementResult
	for _, res := range results {
		if res.LeaseID == seed.leaseID {
			r = res
			break
		}
	}
	if r.ChargeID == "" || !r.CreditApplied || r.CreditAmount.ValueString() != "25.00" {
		t.Fatalf("settlement = %+v, want 25.00 credit applied", r)
	}

	// The reversal: ONE owner.revenue_reversal entry, ref = the credit
	// charge id, body owner_amount = round(25.00 x 70%) = 17.50.
	var reversed, ref string
	if err := pool.QueryRow(ctx, `SELECT (body->>'owner_amount')::text, ref_id
		FROM ledger_entries WHERE owner_id = $1 AND kind = $2`,
		ownerID, billing.LedgerOwnerRevenueReversal).Scan(&reversed, &ref); err != nil {
		t.Fatalf("query reversal (want exactly one): %v", err)
	}
	if ref != r.ChargeID {
		t.Fatalf("reversal ref_id = %q, want the credit charge id %q", ref, r.ChargeID)
	}
	if reversed != "17.50" {
		t.Fatalf("reversal owner_amount = %s, want 17.50 (round(25.00 x 70 %%))", reversed)
	}

	// Account: 70.00 - 17.50 = 52.50 (the balance may go negative on a
	// bigger credit — no zero floor).
	var balance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM lessor_accounts WHERE owner_id = $1`, ownerID).Scan(&balance); err != nil || balance != "52.500000" {
		t.Fatalf("account balance = %q err=%v, want 52.500000", balance, err)
	}

	// Renter side unchanged: the wallet gets the full credit.
	var walletBalance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, seed.walletID).Scan(&walletBalance); err != nil || walletBalance != "75.000000" {
		t.Fatalf("renter wallet = %q err=%v, want 75.000000", walletBalance, err)
	}

	// The region ledger chain still verifies with the owner entries
	// interleaved (owner_id is not part of the entry hash — SI-39).
	if _, err := ledger.VerifyRegionTail(ctx, pool, "cn-gd"); err != nil {
		t.Fatalf("ledger chain with owner entries: %v", err)
	}

	// Idempotent rerun: no second reversal.
	if _, err := svc.RunSettlement(ctx); err != nil {
		t.Fatalf("RunSettlement rerun: %v", err)
	}
	var reversals int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries
		WHERE owner_id = $1 AND kind = $2`, ownerID, billing.LedgerOwnerRevenueReversal).Scan(&reversals); err != nil || reversals != 1 {
		t.Fatalf("reversals after rerun = %d err=%v, want 1", reversals, err)
	}
}
