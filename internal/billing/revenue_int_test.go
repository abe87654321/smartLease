package billing_test

// B3-08 integration tests (Docker/testcontainers; `make test-int`): owner
// revenue attribution end to end. SI-1 money is exact decimal; the split
// runs in the SAME transaction as each billable charge (SI-39).

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

// seedOwnerNode creates an owner user, a community node owned by them and
// points the fixture lease at the node. Returns the owner and node ids.
func seedOwnerNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, leaseID string, at time.Time) (ownerID, nodeID string) {
	t.Helper()
	ownerID = "u_owner_" + suffix
	nodeID = "nd_owner_" + suffix
	var err error
	if _, err = pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, ownerID, at); err != nil {
		t.Fatalf("seed owner user: %v", err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO nodes
		(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', $2, 'active', NULL, $3)`,
		nodeID, "sha256:owner_"+suffix, ownerID); err != nil {
		t.Fatalf("seed owned node: %v", err)
	}
	if _, err = pool.Exec(ctx, `UPDATE leases SET node_id = $2 WHERE id = $1`, leaseID, nodeID); err != nil {
		t.Fatalf("point lease at owned node: %v", err)
	}
	return ownerID, nodeID
}

// ownerLedgerRows reads one owner's revenue entries (bare-decimal amount
// strings from the body) ordered by seq.
func ownerLedgerRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ownerID string) (owners, platforms []string, count int) {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT (body->>'owner_amount')::text, (body->>'platform_amount')::text
		FROM ledger_entries WHERE owner_id = $1
		ORDER BY seq`, ownerID)
	if err != nil {
		t.Fatalf("query owner ledger entries: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var o, p string
		if err := rows.Scan(&o, &p); err != nil {
			t.Fatal(err)
		}
		owners = append(owners, o)
		platforms = append(platforms, p)
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return owners, platforms, count
}

func lessorAccountBalance(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ownerID string) (balance string, count int) {
	t.Helper()
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(balance), 0)::text, count(*)
		FROM lessor_accounts WHERE owner_id = $1`, ownerID).Scan(&balance, &count); err != nil {
		t.Fatalf("query lessor account: %v", err)
	}
	return balance, count
}

// TestInt_OwnerRevenueAccrualOnOwnedNode is the B3-08 lifecycle on the
// rental path: each of the 3 valley hours (1.73 each) accrues
// round(1.73 x 7000/10000) = 1.21 to the owner and the residual 0.52 stays
// platform — 3.63 + 1.56 = 5.19 exactly. The owner ledger entries carry
// owner_id and a bare-decimal body (the B3-03 read sums
// body->>'owner_amount'::numeric), the account ends at 3.63, the renter
// wallet/hold are byte-identical to the platform path, and the owner entry
// seqs are NOT in Settlement.LedgerSeqs (renter money movement only).
func TestInt_OwnerRevenueAccrualOnOwnedNode(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	ownerID, _ := seedOwnerNode(t, ctx, pool, suffix, f.leaseID, start)

	clockNow := start.Add(3*time.Hour + 5*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{
		Now:                  func() time.Time { return clockNow },
		OwnerRevenueShareBPS: billing.DefaultOwnerRevenueShareBPS,
	})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	res := results[0]
	if res.Charged.ValueString() != "5.19" || len(res.LedgerSeqs) != 3 {
		t.Fatalf("result = %+v, want charged 5.19 with 3 renter ledger seqs (owner seqs excluded)", res)
	}

	owners, platforms, count := ownerLedgerRows(t, ctx, pool, ownerID)
	if count != 3 {
		t.Fatalf("owner ledger entries = %d, want 3 (one per charged hour)", count)
	}
	ownerSum, platformSum := money.MustParse("0", "CNY"), money.MustParse("0", "CNY")
	for i := 0; i < 3; i++ {
		if owners[i] != "1.21" || platforms[i] != "0.52" {
			t.Fatalf("entry %d owner=%s platform=%s, want 1.21 / 0.52 (round(1.73 x 70 %%), residual)", i, owners[i], platforms[i])
		}
		ownerSum, err = ownerSum.Add(money.MustParse(owners[i], "CNY"))
		if err != nil {
			t.Fatal(err)
		}
		platformSum, err = platformSum.Add(money.MustParse(platforms[i], "CNY"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if ownerSum.ValueString() != "3.63" || platformSum.ValueString() != "1.56" {
		t.Fatalf("owner sum=%s platform sum=%s, want 3.63 / 1.56", ownerSum.ValueString(), platformSum.ValueString())
	}
	// The B3-03 read path: the bare-decimal body sums numerically to the
	// accrued amount.
	var accrued string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM((body->>'owner_amount')::numeric), 0)::text
		FROM ledger_entries WHERE owner_id = $1 AND kind = $2`,
		ownerID, billing.LedgerOwnerRevenueAccrual).Scan(&accrued); err != nil {
		t.Fatal(err)
	}
	if accrued != "3.630000" {
		t.Fatalf("owner revenue read = %s, want 3.630000", accrued)
	}

	balance, rows := lessorAccountBalance(t, ctx, pool, ownerID)
	if rows != 1 || balance != "3.630000" {
		t.Fatalf("lessor account rows=%d balance=%s, want 1 / 3.630000", rows, balance)
	}

	// Renter side byte-identical to the platform path (the split never
	// touches the renter wallet): 3 x 1.73 captured from the 69 hold.
	assertSettleHold(t, ctx, pool, f.holdID, "open", "5.190000")
	assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "63.810000")

	// The owner entries refer to the lease's charge rows (one ref per
	// charge).
	var refs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries e
		JOIN charges c ON c.id = e.ref_id
		WHERE e.owner_id = $1 AND c.lease_id = $2`, ownerID, f.leaseID).Scan(&refs); err != nil || refs != 3 {
		t.Fatalf("owner entries referencing this lease's charges = %d err=%v, want 3", refs, err)
	}
}

// TestInt_OwnerRevenueUnassignedAndPlatformNodesAccruesNothing: a lease
// whose node is unassigned (node_id NULL) or platform-owned (owner NULL)
// accrues NOTHING — no owner ledger entry, no account row — and the
// settlement is byte-identical to today's behaviour.
func TestInt_OwnerRevenueUnassignedAndPlatformNodesAccruesNothing(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)

	// mode: "" = unassigned lease (node_id NULL); "platform" = the lease
	// points at a platform node (owner_id NULL).
	run := func(mode string) {
		t.Helper()
		tag := "assigned"
		if mode == "" {
			tag = "unassigned"
		}
		suffix := tag + fmt.Sprintf("%d", time.Now().UnixNano())
		f := seedSettleFixture(t, ctx, pool, suffix, start)
		ownerID := "u_owner_" + suffix
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, ownerID, start); err != nil {
			t.Fatalf("seed owner user: %v", err)
		}
		if mode == "platform" {
			nodeID := "nd_" + suffix
			if _, err := pool.Exec(ctx, `INSERT INTO nodes
				(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id)
				VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'active', NULL, NULL)`,
				nodeID, "sha256:node_"+suffix); err != nil {
				t.Fatalf("seed platform node: %v", err)
			}
			if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $2 WHERE id = $1`, f.leaseID, nodeID); err != nil {
				t.Fatalf("point lease at platform node: %v", err)
			}
		}

		clockNow := start.Add(3*time.Hour + 5*time.Minute)
		svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{
			Now:                  func() time.Time { return clockNow },
			OwnerRevenueShareBPS: billing.DefaultOwnerRevenueShareBPS,
		})
		if err != nil {
			t.Fatalf("billing.NewService: %v", err)
		}
		results, err := svc.RunHourly(ctx)
		if err != nil {
			t.Fatalf("RunHourly: %v", err)
		}
		if len(results) != 1 || results[0].Charged.ValueString() != "5.19" || len(results[0].LedgerSeqs) != 3 {
			t.Fatalf("results = %+v, want the unchanged platform settlement (5.19, 3 seqs)", results)
		}
		var ownerEntries int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE owner_id = $1`, ownerID).Scan(&ownerEntries); err != nil {
			t.Fatal(err)
		}
		if ownerEntries != 0 {
			t.Fatalf("owner ledger entries = %d, want 0 (nothing accrues without a node owner)", ownerEntries)
		}
		_, rows := lessorAccountBalance(t, ctx, pool, ownerID)
		if rows != 0 {
			t.Fatalf("lessor account rows = %d, want 0 (no account row is created)", rows)
		}
		assertSettleHold(t, ctx, pool, f.holdID, "open", "5.190000")
		assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "63.810000")
	}

	run("")         // node_id NULL
	run("platform") // platform node (owner NULL)
}

// TestInt_LessorAccountBalanceNoZeroFloor: the account is a balance-sheet
// line, not a wallet — a reversal may drive it negative (tracked owner
// liability, no zero floor; 0024 deliberately has no CHECK).
func TestInt_LessorAccountBalanceNoZeroFloor(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	ownerID := "u_owner_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, ownerID, time.Now().UTC()); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	now := pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	q := db.New(pool)
	if err := q.UpsertLessorAccountBalance(ctx, db.UpsertLessorAccountBalanceParams{
		OwnerID: ownerID, RegionID: "cn-gd", Currency: "CNY", Delta: "70.00", UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert +70: %v", err)
	}
	if err := q.UpsertLessorAccountBalance(ctx, db.UpsertLessorAccountBalanceParams{
		OwnerID: ownerID, RegionID: "cn-gd", Currency: "CNY", Delta: "-100.00", UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert -100: %v", err)
	}
	balance, rows := lessorAccountBalance(t, ctx, pool, ownerID)
	if rows != 1 || balance != "-30.000000" {
		t.Fatalf("account rows=%d balance=%s, want 1 / -30.000000 (no zero floor)", rows, balance)
	}
}
