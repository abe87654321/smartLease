package billing_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

type settleFixture struct {
	userID      string
	walletID    string
	agentID     string
	policyID    string
	leaseID     string
	contractID  string
	holdID      string
	periodStart time.Time
	periodEnd   time.Time
}

func settleTestPolicy(agentID string) policy.Policy {
	return policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    2,
		},
		Renewal: policy.Renewal{
			Mode:                           "auto",
			RenewPeriodDays:                1,
			MaxCostPerRenewal:              "80.00",
			IfLastPeriodActualCostPerDayLe: "69.00",
			IfSLARolling7dGe:               "0.99",
			StopAfter:                      "2027-01-31",
		},
	}
}

func seedSettleFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, start time.Time) settleFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	reg, err := region.DefaultRegistry().Get("cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := reg.Location()
	if err != nil {
		t.Fatal(err)
	}
	f := settleFixture{
		userID:      "u_" + suffix,
		walletID:    "w_" + suffix,
		agentID:     "ag_" + suffix,
		policyID:    "pol_" + suffix,
		leaseID:     "ls_" + suffix,
		contractID:  "ct-" + strings.ReplaceAll(suffix, "_", ""), // ids allow no underscore after the prefix
		holdID:      "hd_" + suffix,
		periodStart: start.UTC(),
		periodEnd:   start.In(loc).AddDate(0, 0, 1).UTC(),
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, f.userID, start); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	// Wallet reflects a 69 CNY hold already reserved from 1000 CNY.
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 931, 69)`, f.walletID, f.userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'billing test agent', $3, 'ed25519:abcd1234', 'active', $4)`,
		f.agentID, f.walletID, []byte{1, 2, 3}, start); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := settleTestPolicy(f.agentID)
	polBody, polHash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, f.policyID, f.agentID, string(polBody), polHash[:], start); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	polHashStr := "sha256:" + hex.EncodeToString(polHash[:])
	lastCost := money.MustParse("69.00", "CNY")
	c, err := contract.Build(contract.BuildInput{
		ContractID:    f.contractID,
		Region:        reg,
		WalletID:      f.walletID,
		AgentID:       f.agentID,
		AgentKeyFP:    "ed25519:abcd1234",
		NodeClass:     "dgx-spark-128g",
		NodeTrust:     nodes.TrustPlatform,
		LocationClass: nodes.LocationSameCity,
		Network: contract.Network{
			Mode:         "frp",
			TunnelRegion: "cn-gd",
			TLS:          "passthrough_sni",
		},
		PolicyRef:     f.policyID,
		PolicyVersion: 1,
		PolicyHash:    polHashStr,
		ApprovedAt:    start,
		Workload: contract.Workload{
			Model:         "DeepSeek-V4.1-Flash",
			Quant:         "fp8",
			Engine:        "vllm",
			RecipeID:      "rc-12",
			EngineImage:   "vllm/vllm-openai",
			EngineVersion: "0.11.0",
			CtxIn:         100000,
			CtxOut:        4096,
			BenchmarkID:   "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: contract.TermInput{
			Start:      start,
			PeriodDays: 1,
			Renewal: contract.RenewalInput{
				Mode:                           "auto",
				RenewPeriodDays:                1,
				MaxCostPerRenewal:              money.MustParse("80.00", "CNY"),
				IfLastPeriodActualCostPerDayLe: &lastCost,
				IfSLARolling7dGe:               "0.99",
				StopAfter:                      "2027-01-31",
				NoticeHoursBeforeExpiry:        24,
			},
		},
		Pricing: contract.PricingInput{
			RatePerDayList:             money.MustParse("69.00", "CNY"),
			TOUEnabled:                 true,
			TOUScheduleRef:             "tou-cn-gd-2026",
			UsageEnabled:               true,
			UsagePriceRef:              "usage-cn-gd-dsv41f-2026-12",
			PrepayHold:                 money.MustParse("69.00", "CNY"),
			Proration:                  "per_hour",
			MinBillableHours:           1,
			RetentionRatePerDay:        money.MustParse("13.80", "CNY"),
			RetentionReleaseAfterHours: 48,
		},
	})
	if err != nil {
		t.Fatalf("contract.Build: %v", err)
	}
	body, err := contract.CanonicalBody(c)
	if err != nil {
		t.Fatalf("contract.CanonicalBody: %v", err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatalf("contract.Hash: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (
		id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
		period_start, period_end, version, confirmation_id, created_at
	) VALUES ($1, $2, $3, 'cn-gd', NULL, $4, 'active', 'ok', $5, $6, 0, NULL, $7)`,
		f.leaseID, f.walletID, f.agentID, f.contractID, f.periodStart, f.periodEnd, start); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`, f.contractID, f.leaseID, f.walletID, f.agentID, string(body), hash[:]); err != nil {
		t.Fatalf("seed contract: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0)`,
		f.holdID, f.leaseID, f.walletID, f.periodStart, f.periodEnd); err != nil {
		t.Fatalf("seed hold: %v", err)
	}
	return f
}

func updateFixtureContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f settleFixture, mutate func(*contract.Contract)) {
	t.Helper()
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, f.contractID).Scan(&body); err != nil {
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
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatalf("Hash mutated contract: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $2::jsonb, body_hash = $3 WHERE id = $1`,
		f.contractID, string(canonical), hash[:]); err != nil {
		t.Fatalf("update mutated contract: %v", err)
	}
}

func assertSettleWallet(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID, wantBalance, wantHeld string) {
	t.Helper()
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, walletID).Scan(&balance, &held); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if balance != wantBalance || held != wantHeld {
		t.Fatalf("wallet balance=%s held=%s, want %s / %s", balance, held, wantBalance, wantHeld)
	}
}

func assertSettleHold(t *testing.T, ctx context.Context, pool *pgxpool.Pool, holdID, wantStatus, wantCaptured string) {
	t.Helper()
	var status, captured string
	if err := pool.QueryRow(ctx, `SELECT status, captured::text FROM holds WHERE id = $1`, holdID).Scan(&status, &captured); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if status != wantStatus || captured != wantCaptured {
		t.Fatalf("hold status=%s captured=%s, want %s / %s", status, captured, wantStatus, wantCaptured)
	}
}

func assertSettleLedgerRange(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string, wantCount int) []int64 {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT seq, kind FROM ledger_entries WHERE ref_id = $1 ORDER BY seq`, leaseID)
	if err != nil {
		t.Fatalf("query ledger entries: %v", err)
	}
	defer rows.Close()
	var seqs []int64
	kinds := map[string]int{}
	for rows.Next() {
		var seq int64
		var kind string
		if err := rows.Scan(&seq, &kind); err != nil {
			t.Fatalf("scan ledger entry: %v", err)
		}
		seqs = append(seqs, seq)
		kinds[kind]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seqs) != wantCount {
		t.Fatalf("ledger entries for lease = %d (%v), want %d", len(seqs), kinds, wantCount)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", seqs[0], seqs[len(seqs)-1]); err != nil {
		t.Fatalf("ledger.VerifyRegion: %v", err)
	}
	return seqs
}

func TestInt_HourlyBillingChargesAndPeriodClose(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)

	clockNow := start.Add(3*time.Hour + 5*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}

	// First tick closes local hours 00, 01 and 02 (all valley: 1.73 each).
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly first: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("first results = %+v, want 1", results)
	}
	res := results[0]
	if res.LeaseID != f.leaseID || res.HoldID != f.holdID || res.ChargedHours != 3 ||
		res.Charged.ValueString() != "5.19" || res.Captured.ValueString() != "5.19" ||
		res.PeriodClosed || !res.Released.IsZero() || len(res.LedgerSeqs) != 3 {
		t.Fatalf("first result = %+v", res)
	}
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 3 || chargeSum != "5.190000" {
		t.Fatalf("charges count=%d sum=%s, want 3 / 5.190000", chargeCount, chargeSum)
	}
	var rentalAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE agent_id = $1 AND action = 'billing.rental_hour' AND ledger_seq IS NOT NULL`, f.agentID).Scan(&rentalAudits); err != nil || rentalAudits != 3 {
		t.Fatalf("billing.rental_hour audit rows = %d err=%v, want 3 with ledger_seq", rentalAudits, err)
	}
	rows, err := pool.Query(ctx, `SELECT amount::text, window_start, window_end, ledger_seq
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour' ORDER BY window_start`, f.leaseID)
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	for rows.Next() {
		var amount string
		var ws, we time.Time
		var seq int64
		if err := rows.Scan(&amount, &ws, &we, &seq); err != nil {
			t.Fatal(err)
		}
		if amount != "1.730000" || !ws.Equal(f.periodStart.Add(time.Duration(i)*time.Hour)) ||
			!we.Equal(f.periodStart.Add(time.Duration(i+1)*time.Hour)) || seq < 1 {
			t.Errorf("charge %d = amount %s window %v..%v seq %d", i, amount, ws, we, seq)
		}
		i++
	}
	rows.Close()
	if i != 3 {
		t.Fatalf("scanned charges = %d, want 3", i)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "open", "5.190000")
	assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "63.810000")
	seqs := assertSettleLedgerRange(t, ctx, pool, f.leaseID, 3)
	if seqs[0] != res.LedgerSeqs[0] || seqs[2] != res.LedgerSeqs[2] {
		t.Fatalf("ledger seqs = %v, result seqs = %v", seqs, res.LedgerSeqs)
	}

	// Rerun at the same clock is a no-op: no duplicate charges or captures.
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly rerun: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "open", "5.190000")
	assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "63.810000")
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 3)

	// Period end: charge the remaining 21 hours and release the unused hold.
	clockNow = f.periodEnd.Add(time.Minute)
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly period end: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("period end results = %+v, want 1", results)
	}
	res = results[0]
	if res.LeaseID != f.leaseID || res.ChargedHours != 21 || res.Charged.ValueString() != "53.53" ||
		res.Captured.ValueString() != "58.72" || !res.PeriodClosed ||
		res.Released.ValueString() != "10.28" || len(res.LedgerSeqs) != 22 {
		t.Fatalf("period end result = %+v", res)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 24 || chargeSum != "58.720000" {
		t.Fatalf("final charges count=%d sum=%s, want 24 / 58.720000", chargeCount, chargeSum)
	}
	var rentalAuditMatches int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log a
		JOIN charges c ON c.ledger_seq = a.ledger_seq
		WHERE a.agent_id = $1 AND a.action = 'billing.rental_hour'
		  AND c.lease_id = $2 AND c.kind = 'rental_hour'`, f.agentID, f.leaseID).Scan(&rentalAuditMatches); err != nil || rentalAuditMatches != 24 {
		t.Fatalf("audit/charge ledger_seq matches = %d err=%v, want 24", rentalAuditMatches, err)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "released", "58.720000")
	assertSettleWallet(t, ctx, pool, f.walletID, "941.280000", "0.000000")
	seqs = assertSettleLedgerRange(t, ctx, pool, f.leaseID, 25)
	var closedKind string
	if err := pool.QueryRow(ctx, `SELECT kind FROM ledger_entries WHERE seq = $1`, seqs[len(seqs)-1]).Scan(&closedKind); err != nil {
		t.Fatal(err)
	}
	if closedKind != "billing.period_closed" {
		t.Fatalf("last ledger kind = %q, want billing.period_closed", closedKind)
	}
	var eventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events
		WHERE wallet_id = $1 AND type = 'invoice.issued' ORDER BY id DESC LIMIT 1`, f.walletID).Scan(&eventPayload); err != nil {
		t.Fatalf("query invoice.issued event: %v", err)
	}
	if !strings.Contains(eventPayload, f.leaseID) || !strings.Contains(eventPayload, "58.72") || !strings.Contains(eventPayload, "10.28") {
		t.Fatalf("invoice.issued payload = %s", eventPayload)
	}
	var auditLedgerSeq int64
	if err := pool.QueryRow(ctx, `SELECT ledger_seq FROM audit_log
		WHERE agent_id = $1 AND action = 'billing.period_closed' ORDER BY id DESC LIMIT 1`, f.agentID).Scan(&auditLedgerSeq); err != nil {
		t.Fatalf("query period closed audit: %v", err)
	}
	if auditLedgerSeq != seqs[len(seqs)-1] {
		t.Fatalf("audit ledger_seq = %d, want %d", auditLedgerSeq, seqs[len(seqs)-1])
	}

	// Rerun after close skips the settled lease (no open hold).
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly after close: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("after close results = %+v, want none", results)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "941.280000", "0.000000")
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 25)
}

func TestInt_HourlyBillingConcurrentTicksIdempotent(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)

	clockNow := start.Add(3*time.Hour + 5*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	results := make(chan []billing.Settlement, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.RunHourly(ctx)
			errs <- err
			results <- res
		}()
	}
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RunHourly: %v", err)
		}
	}
	chargedHours := 0
	for res := range results {
		for _, item := range res {
			chargedHours += item.ChargedHours
		}
	}
	if chargedHours != 3 {
		t.Fatalf("total charged hours across concurrent ticks = %d, want 3", chargedHours)
	}
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 3 || chargeSum != "5.190000" {
		t.Fatalf("concurrent charges count=%d sum=%s, want 3 / 5.190000", chargeCount, chargeSum)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "open", "5.190000")
	assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "63.810000")
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 3)
}

func TestInt_HourlyCaptureDoesNotDoubleCountOpenHoldForCaps(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)

	clockNow := start.Add(3*time.Hour + 5*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunHourly(ctx); err != nil {
		t.Fatalf("RunHourly: %v", err)
	}

	pol := settleTestPolicy(f.agentID)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	res, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID:  f.agentID,
		WalletID: f.walletID,
		RegionID: "cn-gd",
		Policy:   pol,
		Hold:     money.MustParse("1.00", "CNY"),
		Now:      clockNow,
	})
	if err != nil {
		t.Fatalf("caps.Check: %v", err)
	}
	// Captured 5.19 + remaining open hold 63.81 = 69.00, not 74.19.
	if res.MonthToDate.ValueString() != "69.00" {
		t.Fatalf("month-to-date = %s, want 69.00 (no double count of captured hold)", res.MonthToDate.ValueString())
	}
	if res.MonthToDateAfter.ValueString() != "70.00" {
		t.Fatalf("month-to-date after = %s, want 70.00", res.MonthToDateAfter.ValueString())
	}
}

func TestInt_SettleCancelMinimumBillableHourAndRefund(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)

	// Cancel 30 minutes in: minimum 1 billable hour, remainder released.
	clockNow := start.Add(30 * time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.SettleCancel(ctx, f.leaseID)
	if err != nil {
		t.Fatalf("SettleCancel: %v", err)
	}
	if res.LeaseID != f.leaseID || res.HoldID != f.holdID || res.ChargedHours != 1 ||
		res.Charged.ValueString() != "1.73" || res.Captured.ValueString() != "1.73" ||
		res.Released.ValueString() != "67.27" || !res.PeriodClosed || len(res.LedgerSeqs) != 2 {
		t.Fatalf("cancel settlement = %+v", res)
	}
	var chargeCount int
	var chargeSum string
	var chargeWindow time.Time
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text,
		MIN(window_start) FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`,
		f.leaseID).Scan(&chargeCount, &chargeSum, &chargeWindow); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 1 || chargeSum != "1.730000" {
		t.Fatalf("cancel charges count=%d sum=%s, want 1 / 1.730000", chargeCount, chargeSum)
	}
	if !chargeWindow.Equal(f.periodStart) {
		t.Fatalf("cancel charge window start = %v, want %v", chargeWindow, f.periodStart)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "released", "1.730000")
	assertSettleWallet(t, ctx, pool, f.walletID, "998.270000", "0.000000")
	seqs := assertSettleLedgerRange(t, ctx, pool, f.leaseID, 2)
	var lastKind string
	if err := pool.QueryRow(ctx, `SELECT kind FROM ledger_entries WHERE seq = $1`, seqs[1]).Scan(&lastKind); err != nil {
		t.Fatal(err)
	}
	if lastKind != "billing.cancelled" {
		t.Fatalf("last ledger kind = %q, want billing.cancelled", lastKind)
	}
	var eventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events
		WHERE wallet_id = $1 AND type = 'invoice.issued' ORDER BY id DESC LIMIT 1`, f.walletID).Scan(&eventPayload); err != nil {
		t.Fatalf("query invoice.issued event: %v", err)
	}
	if !strings.Contains(eventPayload, f.leaseID) || !strings.Contains(eventPayload, "67.27") ||
		!strings.Contains(eventPayload, "cancel") {
		t.Fatalf("invoice.issued payload = %s", eventPayload)
	}

	// A second cancel settlement finds no open hold and does not refund again.
	if _, err := svc.SettleCancel(ctx, f.leaseID); !errors.Is(err, billing.ErrNoOpenHold) {
		t.Fatalf("second SettleCancel err = %v, want ErrNoOpenHold", err)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "998.270000", "0.000000")
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 2)

	// Cancel after 2h15m: two completed hours charged, remainder released.
	otherSuffix := fmt.Sprintf("%d", time.Now().UnixNano()+1)
	f2 := seedSettleFixture(t, ctx, pool, otherSuffix, start)
	clockNow = start.Add(2*time.Hour + 15*time.Minute)
	svc2, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := svc2.SettleCancel(ctx, f2.leaseID)
	if err != nil {
		t.Fatalf("SettleCancel 2h: %v", err)
	}
	if res2.ChargedHours != 2 || res2.Charged.ValueString() != "3.46" ||
		res2.Captured.ValueString() != "3.46" || res2.Released.ValueString() != "65.54" {
		t.Fatalf("cancel settlement 2h = %+v", res2)
	}
	assertSettleWallet(t, ctx, pool, f2.walletID, "996.540000", "0.000000")
	assertSettleHold(t, ctx, pool, f2.holdID, "released", "3.460000")
	assertSettleLedgerRange(t, ctx, pool, f2.leaseID, 3)
}

func TestInt_HourlyBillingUsesContractPriceNotCurrentCatalog(t *testing.T) {
	// The contract's signed pricing refs and list rate drive billing; a later
	// catalog price change must not rewrite an existing lease.
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)

	rates := pricing.SeedListRates()
	for i := range rates {
		if rates[i].Region == "cn-gd" && rates[i].NodeClass == "dgx-spark-128g" {
			rates[i].RatePerDay = money.MustParse("138.00", "CNY")
		}
	}
	cat, err := pricing.NewCatalog(region.DefaultRegistry(), nodes.DefaultCatalog(),
		pricing.SeedModels(), pricing.SeedRecipes(), pricing.SeedBenchmarks(),
		pricing.SeedUsagePrices(), pricing.SeedTOUSchedules(), rates)
	if err != nil {
		t.Fatalf("NewCatalog with changed price: %v", err)
	}
	clockNow := start.Add(3*time.Hour + 5*time.Minute)
	svc, err := billing.NewService(pool, cat, billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	if len(results) != 1 || results[0].ChargedHours != 3 || results[0].Charged.ValueString() != "5.19" {
		t.Fatalf("contract-priced results = %+v, want 3 hours / 5.19 (not catalog 138/day)", results)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "open", "5.190000")
}

func TestInt_HourlyBillingRejectsTamperedContractBody(t *testing.T) {
	// Tampering with the stored contract body without updating body_hash must
	// be rejected before any charge is written.
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)

	// Tamper the stored contract body's list rate without updating body_hash.
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, f.contractID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	original := string(body)
	tampered := original
	// jsonb text output may include a space after ':' and may render 69 as
	// 69 or 69.00; try all forms.
	for _, old := range []string{
		`"rate_per_day_list":69`,
		`"rate_per_day_list": 69`,
		`"rate_per_day_list":69.00`,
		`"rate_per_day_list": 69.00`,
	} {
		if strings.Contains(original, old) {
			tampered = strings.Replace(original, old, strings.Replace(old, "69", "690", 1), 1)
			break
		}
	}
	if tampered == original {
		t.Fatalf("could not tamper list rate in contract body: %s", original)
	}
	if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $2::jsonb WHERE id = $1`, f.contractID, tampered); err != nil {
		t.Fatal(err)
	}
	clockNow := start.Add(time.Hour + time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunHourly(ctx); !errors.Is(err, billing.ErrContractInvalid) {
		t.Fatalf("RunHourly tampered contract err = %v, want ErrContractInvalid", err)
	}
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, f.leaseID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("charges after tampered contract = %d err=%v, want 0", charges, err)
	}
	// Body hash in contract table is still the original; the service must not
	// silently use the tampered rate.
}

func TestInt_HourlyBillingExpiringLeaseClosesAtPeriodEnd(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'expiring' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatalf("mark lease expiring: %v", err)
	}

	clockNow := f.periodEnd.Add(time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly expiring: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expiring results = %+v, want 1", results)
	}
	res := results[0]
	if res.LeaseID != f.leaseID || res.ChargedHours != 24 || res.Charged.ValueString() != "58.72" ||
		res.Captured.ValueString() != "58.72" || !res.PeriodClosed || res.Released.ValueString() != "10.28" {
		t.Fatalf("expiring settlement = %+v", res)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "released", "58.720000")
	assertSettleWallet(t, ctx, pool, f.walletID, "941.280000", "0.000000")
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 25)
}

func TestInt_HourlyBillingClampsChargeToRemainingHold(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	// Shrink the hold to 1.00 so rounded hourly charges exceed it.
	if _, err := pool.Exec(ctx, `UPDATE holds SET amount = 1.00 WHERE id = $1`, f.holdID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 999.00, held = 1.00 WHERE id = $1`, f.walletID); err != nil {
		t.Fatal(err)
	}

	clockNow := start.Add(2*time.Hour + time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly clamp: %v", err)
	}
	if len(results) != 1 || results[0].ChargedHours != 1 || results[0].Charged.ValueString() != "1.00" ||
		results[0].Captured.ValueString() != "1.00" || results[0].PeriodClosed || !results[0].Released.IsZero() {
		t.Fatalf("clamped result = %+v", results)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "open", "1.000000")
	assertSettleWallet(t, ctx, pool, f.walletID, "999.000000", "0.000000")

	// At period end the fully captured hold closes as 'captured' with no release.
	clockNow = f.periodEnd.Add(time.Minute)
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly clamp close: %v", err)
	}
	if len(results) != 1 || !results[0].PeriodClosed || !results[0].Released.IsZero() ||
		results[0].Captured.ValueString() != "1.00" {
		t.Fatalf("clamped close result = %+v", results)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "captured", "1.000000")
	assertSettleWallet(t, ctx, pool, f.walletID, "999.000000", "0.000000")
	// One clamped charge + the period close: hours after the hold is used up
	// write no zero-amount rows (DECISIONS A1-09).
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 2)
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 1 || chargeSum != "1.000000" {
		t.Fatalf("clamped charges count=%d sum=%s, want 1 / 1.000000", chargeCount, chargeSum)
	}
}

func TestInt_HourlyBillingRejectsContractMismatches(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	clockNow := start.Add(time.Hour + time.Minute)

	cases := []struct {
		name    string
		mutate  func(t *testing.T, f settleFixture)
		wantErr error
	}{
		{
			name: "lease region differs from wallet region",
			mutate: func(t *testing.T, f settleFixture) {
				if _, err := pool.Exec(ctx, `UPDATE leases SET region_id = 'us-east' WHERE id = $1`, f.leaseID); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: region.ErrRegionMismatch,
		},
		{
			name: "contract currency differs from wallet currency",
			mutate: func(t *testing.T, f settleFixture) {
				updateFixtureContract(t, ctx, pool, f, func(c *contract.Contract) { c.Currency = "USD" })
			},
			wantErr: money.ErrCurrencyMismatch,
		},
		{
			name: "unknown TOU schedule ref",
			mutate: func(t *testing.T, f settleFixture) {
				updateFixtureContract(t, ctx, pool, f, func(c *contract.Contract) {
					c.Pricing.Rental.TimeOfUse.ScheduleRef = "tou-unknown-2026"
				})
			},
			wantErr: billing.ErrContractInvalid,
		},
		{
			name: "TOU schedule region differs from lease region",
			mutate: func(t *testing.T, f settleFixture) {
				updateFixtureContract(t, ctx, pool, f, func(c *contract.Contract) {
					c.Pricing.Rental.TimeOfUse.ScheduleRef = "tou-us-east-2026"
				})
			},
			wantErr: region.ErrRegionMismatch,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			suffix := fmt.Sprintf("%d%d", time.Now().UnixNano(), i)
			f := seedSettleFixture(t, ctx, pool, suffix, start)
			// RunHourly sweeps every billable lease: retire this broken one so
			// it cannot fail the next case.
			t.Cleanup(func() {
				if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'failed' WHERE id = $1`, f.leaseID); err != nil {
					t.Errorf("retire lease: %v", err)
				}
			})
			tc.mutate(t, f)
			svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RunHourly(ctx); !errors.Is(err, tc.wantErr) {
				t.Fatalf("RunHourly error = %v, want %v", err, tc.wantErr)
			}
			var charges int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, f.leaseID).Scan(&charges); err != nil || charges != 0 {
				t.Fatalf("charges after mismatch = %d err=%v, want 0", charges, err)
			}
			assertSettleHold(t, ctx, pool, f.holdID, "open", "0.000000")
			assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
		})
	}
}

func TestInt_SettleCancelValidation(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	clockNow := start.Add(30 * time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SettleCancel(ctx, ""); !errors.Is(err, billing.ErrInvalidInput) {
		t.Fatalf("SettleCancel empty err = %v, want ErrInvalidInput", err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'failed' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SettleCancel(ctx, f.leaseID); !errors.Is(err, billing.ErrLeaseNotActive) {
		t.Fatalf("SettleCancel failed lease err = %v, want ErrLeaseNotActive", err)
	}
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, f.leaseID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("charges after rejected cancel = %d err=%v, want 0", charges, err)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "open", "0.000000")
}

// TestInt_SettleReleaseStateGuards pins the SettleReleaseInTx state guard
// (v1.2 B0-07): release settlement may only run on a SUSPENDED lease — every
// other state is rejected with ErrLeaseNotActive before any charge, hold,
// ledger or wallet write, and a suspended lease with no open hold is
// rejected with ErrNoOpenHold the same way.
func TestInt_SettleReleaseStateGuards(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	clockNow := start.Add(30 * time.Minute)
	cat := pricing.DefaultCatalog()

	assertNoSettleWrites := func(t *testing.T, f settleFixture, wantHoldStatus, wantHoldCaptured string) {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM charges WHERE lease_id = $1`, f.leaseID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("charges after rejected release = %d err=%v, want 0", n, err)
		}
		assertSettleHold(t, ctx, pool, f.holdID, wantHoldStatus, wantHoldCaptured)
		assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM ledger_entries WHERE ref_id = $1`, f.leaseID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("ledger entries after rejected release = %d err=%v, want 0", n, err)
		}
	}

	for _, st := range []string{"active", "expiring", "terminating", "terminated", "failed"} {
		t.Run("state_"+st, func(t *testing.T) {
			suffix := fmt.Sprintf("relg_%d", time.Now().UnixNano())
			f := seedSettleFixture(t, ctx, pool, suffix, start)
			if _, err := pool.Exec(ctx, `UPDATE leases SET state = $1 WHERE id = $2`, st, f.leaseID); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = billing.SettleReleaseInTx(ctx, tx, cat, f.leaseID, clockNow, 0)
			_ = tx.Rollback(ctx)
			if !errors.Is(err, billing.ErrLeaseNotActive) {
				t.Fatalf("SettleReleaseInTx %s lease err = %v, want ErrLeaseNotActive", st, err)
			}
			assertNoSettleWrites(t, f, "open", "0.000000")
		})
	}

	t.Run("suspended_no_open_hold", func(t *testing.T) {
		suffix := fmt.Sprintf("relg_%d", time.Now().UnixNano())
		f := seedSettleFixture(t, ctx, pool, suffix, start)
		if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'suspended', suspended_at = $1, suspend_release_at = $2 WHERE id = $3`,
			clockNow, clockNow.Add(48*time.Hour), f.leaseID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE holds SET status = 'released', captured = amount WHERE id = $1`, f.holdID); err != nil {
			t.Fatal(err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = billing.SettleReleaseInTx(ctx, tx, cat, f.leaseID, clockNow, 0)
		_ = tx.Rollback(ctx)
		if !errors.Is(err, billing.ErrNoOpenHold) {
			t.Fatalf("SettleReleaseInTx suspended lease without open hold err = %v, want ErrNoOpenHold", err)
		}
		assertNoSettleWrites(t, f, "released", "69.000000")
	})
}

// TestInt_SettleProvisioningFailStateGuards pins the SettleProvisioningFailInTx
// state guard and release semantics: only a PROVISIONING lease may use it;
// every other state is rejected with ErrLeaseNotActive before any charge, hold,
// ledger or wallet write; a provisioning lease releases the full hold with NO
// charge (billing.released reason provisioning_failed + invoice.issued event).
func TestInt_SettleProvisioningFailStateGuards(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	clockNow := start.Add(30 * time.Minute)
	cat := pricing.DefaultCatalog()

	for _, st := range []string{"draft", "signed", "active", "expiring", "suspended", "terminating", "terminated", "failed"} {
		t.Run("state_"+st, func(t *testing.T) {
			suffix := fmt.Sprintf("provg_%d", time.Now().UnixNano())
			f := seedSettleFixture(t, ctx, pool, suffix, start)
			if _, err := pool.Exec(ctx, `UPDATE leases SET state = $1 WHERE id = $2`, st, f.leaseID); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = billing.SettleProvisioningFailInTx(ctx, tx, cat, f.leaseID, clockNow, 0)
			_ = tx.Rollback(ctx)
			if !errors.Is(err, billing.ErrLeaseNotActive) {
				t.Fatalf("SettleProvisioningFailInTx %s lease err = %v, want ErrLeaseNotActive", st, err)
			}
			var n int
			if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM charges WHERE lease_id = $1`, f.leaseID).Scan(&n); err != nil || n != 0 {
				t.Fatalf("charges after rejected provisioning-fail = %d err=%v, want 0", n, err)
			}
			assertSettleHold(t, ctx, pool, f.holdID, "open", "0.000000")
			assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
			if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM ledger_entries WHERE ref_id = $1`, f.leaseID).Scan(&n); err != nil || n != 0 {
				t.Fatalf("ledger entries after rejected provisioning-fail = %d err=%v, want 0", n, err)
			}
		})
	}

	t.Run("provisioning_releases_full_hold_no_charge", func(t *testing.T) {
		suffix := fmt.Sprintf("provrel_%d", time.Now().UnixNano())
		f := seedSettleFixture(t, ctx, pool, suffix, start)
		if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'provisioning' WHERE id = $1`, f.leaseID); err != nil {
			t.Fatal(err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		res, err := billing.SettleProvisioningFailInTx(ctx, tx, cat, f.leaseID, clockNow, 0)
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("SettleProvisioningFailInTx provisioning: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if !res.Charged.IsZero() || !res.Captured.IsZero() || res.Released.ValueString() != "69.00" {
			t.Fatalf("settlement = %+v, want zero charged/captured and 69 released", res)
		}
		assertSettleHold(t, ctx, pool, f.holdID, "released", "0.000000")
		assertSettleWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM charges WHERE lease_id = $1`, f.leaseID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("charges after provisioning-fail release = %d err=%v, want 0", n, err)
		}
		var ledgerKind, body string
		if err := pool.QueryRow(ctx, `SELECT kind, body::text FROM ledger_entries WHERE ref_id = $1`, f.leaseID).Scan(&ledgerKind, &body); err != nil {
			t.Fatalf("billing.released ledger: %v", err)
		}
		if ledgerKind != "billing.released" || !strings.Contains(body, "provisioning_failed") {
			t.Fatalf("ledger = %s %s, want billing.released + provisioning_failed", ledgerKind, body)
		}
		var events int
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM events WHERE wallet_id = $1 AND type = 'invoice.issued'`, f.walletID).Scan(&events); err != nil || events != 1 {
			t.Fatalf("invoice.issued events = %d err=%v, want 1", events, err)
		}
	})
}

func TestInt_OneOpenHoldPerLeaseConstraint(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	if _, err := pool.Exec(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0)`,
		"hd_dup_"+suffix, f.leaseID, f.walletID, f.periodStart, f.periodEnd); err == nil {
		t.Fatal("second open hold for the same lease was accepted, want unique index violation")
	}
}

func TestInt_HourlyBillingHandlesMultipleOpenHoldsAcrossRenewal(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	renewedEnd := f.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
	hold2ID := "hd2_" + suffix
	// Simulate a renewal opening the next period's hold while the first is open.
	if _, err := pool.Exec(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured, period_days
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0, 1)`,
		hold2ID, f.leaseID, f.walletID, f.periodEnd, renewedEnd); err != nil {
		t.Fatalf("insert second hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 862, held = 138 WHERE id = $1`, f.walletID); err != nil {
		t.Fatalf("reserve second hold wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET period_end = $2, period_days = 1, version = version + 1 WHERE id = $1`,
		f.leaseID, renewedEnd); err != nil {
		t.Fatalf("extend lease: %v", err)
	}

	clockNow := f.periodEnd.Add(2*time.Hour + 5*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly multi-hold: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("multi-hold results = %+v, want 1", results)
	}
	res := results[0]
	if res.LeaseID != f.leaseID || res.HoldID != f.holdID || res.ChargedHours != 26 ||
		res.Charged.ValueString() != "62.18" || res.Captured.ValueString() != "62.18" ||
		!res.PeriodClosed || res.Released.ValueString() != "10.28" || len(res.LedgerSeqs) != 27 {
		t.Fatalf("multi-hold result = %+v", res)
	}
	assertSettleHold(t, ctx, pool, f.holdID, "released", "58.720000")
	assertSettleHold(t, ctx, pool, hold2ID, "open", "3.460000")
	assertSettleWallet(t, ctx, pool, f.walletID, "872.280000", "65.540000")
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 26 || chargeSum != "62.180000" {
		t.Fatalf("multi-hold charges count=%d sum=%s, want 26 / 62.180000", chargeCount, chargeSum)
	}
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 27)

	// Second period closes at its own end without disturbing the first.
	clockNow = renewedEnd.Add(time.Minute)
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly multi-hold close: %v", err)
	}
	if len(results) != 1 || results[0].ChargedHours != 22 || results[0].Charged.ValueString() != "55.26" ||
		results[0].Released.ValueString() != "10.28" || !results[0].PeriodClosed {
		t.Fatalf("multi-hold close result = %+v", results)
	}
	assertSettleHold(t, ctx, pool, hold2ID, "released", "58.720000")
	assertSettleWallet(t, ctx, pool, f.walletID, "882.560000", "0.000000")
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 48 || chargeSum != "117.440000" {
		t.Fatalf("final multi-hold charges count=%d sum=%s, want 48 / 117.440000", chargeCount, chargeSum)
	}
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 50)
}

func insertSlaSample(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string, at time.Time, source string, up bool) {
	t.Helper()
	var rtt any
	if up {
		rtt = "10"
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
		VALUES ($1, $2, $3, $4, $5::numeric)`, leaseID, at, source, up, rtt); err != nil {
		t.Fatalf("insert sla sample: %v", err)
	}
}

func assertRentalCharges(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string, wantCount int, wantSum string) {
	t.Helper()
	var count int
	var sum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::numeric(20,6)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, leaseID).Scan(&count, &sum); err != nil {
		t.Fatalf("query rental charges: %v", err)
	}
	if count != wantCount || sum != wantSum {
		t.Fatalf("lease %s rental charges count=%d sum=%s, want %d / %s", leaseID, count, sum, wantCount, wantSum)
	}
}

// TestInt_HourlyBillingSkipsPlatformDownHours covers C-5: a completed hour
// with a platform down sample is not billed (no charge row, no ledger
// entry); hours with zero platform samples and hours with only client down
// samples bill normally; reruns never charge the skipped hour.
func TestInt_HourlyBillingSkipsPlatformDownHours(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	base := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc) // local midnight: valley 0.60 -> 1.73/hour
	// Lease A: hour 1 all platform-up, hour 2 one platform down -> hour 2 skipped.
	fA := seedSettleFixture(t, ctx, pool, base+"a", start)
	insertSlaSample(t, ctx, pool, fA.leaseID, start.Add(30*time.Minute), "platform", true)
	insertSlaSample(t, ctx, pool, fA.leaseID, start.Add(90*time.Minute), "platform", false)
	// Lease B: zero platform samples -> both completed hours bill normally.
	fB := seedSettleFixture(t, ctx, pool, base+"b", start)

	clockNow := start.Add(2*time.Hour + 15*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	byLease := map[string]billing.Settlement{}
	for _, r := range results {
		byLease[r.LeaseID] = r
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want one settlement per lease", results)
	}
	resA, okA := byLease[fA.leaseID]
	resB, okB := byLease[fB.leaseID]
	if !okA || !okB {
		t.Fatalf("missing settlement: A=%v B=%v results=%+v", okA, okB, results)
	}
	// A: exactly one rental_hour charge (hour 1), hour 2 skipped, no ledger for it.
	if resA.ChargedHours != 1 || resA.SkippedDownHours != 1 || resA.Charged.ValueString() != "1.73" ||
		resA.Captured.ValueString() != "1.73" || resA.PeriodClosed || !resA.Released.IsZero() || len(resA.LedgerSeqs) != 1 {
		t.Fatalf("lease A = %+v", resA)
	}
	// B: no samples at all -> both hours billed.
	if resB.ChargedHours != 2 || resB.SkippedDownHours != 0 || resB.Charged.ValueString() != "3.46" ||
		resB.Captured.ValueString() != "3.46" || resB.PeriodClosed || !resB.Released.IsZero() || len(resB.LedgerSeqs) != 2 {
		t.Fatalf("lease B = %+v", resB)
	}
	assertRentalCharges(t, ctx, pool, fA.leaseID, 1, "1.730000")
	assertRentalCharges(t, ctx, pool, fB.leaseID, 2, "3.460000")
	var aWindow time.Time
	if err := pool.QueryRow(ctx, `SELECT window_start FROM charges
		WHERE lease_id = $1 AND kind = 'rental_hour'`, fA.leaseID).Scan(&aWindow); err != nil || !aWindow.Equal(start) {
		t.Fatalf("lease A charge window = %v err=%v, want %v (hour 1 only)", aWindow, err, start)
	}
	assertSettleHold(t, ctx, pool, fA.holdID, "open", "1.730000")
	assertSettleWallet(t, ctx, pool, fA.walletID, "931.000000", "67.270000")
	assertSettleLedgerRange(t, ctx, pool, fA.leaseID, 1)
	assertSettleHold(t, ctx, pool, fB.holdID, "open", "3.460000")
	assertSettleWallet(t, ctx, pool, fB.walletID, "931.000000", "65.540000")
	assertSettleLedgerRange(t, ctx, pool, fB.leaseID, 2)

	// Rerun at the same clock: no money moves again, but A's still-unsettled
	// down hour is re-reported as a skip-only settlement (skipped hours leave
	// no charge row, so they stay in the unsettled span until the period
	// closes); B has no unsettled work and is not returned.
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly rerun: %v", err)
	}
	if len(results) != 1 || results[0].LeaseID != fA.leaseID {
		t.Fatalf("rerun results = %+v, want lease A skip-only settlement only", results)
	}
	rerun := results[0]
	// Charged/Released are this-tick deltas (zero); Captured re-reports the
	// still-open hold's cumulative DB capture (1.73 from the first tick).
	if rerun.ChargedHours != 0 || rerun.SkippedDownHours != 1 || !rerun.Charged.IsZero() ||
		rerun.Captured.ValueString() != "1.73" || !rerun.Released.IsZero() || rerun.PeriodClosed ||
		len(rerun.LedgerSeqs) != 0 {
		t.Fatalf("rerun settlement = %+v, want skip-only (no money moved, cumulative capture 1.73)", rerun)
	}
	assertRentalCharges(t, ctx, pool, fA.leaseID, 1, "1.730000")
	assertRentalCharges(t, ctx, pool, fB.leaseID, 2, "3.460000")
	assertSettleWallet(t, ctx, pool, fA.walletID, "931.000000", "67.270000")
	assertSettleLedgerRange(t, ctx, pool, fA.leaseID, 1)

	// Client-only down samples never suppress billing: hour 3 of A has a
	// client down sample and no platform sample, so it bills.
	insertSlaSample(t, ctx, pool, fA.leaseID, start.Add(2*time.Hour+30*time.Minute), "client", false)
	clockNow = start.Add(3*time.Hour + 15*time.Minute)
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly after client sample: %v", err)
	}
	byLease = map[string]billing.Settlement{}
	for _, r := range results {
		byLease[r.LeaseID] = r
	}
	resA = byLease[fA.leaseID]
	resB = byLease[fB.leaseID]
	// Hour 3 (client down sample only) bills normally on both leases. A also
	// re-reports hour 2 in SkippedDownHours: a skipped hour leaves no charge
	// row, so it stays in the unsettled span until the period closes.
	if resA.ChargedHours != 1 || resA.SkippedDownHours != 1 || resA.Charged.ValueString() != "1.73" {
		t.Fatalf("lease A after client-down hour = %+v, want 1 charged / 1 re-reported skipped / 1.73", resA)
	}
	if resB.ChargedHours != 1 || resB.SkippedDownHours != 0 || resB.Charged.ValueString() != "1.73" {
		t.Fatalf("lease B after client-down hour = %+v, want 1 charged / 0 skipped / 1.73", resB)
	}
	assertRentalCharges(t, ctx, pool, fA.leaseID, 2, "3.460000")
	assertRentalCharges(t, ctx, pool, fB.leaseID, 3, "5.190000")
}

// TestInt_SettleDowntimeSkipGatedOnContractVersion covers the signed-term
// gate: the C-5 downtime skip only applies to lease-contract/1.2 bodies
// carrying pricing.billing.downtime == "not_billed". A stored 1.1 contract
// (no downtime term) keeps its signed meaning — down hours bill normally and
// are compensated later via SLA credits on the charged rental (DESIGN §4.1 /
// §4.3 dual-version rule).
func TestInt_SettleDowntimeSkipGatedOnContractVersion(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	base := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc) // valley 0.60 -> 1.73/hour
	// A: stored lease-contract/1.1 (pre-v1.2, no downtime term).
	fA := seedSettleFixture(t, ctx, pool, base+"a", start)
	updateFixtureContract(t, ctx, pool, fA, func(c *contract.Contract) {
		c.SpecVersion = contract.SpecVersionV11
		c.Pricing.Retention = nil // a v1.2 term
		c.Pricing.Billing.Downtime = ""
		c.Workload.EngineVersion = ""
		c.Workload.EngineImage = ""
	})
	// B: current lease-contract/1.2 with the signed downtime term.
	fB := seedSettleFixture(t, ctx, pool, base+"b", start)
	// Same platform samples on both: hour 1 up, hour 2 down.
	for _, f := range []settleFixture{fA, fB} {
		insertSlaSample(t, ctx, pool, f.leaseID, start.Add(30*time.Minute), "platform", true)
		insertSlaSample(t, ctx, pool, f.leaseID, start.Add(90*time.Minute), "platform", false)
	}

	clockNow := start.Add(2*time.Hour + 15*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	byLease := map[string]billing.Settlement{}
	for _, r := range results {
		byLease[r.LeaseID] = r
	}
	resA, okA := byLease[fA.leaseID]
	resB, okB := byLease[fB.leaseID]
	if !okA || !okB {
		t.Fatalf("missing settlements: A=%v B=%v results=%+v", okA, okB, results)
	}
	// 1.1: the down hour still bills (charge-then-SLA-credit semantics), so
	// the SLA credit base later sees the full charged rental of 3.46.
	if resA.ChargedHours != 2 || resA.SkippedDownHours != 0 || resA.Charged.ValueString() != "3.46" ||
		resA.Captured.ValueString() != "3.46" || resA.PeriodClosed || len(resA.LedgerSeqs) != 2 {
		t.Fatalf("1.1 lease = %+v, want 2 charged / 0 skipped / 3.46", resA)
	}
	// 1.2: the down hour is skipped.
	if resB.ChargedHours != 1 || resB.SkippedDownHours != 1 || resB.Charged.ValueString() != "1.73" ||
		resB.Captured.ValueString() != "1.73" || resB.PeriodClosed || len(resB.LedgerSeqs) != 1 {
		t.Fatalf("1.2 lease = %+v, want 1 charged / 1 skipped / 1.73", resB)
	}
	assertRentalCharges(t, ctx, pool, fA.leaseID, 2, "3.460000")
	assertRentalCharges(t, ctx, pool, fB.leaseID, 1, "1.730000")
	assertSettleWallet(t, ctx, pool, fA.walletID, "931.000000", "65.540000")
	assertSettleWallet(t, ctx, pool, fB.walletID, "931.000000", "67.270000")
}

// TestInt_HourlyBillingSkipsPlatformDownHoursAcrossRenewal covers the
// multi-open-hold (renewal) case: the down-sample range is bounded by the
// first open hold's period_start and windows are computed per hold, so a
// platform down sample in the second period's hour skips only that hold's
// window while the first period bills normally.
func TestInt_HourlyBillingSkipsPlatformDownHoursAcrossRenewal(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc) // local midnight: valley 0.60 -> 1.73/hour
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	renewedEnd := f.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
	hold2ID := "hd2_" + suffix
	// A renewal opens the next period's hold while the first is still open.
	if _, err := pool.Exec(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured, period_days
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0, 1)`,
		hold2ID, f.leaseID, f.walletID, f.periodEnd, renewedEnd); err != nil {
		t.Fatalf("insert second hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 862, held = 138 WHERE id = $1`, f.walletID); err != nil {
		t.Fatalf("reserve second hold wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET period_end = $2, period_days = 1, version = version + 1 WHERE id = $1`,
		f.leaseID, renewedEnd); err != nil {
		t.Fatalf("extend lease: %v", err)
	}
	// Period 1: hour 1 platform-up (billed), hour 2 zero samples (billed).
	// Period 2: hour 1 platform-down (skipped), hour 2 platform-up (billed).
	insertSlaSample(t, ctx, pool, f.leaseID, start.Add(30*time.Minute), "platform", true)
	insertSlaSample(t, ctx, pool, f.leaseID, f.periodEnd.Add(30*time.Minute), "platform", false)
	insertSlaSample(t, ctx, pool, f.leaseID, f.periodEnd.Add(90*time.Minute), "platform", true)

	clockNow := f.periodEnd.Add(2*time.Hour + 15*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	// Period 1 is a full 24h block (8 valley × 1.73 + 8 flat × 2.73 +
	// 8 peak × 2.88 = 58.72), its hold closes and releases the 10.28
	// remainder; period 2 bills its up hour (1.73) and skips the down hour.
	res := results[0]
	if res.ChargedHours != 25 || res.SkippedDownHours != 1 || res.Charged.ValueString() != "60.45" ||
		res.Captured.ValueString() != "60.45" || !res.PeriodClosed || res.Released.ValueString() != "10.28" ||
		len(res.LedgerSeqs) != 26 { // 24 period-1 hours + 1 period_closed + 1 period-2 hour
		t.Fatalf("multi-hold result = %+v", res)
	}
	assertRentalCharges(t, ctx, pool, f.leaseID, 25, "60.450000")
	// The skipped window is period 2 hour 1; it must have no charge row.
	var downWindowCharges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges
		WHERE lease_id = $1 AND kind = 'rental_hour'
		  AND window_start >= $2 AND window_start < $3`,
		f.leaseID, f.periodEnd, f.periodEnd.Add(time.Hour)).Scan(&downWindowCharges); err != nil || downWindowCharges != 0 {
		t.Fatalf("period-2 down-hour charges = %d err=%v, want 0", downWindowCharges, err)
	}
	// Period 1 captured its full day; period 2 captured only its billed hour.
	assertSettleHold(t, ctx, pool, f.holdID, "released", "58.720000")
	assertSettleHold(t, ctx, pool, hold2ID, "open", "1.730000")
	// 138 held - 58.72 (period 1) - 10.28 released - 1.73 (period 2) = 67.27;
	// balance gains the 10.28 released back.
	assertSettleWallet(t, ctx, pool, f.walletID, "872.280000", "67.270000")
	assertSettleLedgerRange(t, ctx, pool, f.leaseID, 26)

	// Rerun: idempotent; no new money moves. The still-open period-2 hold
	// re-reports its cumulative 1.73 capture and the down hour is re-reported
	// as skipped (skip-only settlement).
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly rerun: %v", err)
	}
	if len(results) != 1 || results[0].LeaseID != f.leaseID || results[0].ChargedHours != 0 ||
		results[0].SkippedDownHours != 1 || !results[0].Charged.IsZero() ||
		results[0].Captured.ValueString() != "1.73" || !results[0].Released.IsZero() ||
		results[0].PeriodClosed || len(results[0].LedgerSeqs) != 0 {
		t.Fatalf("rerun results = %+v, want skip-only settlement (cumulative capture 1.73)", results)
	}
	assertRentalCharges(t, ctx, pool, f.leaseID, 25, "60.450000")
	assertSettleWallet(t, ctx, pool, f.walletID, "872.280000", "67.270000")
}

// TestInt_SettleCancelDownOnlyFirstHourNotCharged covers the cancel
// minimum-billable-hour rule under C-5: a down-only first hour is not
// charged (DESIGN.md §4.3 "a down-only hour counts as not used"), while an
// all-up first hour still triggers the 1-hour minimum.
func TestInt_SettleCancelDownOnlyFirstHourNotCharged(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	base := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	// A: first completed hour has a platform down sample.
	fA := seedSettleFixture(t, ctx, pool, base+"a", start)
	insertSlaSample(t, ctx, pool, fA.leaseID, start.Add(30*time.Minute), "platform", false)
	// B: first completed hour all platform-up.
	fB := seedSettleFixture(t, ctx, pool, base+"b", start)
	insertSlaSample(t, ctx, pool, fB.leaseID, start.Add(30*time.Minute), "platform", true)

	clockNow := start.Add(time.Hour + 30*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	resA, err := svc.SettleCancel(ctx, fA.leaseID)
	if err != nil {
		t.Fatalf("SettleCancel A: %v", err)
	}
	if resA.ChargedHours != 0 || resA.Charged.ValueString() != "0.00" || resA.SkippedDownHours != 1 ||
		resA.Captured.ValueString() != "0.00" || resA.Released.ValueString() != "69.00" ||
		!resA.PeriodClosed || len(resA.LedgerSeqs) != 1 {
		t.Fatalf("down-only cancel = %+v", resA)
	}
	assertRentalCharges(t, ctx, pool, fA.leaseID, 0, "0.000000")
	assertSettleHold(t, ctx, pool, fA.holdID, "released", "0.000000")
	assertSettleWallet(t, ctx, pool, fA.walletID, "1000.000000", "0.000000")
	seqsA := assertSettleLedgerRange(t, ctx, pool, fA.leaseID, 1)
	var lastKindA string
	if err := pool.QueryRow(ctx, `SELECT kind FROM ledger_entries WHERE seq = $1`, seqsA[len(seqsA)-1]).Scan(&lastKindA); err != nil {
		t.Fatal(err)
	}
	if lastKindA != "billing.cancelled" {
		t.Fatalf("last ledger kind = %q, want billing.cancelled", lastKindA)
	}
	// Second cancel finds no open hold and moves no money again.
	if _, err := svc.SettleCancel(ctx, fA.leaseID); !errors.Is(err, billing.ErrNoOpenHold) {
		t.Fatalf("second SettleCancel err = %v, want ErrNoOpenHold", err)
	}
	assertSettleWallet(t, ctx, pool, fA.walletID, "1000.000000", "0.000000")

	resB, err := svc.SettleCancel(ctx, fB.leaseID)
	if err != nil {
		t.Fatalf("SettleCancel B: %v", err)
	}
	if resB.ChargedHours != 1 || resB.Charged.ValueString() != "1.73" || resB.SkippedDownHours != 0 ||
		resB.Released.ValueString() != "67.27" || !resB.PeriodClosed {
		t.Fatalf("up-hour cancel = %+v, want min 1 billable hour charged", resB)
	}
	assertRentalCharges(t, ctx, pool, fB.leaseID, 1, "1.730000")
	assertSettleWallet(t, ctx, pool, fB.walletID, "998.270000", "0.000000")
	assertSettleHold(t, ctx, pool, fB.holdID, "released", "1.730000")
}

// TestInt_SettleCancelV11ContractChargesDownFirstHour pins the 1.1 side of
// the C-5 gate under cancel: a stored lease-contract/1.1 keeps its signed
// charge-then-SLA-credit meaning, so a platform-down first hour is still
// billed by the minimum-billable-hour rule (unlike the 1.2 down-only cancel
// above, which charges zero).
func TestInt_SettleCancelV11ContractChargesDownFirstHour(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc) // valley 0.60 -> 1.73/hour
	f := seedSettleFixture(t, ctx, pool, suffix, start)
	updateFixtureContract(t, ctx, pool, f, func(c *contract.Contract) {
		c.SpecVersion = contract.SpecVersionV11
		c.Pricing.Retention = nil // a v1.2 term
		c.Pricing.Billing.Downtime = ""
		c.Workload.EngineVersion = ""
		c.Workload.EngineImage = ""
	})
	// First completed hour has a platform down sample.
	insertSlaSample(t, ctx, pool, f.leaseID, start.Add(30*time.Minute), "platform", false)

	clockNow := start.Add(time.Hour + 30*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.SettleCancel(ctx, f.leaseID)
	if err != nil {
		t.Fatalf("SettleCancel: %v", err)
	}
	// The down hour bills: 1 charged / 0 skipped, hold released 67.27.
	if res.ChargedHours != 1 || res.SkippedDownHours != 0 || res.Charged.ValueString() != "1.73" ||
		res.Captured.ValueString() != "1.73" || res.Released.ValueString() != "67.27" || !res.PeriodClosed ||
		len(res.LedgerSeqs) != 2 { // rental_hour + billing.cancelled
		t.Fatalf("1.1 down-hour cancel = %+v, want 1 charged / 0 skipped / 1.73 / released 67.27", res)
	}
	assertRentalCharges(t, ctx, pool, f.leaseID, 1, "1.730000")
	assertSettleWallet(t, ctx, pool, f.walletID, "998.270000", "0.000000")
	assertSettleHold(t, ctx, pool, f.holdID, "released", "1.730000")
}

// TestInt_SuspendedLeaseBillsRetentionRateNotTOU (v1.2 C-1): completed hours
// for a suspended lease bill the signed pricing.retention rate per day
// (13.80 CNY -> 0.575 -> 0.58/hour, rounded) with no TOU multiplier, kind
// rental_hour. An active control lease bills the TOU list rate for the same
// hours in the same pool. After resume the lease bills the list rate again.
func TestInt_SuspendedLeaseBillsRetentionRateNotTOU(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	base := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc) // valley 0.60 -> 1.73/hour at list
	fS := seedSettleFixture(t, ctx, pool, base+"s", start)
	fA := seedSettleFixture(t, ctx, pool, base+"a", start)

	// Suspend the "s" lease after two completed hours; the next tick bills
	// those hours at the retention rate, not the TOU list rate.
	suspendedAt := start.Add(2 * time.Hour)
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'suspended',
		suspended_at = $2, suspend_release_at = $2::timestamptz + 48 * interval '1 hour', version = version + 1
		WHERE id = $1`, fS.leaseID, suspendedAt); err != nil {
		t.Fatalf("suspend lease: %v", err)
	}

	clockNow := start.Add(2*time.Hour + 15*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	byLease := map[string]billing.Settlement{}
	for _, r := range results {
		byLease[r.LeaseID] = r
	}
	resS, okS := byLease[fS.leaseID]
	resA, okA := byLease[fA.leaseID]
	if !okS || !okA {
		t.Fatalf("missing settlements: suspended=%v active=%v results=%+v", okS, okA, results)
	}
	// Suspended: 2h x 0.58 retention (0.575 rounds half away from zero), no TOU.
	if resS.ChargedHours != 2 || resS.Charged.ValueString() != "1.16" || resS.Captured.ValueString() != "1.16" ||
		resS.PeriodClosed || !resS.Released.IsZero() || len(resS.LedgerSeqs) != 2 {
		t.Fatalf("suspended settlement = %+v, want 2h / charged 1.16", resS)
	}
	// Active control: the same hours at the TOU list rate (valley 0.60 -> 1.73/h).
	if resA.ChargedHours != 2 || resA.Charged.ValueString() != "3.46" {
		t.Fatalf("active settlement = %+v, want 2h / charged 3.46", resA)
	}
	assertRentalCharges(t, ctx, pool, fS.leaseID, 2, "1.160000")
	assertRentalCharges(t, ctx, pool, fA.leaseID, 2, "3.460000")
	sqs := assertSettleLedgerRange(t, ctx, pool, fS.leaseID, 2)
	var bodyText string
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE seq = $1`, sqs[0]).Scan(&bodyText); err != nil {
		t.Fatalf("query suspended charge ledger body: %v", err)
	}
	var payload struct {
		Kind     string `json:"kind"`
		ListRate struct {
			Amount   string `json:"amount"`
			Currency string `json:"currency"`
		} `json:"list_rate_per_day"`
		TOUMultiplier string `json:"tou_multiplier"`
		ScheduleRef   string `json:"tou_schedule_ref"`
	}
	if err := json.Unmarshal([]byte(bodyText), &payload); err != nil {
		t.Fatalf("decode charge payload: %v (%s)", err, bodyText)
	}
	if payload.Kind != "rental_hour" || payload.ListRate.Amount != "13.80" || payload.ListRate.Currency != "CNY" ||
		payload.TOUMultiplier != "1" || payload.ScheduleRef != "" {
		t.Fatalf("suspended charge payload = %+v, want retention rate 13.80, multiplier 1, no schedule ref", payload)
	}
	assertSettleHold(t, ctx, pool, fS.holdID, "open", "1.160000")
	assertSettleWallet(t, ctx, pool, fS.walletID, "931.000000", "67.840000")
	assertSettleHold(t, ctx, pool, fA.holdID, "open", "3.460000")
	assertSettleWallet(t, ctx, pool, fA.walletID, "931.000000", "65.540000")

	// Rerun at the same clock is a no-op for both leases.
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly rerun: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertSettleHold(t, ctx, pool, fS.holdID, "open", "1.160000")
	assertSettleWallet(t, ctx, pool, fS.walletID, "931.000000", "67.840000")

	// Resume: the next completed hour bills the TOU list rate again.
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'active',
		suspended_at = NULL, suspend_release_at = NULL, version = version + 1
		WHERE id = $1`, fS.leaseID); err != nil {
		t.Fatalf("resume lease: %v", err)
	}
	clockNow = start.Add(3*time.Hour + 15*time.Minute)
	results, err = svc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("RunHourly after resume: %v", err)
	}
	byLease = map[string]billing.Settlement{}
	for _, r := range results {
		byLease[r.LeaseID] = r
	}
	resS2, okS2 := byLease[fS.leaseID]
	resA2, okA2 := byLease[fA.leaseID]
	if !okS2 || !okA2 {
		t.Fatalf("missing post-resume settlements: suspended=%v active=%v", okS2, okA2)
	}
	// Local hour 02 is still valley: list rate 1.73 for both leases now.
	if resS2.ChargedHours != 1 || resS2.Charged.ValueString() != "1.73" {
		t.Fatalf("post-resume suspended settlement = %+v, want 1h / 1.73 list rate", resS2)
	}
	if resA2.ChargedHours != 1 || resA2.Charged.ValueString() != "1.73" {
		t.Fatalf("post-resume active settlement = %+v, want 1h / 1.73", resA2)
	}
	assertSettleHold(t, ctx, pool, fS.holdID, "open", "2.890000")
	assertSettleWallet(t, ctx, pool, fS.walletID, "931.000000", "66.110000")
}

// TestInt_SuspendedLeaseMissingRetentionTermFailsClosed covers the
// lease-contract/1.1 corner: a suspended lease whose stored contract has no
// pricing.retention term cannot be billed. Billing fails closed (no charge,
// no hold movement, lease stays suspended) and the worker reports the error
// while still billing healthy leases in the same run.
func TestInt_SuspendedLeaseMissingRetentionTermFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	base := fmt.Sprintf("%d", time.Now().UnixNano())
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	fS := seedSettleFixture(t, ctx, pool, base+"s", start)
	// Downgrade the stored contract to lease-contract/1.1 (no retention term,
	// consistent body + hash).
	updateFixtureContract(t, ctx, pool, fS, func(c *contract.Contract) {
		c.SpecVersion = contract.SpecVersionV11
		c.Pricing.Retention = nil // a v1.2 term
		c.Pricing.Billing.Downtime = ""
		c.Workload.EngineVersion = ""
		c.Workload.EngineImage = ""
		c.Pricing.Retention = nil
	})
	// Healthy active lease in the same pool: must keep billing.
	fH := seedSettleFixture(t, ctx, pool, base+"h", start)

	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'suspended',
		suspended_at = $2, suspend_release_at = $2::timestamptz + 48 * interval '1 hour', version = version + 1
		WHERE id = $1`, fS.leaseID, start); err != nil {
		t.Fatalf("suspend lease: %v", err)
	}

	clockNow := start.Add(2*time.Hour + 15*time.Minute)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	results, err := svc.RunHourly(ctx)
	if err == nil || !errors.Is(err, billing.ErrContractInvalid) {
		t.Fatalf("RunHourly err = %v, want joined billing.ErrContractInvalid", err)
	}
	var resH billing.Settlement
	foundH := false
	for _, r := range results {
		if r.LeaseID == fS.leaseID {
			t.Fatalf("suspended 1.1 lease was settled: %+v", r)
		}
		if r.LeaseID == fH.leaseID {
			resH = r
			foundH = true
		}
	}
	if !foundH || resH.ChargedHours != 2 || resH.Charged.ValueString() != "3.46" {
		t.Fatalf("healthy settlement = %+v found=%v, want 2h / 3.46", resH, foundH)
	}
	// Fail closed: no charges written, hold and wallet untouched, still suspended.
	assertRentalCharges(t, ctx, pool, fS.leaseID, 0, "0.000000")
	assertSettleHold(t, ctx, pool, fS.holdID, "open", "0.000000")
	assertSettleWallet(t, ctx, pool, fS.walletID, "931.000000", "69.000000")
	var ledgerCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, fS.leaseID).Scan(&ledgerCount); err != nil {
		t.Fatal(err)
	}
	if ledgerCount != 0 {
		t.Fatalf("ledger entries for suspended 1.1 lease = %d, want 0 (nothing written before the error)", ledgerCount)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, fS.leaseID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "suspended" {
		t.Fatalf("lease state = %q, want suspended (fail closed, no state change)", state)
	}
}
