package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

func openReportsTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func mustExec(t *testing.T, pool *pgxpool.Pool, sqlText string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sqlText, args...); err != nil {
		t.Fatalf("exec %q: %v", sqlText, err)
	}
}

func contractBody(id, model, recipe, benchmark string) string {
	return fmt.Sprintf(`{
		"contract_id": %q,
		"workload": {"model": %q, "recipe_id": %q, "benchmark_id": %q},
		"parties": {"lessor": {"node_class": "dgx-spark-128g"}},
		"pricing": {"rental": {"time_of_use": {"enabled": true, "schedule_ref": "tou-cn-gd-2026"}}},
		"sla": {"uptime_target": 0.99, "latency": {"network_rtt_p95_ms": 20}}
	}`, id, model, recipe, benchmark)
}

func TestInt_ReportsWalletScopingAndFigures(t *testing.T) {
	ctx := context.Background()
	pool := openReportsTestPool(t)
	suffix := fmt.Sprintf("rpt_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 2026-12-18 18:00 Asia/Shanghai
	w1, w2 := "w_r1_"+suffix, "w_r2_"+suffix
	u1, u2 := "u_r1_"+suffix, "u_r2_"+suffix
	ag1, ag2 := "ag_r1_"+suffix, "ag_r2_"+suffix
	ls1, ls2, ls3, lsOther := "ls_r1_"+suffix, "ls_r2_"+suffix, "ls_r3_"+suffix, "ls_ro_"+suffix

	mustExec(t, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	mustExec(t, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2), ($3, $2)`, u1, now, u2)
	mustExec(t, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES
		($1, $2, 'cn-gd', 'CNY', 500, 0), ($3, $4, 'cn-gd', 'CNY', 500, 0)`, w1, u1, w2, u2)
	mustExec(t, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES
		($1, $2, 'agent1', '\x01', $3, 'active', $4),
		($5, $6, 'agent2', '\x02', $7, 'active', $4)`,
		ag1, w1, "fp1_"+suffix, now, ag2, w2, "fp2_"+suffix)

	periodStart := time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC)
	periodEnd := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	insertLease := func(id, wallet, agent, state, slaStatus string, contractID, model, recipe, bench string) {
		mustExec(t, pool, `INSERT INTO leases
			(id, wallet_id, agent_id, region_id, contract_id, state, sla_status, period_start, period_end, created_at)
			VALUES ($1, $2, $3, 'cn-gd', $4, $5, $6, $7, $8, $7)`,
			id, wallet, agent, contractID, state, slaStatus, periodStart, periodEnd)
		mustExec(t, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::text::jsonb, sha256(convert_to($5::text, 'UTF8')))`, contractID, id, wallet, agent, contractBody(contractID, model, recipe, bench))
	}
	insertLease(ls1, w1, ag1, "active", "ok", "ct_r1_"+suffix, "DeepSeek-V4.1-Flash", "rc-12", "bm-2026-12-dgxspark-dsv41f-fp8")
	insertLease(ls2, w1, ag1, "expiring", "ok", "ct_r2_"+suffix, "Qwen3-32B", "rc-20", "bm-2026-12-dgxspark-qwen3-32b-fp8")
	insertLease(ls3, w1, ag1, "terminated", "breached", "ct_r3_"+suffix, "DeepSeek-V4.1-Flash", "rc-12", "bm-2026-12-dgxspark-dsv41f-fp8")
	insertLease(lsOther, w2, ag2, "active", "ok", "ct_ro_"+suffix, "Qwen3-32B", "rc-20", "bm-2026-12-dgxspark-qwen3-32b-fp8")

	// Charges in window for w1 and w2; plus an out-of-window charge on ls1.
	winStart := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	insertCharge := func(id, leaseID, kind, amount string, seq int64, start time.Time) {
		mustExec(t, pool, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, $3, $4::numeric, 'CNY', $5, $6, $7)`, id, leaseID, kind, amount, start, start.Add(time.Hour), seq)
	}
	insertCharge("ch_r1_rent_"+suffix, ls1, "rental_hour", "40.00", 1, winStart)
	insertCharge("ch_r1_use_"+suffix, ls1, "usage", "10.00", 2, winStart)
	insertCharge("ch_r1_dup1_"+suffix, ls1, "usage", "5.00", 3, winStart.Add(2*time.Hour))
	insertCharge("ch_r1_dup2_"+suffix, ls1, "usage", "5.00", 4, winStart.Add(2*time.Hour))
	insertCharge("ch_r2_rent_"+suffix, ls2, "rental_hour", "20.00", 5, winStart)
	insertCharge("ch_r3_credit_"+suffix, ls3, "credit", "3.00", 6, winStart)
	insertCharge("ch_r3_refund_"+suffix, ls3, "refund", "2.00", 7, winStart)
	insertCharge("ch_ro_rent_"+suffix, lsOther, "rental_hour", "999.00", 8, winStart)
	insertCharge("ch_r1_old_"+suffix, ls1, "rental_hour", "777.00", 9, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))

	// Usage batches: local hours 0 and 9 for ls1; one pending; one batch for ls2;
	// a large w2 batch; an out-of-window batch.
	h0 := time.Date(2026, 12, 17, 16, 30, 0, 0, time.UTC) // Dec 18 00:30 local
	h9 := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)   // Dec 17 09:00 local
	insertUsage := func(node, batch, leaseID string, in, out, cache int64, start time.Time, ingested *time.Time) {
		mustExec(t, pool, `INSERT INTO usage_batches
			(node_id, batch_id, lease_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			node, batch, leaseID, in, out, cache, start, start.Add(time.Minute), ingested)
	}
	insertedAt := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	insertUsage("nd1", "b1", ls1, 1000, 500, 200, h0, &insertedAt)
	insertUsage("nd1", "b2", ls1, 100, 50, 0, h9, nil)
	insertUsage("nd1", "b3", ls2, 400, 300, 0, h9, &insertedAt)
	insertUsage("nd1", "b_other", lsOther, 900000, 800000, 0, h0, &insertedAt)
	insertUsage("nd1", "b_old", ls1, 50000, 50000, 0, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), &insertedAt)

	insertSample := func(leaseID, source string, up bool, rtt *string, at time.Time) {
		mustExec(t, pool, `INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
			VALUES ($1, $2, $3, $4, $5::numeric)`, leaseID, at, source, up, rtt)
	}
	rtt10, rtt20 := "10", "20"
	insertSample(ls1, "platform", true, &rtt10, winStart)
	insertSample(ls1, "platform", true, &rtt20, winStart.Add(time.Minute))
	insertSample(ls2, "platform", false, nil, winStart.Add(2*time.Minute))
	insertSample(lsOther, "platform", true, &rtt10, winStart)

	// Failed confirmations: one in w1, one in w2.
	mustExec(t, pool, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at) VALUES
		($1, $2, 'create_lease', '{}', '\x00', 'denied', $4, $3),
		($5, $6, 'renew', '{}', '\x00', 'expired', $4, $3)`,
		"cf_r1_"+suffix, ag1, winStart, winStart.Add(time.Hour), "cf_ro_"+suffix, ag2)

	// Endpoint keys: 3 active for ls1, 1 for lsOther.
	keyTime := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		mustExec(t, pool, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at)
			VALUES ($1, $2, sha256(convert_to($1::text, 'UTF8')), 'abcd', $3)`, fmt.Sprintf("ek_r1_%d_%s", i, suffix), ls1, keyTime)
	}
	mustExec(t, pool, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at)
		VALUES ($1, $2, sha256(convert_to($1::text, 'UTF8')), 'abcd', $3)`, "ek_ro_"+suffix, lsOther, keyTime)

	cat := pricing.DefaultCatalog()
	clock := now
	svc, err := NewService(pool, cat, Config{Now: func() time.Time { return clock }, MarketDataMaxAgeDays: 90})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	gen := func(typ Type, wallet string) Report {
		t.Helper()
		r, err := svc.Generate(ctx, Query{WalletID: wallet, Type: typ})
		if err != nil {
			t.Fatalf("Generate(%s, %s): %v", typ, wallet, err)
		}
		if !r.GeneratedAt.Equal(now) || r.Region != "cn-gd" || r.Currency != "CNY" || r.Timezone != "Asia/Shanghai" {
			t.Fatalf("Generate(%s) meta = %+v", typ, r)
		}
		return r
	}

	summary := gen(TypeSummary, w1)
	assertInt(t, summary.Data, "active_leases", 2)
	assertInt(t, summary.Data, "expiring_leases", 1)
	assertMoney(t, summary.Data, "month_to_date/rental", "60.00", "CNY") // 40 + 20, excludes old & w2
	assertMoney(t, summary.Data, "month_to_date/usage", "20.00", "CNY")  // 10 + 5 + 5
	assertMoney(t, summary.Data, "month_to_date/credits", "3.00", "CNY")
	assertMoney(t, summary.Data, "month_to_date/refunds", "2.00", "CNY")
	assertMoney(t, summary.Data, "month_to_date/net", "75.00", "CNY")

	usageRep := gen(TypeUsage, w1)
	assertInt(t, usageRep.Data, "tokens/in", 1500)
	assertInt(t, usageRep.Data, "tokens/out", 850)
	assertInt(t, usageRep.Data, "tokens/cache", 200)
	assertInt(t, usageRep.Data, "tokens/batches", 3)
	assertInt(t, usageRep.Data, "tokens/pending_batches", 1)
	assertInt(t, usageRep.Data, "by_time_of_use/0.6/tokens_in", 1000)
	assertInt(t, usageRep.Data, "by_time_of_use/0.95/tokens_in", 500)
	if v, _ := lookup(usageRep.Data, "by_lease/"+lsOther); v != nil {
		t.Fatal("usage report leaked other wallet lease")
	}

	costRep := gen(TypeCost, w1)
	assertMoney(t, costRep.Data, "totals/rental", "60.00", "CNY")
	assertMoney(t, costRep.Data, "totals/net", "75.00", "CNY")
	if v, _ := lookup(costRep.Data, "by_lease/"+lsOther); v != nil {
		t.Fatal("cost report leaked other wallet lease")
	}
	if v, _ := lookup(costRep.Data, "baseline/available"); v != true {
		t.Fatalf("baseline available = %v, want true", v)
	}
	// Expected official baseline: DeepSeek (1,100 in of which 200 cached, 550 out)
	// and Qwen (400 in, 300 out).
	ds, _ := cat.BaselinePrice("cn-gd", "DeepSeek-V4.1-Flash")
	qw, _ := cat.BaselinePrice("cn-gd", "Qwen3-32B")
	dsCost, err := baselineCost(ds, 1100, 550, 200)
	if err != nil {
		t.Fatal(err)
	}
	qwCost, err := baselineCost(qw, 400, 300, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantOfficial := dsCost.Decimal().Add(qwCost.Decimal())
	official, _ := lookup(costRep.Data, "baseline/official_api_cost")
	gotOfficial, ok := official.(money.Amount)
	if !ok {
		t.Fatalf("baseline official_api_cost type = %T", official)
	}
	if gotOfficial.ValueString() != wantOfficial.StringFixed(2) {
		t.Errorf("baseline official = %s, want %s", gotOfficial.ValueString(), wantOfficial.StringFixed(2))
	}

	perf := gen(TypePerformance, w1)
	assertInt(t, perf.Data, "leases/"+ls1+"/tokens_in", 1100)
	assertInt(t, perf.Data, "leases/"+ls1+"/probe_samples", 2)
	if v, _ := lookup(perf.Data, "leases/"+lsOther); v != nil {
		t.Fatal("performance report leaked other wallet lease")
	}

	sla := gen(TypeSLA, w1)
	assertInt(t, sla.Data, "overall/samples", 3)
	assertInt(t, sla.Data, "overall/platform_samples", 3)
	assertString(t, sla.Data, "overall/uptime", "0.6667")
	assertInt(t, sla.Data, "overall/breaches", 2) // ls2 observed + ls3 status
	assertMoney(t, sla.Data, "credits/total", "3.00", "CNY")
	assertInt(t, sla.Data, "credits/count", 1)
	if v, _ := lookup(sla.Data, "by_lease/"+lsOther); v != nil {
		t.Fatal("sla report leaked other wallet lease")
	}

	anom := gen(TypeAnomalies, w1)
	assertInt(t, anom.Data, "count", 5) // duplicate, failed approval, 2 perf drops, 3 active keys
	items := findSlice(t, anom.Data, "items")
	for _, raw := range items {
		m := raw.(map[string]any)
		if m["lease_id"] == lsOther || m["confirmation_id"] == "cf_ro_"+suffix || m["agent_id"] == ag2 {
			t.Fatalf("anomalies leaked other wallet item: %v", m)
		}
	}

	// Wallet 2 sees none of wallet 1's rows.
	w2Summary := gen(TypeSummary, w2)
	assertInt(t, w2Summary.Data, "active_leases", 1)
	assertMoney(t, w2Summary.Data, "month_to_date/rental", "999.00", "CNY")
	w2Anom := gen(TypeAnomalies, w2)
	assertInt(t, w2Anom.Data, "count", 1) // its own expired renewal confirmation
	for _, raw := range findSlice(t, w2Anom.Data, "items") {
		if m := raw.(map[string]any); m["confirmation_id"] != "cf_ro_"+suffix {
			t.Fatalf("wallet 2 anomaly = %v, want only its own confirmation", m)
		}
	}

	// ETag stable across generated_at ticks when data is unchanged.
	etag1 := summary.ETag("json")
	clock = now.Add(time.Hour)
	summaryLater, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeSummary})
	if err != nil {
		t.Fatal(err)
	}
	if summaryLater.ETag("json") != etag1 {
		t.Error("ETag changed when only generated_at changed")
	}
	clock = now

	// Input validation and error mapping.
	if _, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeUsage, From: "bad"}); !errors.Is(err, ErrInvalidWindow) {
		t.Errorf("bad window err = %v", err)
	}
	if _, err := svc.Generate(ctx, Query{WalletID: "w_missing_" + suffix, Type: TypeSummary}); !errors.Is(err, ErrWalletNotFound) {
		t.Errorf("missing wallet err = %v", err)
	}
	if _, err := svc.Generate(ctx, Query{WalletID: w1, Type: Type("bogus")}); !errors.Is(err, ErrUnsupportedType) {
		t.Errorf("bad type err = %v", err)
	}
}

// TestInt_ReportsFlowContractInclusion pins DESIGN.md §6.1 for B1-08: wallet
// summary/usage/cost reports include flow contract usage charges and tokens
// (typed money, source_refs, wallet-scoped, keyed by contract_id with no
// lease id), while the existing lease rows and report keys are unchanged and
// other wallets' contracts never leak.
func TestInt_ReportsFlowContractInclusion(t *testing.T) {
	ctx := context.Background()
	pool := openReportsTestPool(t)
	suffix := fmt.Sprintf("rptf_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 2026-12-18 18:00 Asia/Shanghai
	w1, w2 := "w_f1_"+suffix, "w_f2_"+suffix
	u1, u2 := "u_f1_"+suffix, "u_f2_"+suffix
	ag1, ag2 := "ag_f1_"+suffix, "ag_f2_"+suffix
	ls1 := "ls_f1_" + suffix
	ct1, ctOther := "ctf1_"+suffix, "ctfo_"+suffix

	mustExec(t, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	mustExec(t, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2), ($3, $2)`, u1, now, u2)
	mustExec(t, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES
		($1, $2, 'cn-gd', 'CNY', 500, 0), ($3, $4, 'cn-gd', 'CNY', 500, 0)`, w1, u1, w2, u2)
	mustExec(t, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES
		($1, $2, 'flow rep agent', '\x01', $3, 'active', $4),
		($5, $6, 'flow rep agent 2', '\x02', $7, 'active', $4)`,
		ag1, w1, "fpf1_"+suffix, now, ag2, w2, "fpf2_"+suffix)

	winStart := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC)
	// Lease side (unchanged behaviour): one active lease with rental + usage charges.
	mustExec(t, pool, `INSERT INTO leases
		(id, wallet_id, agent_id, region_id, contract_id, state, sla_status, period_start, period_end, created_at)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', 'ok', $5, $6, $5)`,
		ls1, w1, ag1, "ctfl1_"+suffix, periodStart, periodStart.AddDate(1, 0, 0))
	mustExec(t, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::text::jsonb, sha256(convert_to($5::text, 'UTF8')))`,
		"ctfl1_"+suffix, ls1, w1, ag1, contractBody("ctfl1_"+suffix, "DeepSeek-V4.1-Flash", "rc-12", "bm-2026-12-dgxspark-dsv41f-fp8"))

	// Flow side: a contract-owned charge + token rows for w1 and, in w2, an
	// identical-shaped row that must not leak.
	flowContract := func(id, wallet, agent, model string) {
		body := fmt.Sprintf(`{"workload": {"model": %q, "recipe_id": "rc-20", "benchmark_id": "bm-x"}}`, model)
		mustExec(t, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, NULL, 'flow', $2, $3, 'cn-gd', $4::text::jsonb, sha256(convert_to($4::text, 'UTF8')))`, id, wallet, agent, body)
	}
	flowContract(ct1, w1, ag1, "Qwen3-32B")
	flowContract(ctOther, w2, ag2, "Qwen3-32B")

	insertCharge := func(id, leaseID, contractID, kind, amount string, seq int64) {
		var leaseRef, contractRef any
		if leaseID != "" {
			leaseRef = leaseID
		}
		if contractID != "" {
			contractRef = contractID
		}
		mustExec(t, pool, `INSERT INTO charges (id, lease_id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, $3, $4, $5::numeric, 'CNY', $6, $7, $8)`,
			id, leaseRef, contractRef, kind, amount, winStart, winStart.Add(time.Hour), seq)
	}
	insertCharge("ch_f_rent_"+suffix, ls1, "", "rental_hour", "40.00", 1)
	insertCharge("ch_f_use_"+suffix, ls1, "", "usage", "10.00", 2)
	insertCharge("ch_f_ct1a_"+suffix, "", ct1, "usage", "15.00", 3)
	insertCharge("ch_f_ct1b_"+suffix, "", ct1, "usage", "5.00", 4)
	insertCharge("ch_f_other_"+suffix, "", ctOther, "usage", "777.00", 5)

	insertLeaseBatch := func(batch string, in, out, cache int64, ingested *time.Time) {
		mustExec(t, pool, `INSERT INTO usage_batches
			(node_id, batch_id, lease_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			"nd_f", batch, ls1, in, out, cache, winStart, winStart.Add(time.Minute), ingested)
	}
	insertContractBatch := func(batch, contractID string, in, out, cache int64, ingested *time.Time) {
		mustExec(t, pool, `INSERT INTO usage_batches
			(node_id, batch_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			"nd_f", batch, contractID, in, out, cache, winStart, winStart.Add(time.Minute), ingested)
	}
	ingestedAt := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	insertLeaseBatch("b_l1", 1000, 500, 200, &ingestedAt)
	insertContractBatch("b_c1", ct1, 400, 300, 100, &ingestedAt)
	insertContractBatch("b_c2", ct1, 100, 50, 0, nil) // pending
	insertContractBatch("b_other", ctOther, 900000, 800000, 0, &ingestedAt)

	cat := pricing.DefaultCatalog()
	clock := now
	svc, err := NewService(pool, cat, Config{Now: func() time.Time { return clock }, MarketDataMaxAgeDays: 90})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	gen := func(typ Type, wallet string) Report {
		t.Helper()
		r, err := svc.Generate(ctx, Query{WalletID: wallet, Type: typ})
		if err != nil {
			t.Fatalf("Generate(%s, %s): %v", typ, wallet, err)
		}
		return r
	}

	// Summary: month-to-date usage counts lease + flow usage charges; rental
	// and net are the union as well.
	summary := gen(TypeSummary, w1)
	assertMoney(t, summary.Data, "month_to_date/rental", "40.00", "CNY")
	assertMoney(t, summary.Data, "month_to_date/usage", "30.00", "CNY") // 10 lease + 20 flow
	assertMoney(t, summary.Data, "month_to_date/net", "70.00", "CNY")
	if ref := summary.SourceRefs["month_to_date/usage"]; !strings.HasPrefix(ref, "ledger:cn-gd:") {
		t.Errorf("summary usage source_ref = %q, want a ledger range", ref)
	}

	// Usage: token totals include flow contract batches; by_lease is
	// unchanged; by_contract is keyed by contract_id with source_refs.
	usageRep := gen(TypeUsage, w1)
	assertInt(t, usageRep.Data, "tokens/in", 1500)   // 1000 lease + 400 + 100 flow
	assertInt(t, usageRep.Data, "tokens/out", 850)   // 500 + 300 + 50
	assertInt(t, usageRep.Data, "tokens/cache", 300) // 200 + 100
	assertInt(t, usageRep.Data, "tokens/batches", 3)
	assertInt(t, usageRep.Data, "tokens/pending_batches", 1)
	assertInt(t, usageRep.Data, "by_lease/"+ls1+"/tokens_in", 1000)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/tokens_in", 500)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/tokens_out", 350)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/tokens_cache", 100)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/batches", 2)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/pending_batches", 1)
	assertString(t, usageRep.Data, "by_contract/"+ct1+"/model", "Qwen3-32B")
	if v, _ := lookup(usageRep.Data, "by_contract/"+ctOther); v != nil {
		t.Fatal("usage report leaked other wallet contract")
	}
	if ref := usageRep.SourceRefs["by_contract/"+ct1+"/tokens_in"]; !strings.HasPrefix(ref, "metric:usage:"+ct1+":") {
		t.Errorf("by_contract tokens source_ref = %q, want metric:usage:<contract>:...", ref)
	}

	// Cost: totals include flow usage charges; by_contract rows carry typed
	// money + ledger source_refs; by_lease is unchanged.
	costRep := gen(TypeCost, w1)
	assertMoney(t, costRep.Data, "totals/rental", "40.00", "CNY")
	assertMoney(t, costRep.Data, "totals/usage", "30.00", "CNY") // 10 lease + 20 flow
	assertMoney(t, costRep.Data, "totals/net", "70.00", "CNY")
	assertMoney(t, costRep.Data, "by_lease/"+ls1+"/usage", "10.00", "CNY")
	assertMoney(t, costRep.Data, "by_lease/"+ls1+"/rental", "40.00", "CNY")
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/usage", "20.00", "CNY")
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/net", "20.00", "CNY") // flow has no rental
	assertString(t, costRep.Data, "by_contract/"+ct1+"/model", "Qwen3-32B")
	if ref := costRep.SourceRefs["by_contract/"+ct1+"/usage"]; ref != "ledger:cn-gd:3..4" {
		t.Errorf("by_contract usage source_ref = %q, want ledger:cn-gd:3..4", ref)
	}
	if v, _ := lookup(costRep.Data, "by_contract/"+ctOther); v != nil {
		t.Fatal("cost report leaked other wallet contract")
	}

	// Wallet 2 sees its own flow rows and none of w1's.
	w2Summary := gen(TypeSummary, w2)
	assertMoney(t, w2Summary.Data, "month_to_date/usage", "777.00", "CNY")
	w2Cost := gen(TypeCost, w2)
	if v, _ := lookup(w2Cost.Data, "by_contract/"+ct1); v != nil {
		t.Fatal("wallet 2 cost report leaked wallet 1 contract")
	}
	assertMoney(t, w2Cost.Data, "by_contract/"+ctOther+"/usage", "777.00", "CNY")

	// ETag stable across generated_at ticks when the data is unchanged.
	etag1 := summary.ETag("json")
	clock = now.Add(time.Hour)
	summaryLater, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeSummary})
	if err != nil {
		t.Fatal(err)
	}
	if summaryLater.ETag("json") != etag1 {
		t.Error("ETag changed when only generated_at changed")
	}
	clock = now
}

// TestInt_ReportsPlanContractInclusion pins DESIGN.md §6.1 for B2-08: wallet
// summary/usage/cost reports include plan contract figures — the purchase
// (summary month_to_date.plan_purchase and cost totals.plan_purchase,
// present-conditional, never in net), the overflow usage charge, the
// guarantee credit and the expiry refund (cost by_contract additive keys) —
// all typed money with exact ledger source_refs, wallet-scoped, and the SLA
// credits section stays lease-only (plan guarantee credits never appear
// there).
func TestInt_ReportsPlanContractInclusion(t *testing.T) {
	ctx := context.Background()
	pool := openReportsTestPool(t)
	suffix := fmt.Sprintf("rptp_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 2026-12-18 18:00 Asia/Shanghai
	w1, w2 := "w_p1_"+suffix, "w_p2_"+suffix
	u1, u2 := "u_p1_"+suffix, "u_p2_"+suffix
	ag1, ag2 := "ag_p1_"+suffix, "ag_p2_"+suffix
	ct1, ctOther := "ctp1_"+suffix, "ctpo_"+suffix

	// Shared-pool hygiene (B2-10, B2-08 review low): this test inserts a
	// PENDING usage batch (b_p2) and contracts/charges that the unscoped
	// whole-table sweeps (billing RunUsageIngest / RunPlanExpiry) would pick
	// up in a LATER test on the same TEST_DATABASE_URL — a leftover pending
	// batch would be ingested by a later tick (breaking its len(results)
	// assertion). Remove every row this test creates (children first).
	// The region row is a shared seed (ON CONFLICT DO NOTHING) and stays.
	t.Cleanup(func() {
		for _, stmt := range []string{
			`DELETE FROM usage_batches WHERE contract_id IN ($1, $2)`,
			`DELETE FROM charges WHERE contract_id IN ($1, $2)`,
			`DELETE FROM contracts WHERE id IN ($1, $2)`,
		} {
			if _, err := pool.Exec(ctx, stmt, ct1, ctOther); err != nil {
				t.Logf("cleanup report plan contract rows: %v", err)
			}
		}
		if _, err := pool.Exec(ctx, `DELETE FROM agents WHERE id IN ($1, $2)`, ag1, ag2); err != nil {
			t.Logf("cleanup report plan agents: %v", err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM wallets WHERE id IN ($1, $2)`, w1, w2); err != nil {
			t.Logf("cleanup report plan wallets: %v", err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id IN ($1, $2)`, u1, u2); err != nil {
			t.Logf("cleanup report plan users: %v", err)
		}
	})

	mustExec(t, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	mustExec(t, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2), ($3, $2)`, u1, now, u2)
	mustExec(t, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES
		($1, $2, 'cn-gd', 'CNY', 500, 0), ($3, $4, 'cn-gd', 'CNY', 500, 0)`, w1, u1, w2, u2)
	mustExec(t, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES
		($1, $2, 'plan rep agent', '\x01', $3, 'active', $4),
		($5, $6, 'plan rep agent 2', '\x02', $7, 'active', $4)`,
		ag1, w1, "fpp1_"+suffix, now, ag2, w2, "fpp2_"+suffix)

	winStart := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	planContract := func(id, wallet, agent, model string) {
		body := fmt.Sprintf(`{"workload": {"model": %q, "recipe_id": "rc-12", "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8"},
			"plan": {"quota": {"in": 200000000, "out": 10000000, "cache": 40000000}}}`, model)
		mustExec(t, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, NULL, 'plan', $2, $3, 'cn-gd', $4::text::jsonb, sha256(convert_to($4::text, 'UTF8')))`, id, wallet, agent, body)
	}
	planContract(ct1, w1, ag1, "DeepSeek-V4.1-Flash")
	planContract(ctOther, w2, ag2, "DeepSeek-V4.1-Flash")

	insertCharge := func(id, contractID, kind, amount string, seq int64) {
		mustExec(t, pool, `INSERT INTO charges (id, lease_id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, NULL, $2, $3, $4::numeric, 'CNY', $5, $6, $7)`,
			id, contractID, kind, amount, winStart, winStart.Add(time.Hour), seq)
	}
	// w1: purchase (seq 1), overflow usage (seq 2), guarantee credit (seq 3),
	// expiry refund (seq 4). w2: a purchase that must not leak into w1.
	insertCharge("ch_p_buy_"+suffix, ct1, "plan_purchase", "290.00", 1)
	insertCharge("ch_p_use_"+suffix, ct1, "usage", "14.50", 2)
	insertCharge("ch_p_cred_"+suffix, ct1, "credit", "5.00", 3)
	insertCharge("ch_p_ref_"+suffix, ct1, "refund", "2.00", 4)
	insertCharge("ch_p_other_"+suffix, ctOther, "plan_purchase", "999.00", 5)

	insertContractBatch := func(batch, contractID string, in, out, cache int64, ingested *time.Time) {
		mustExec(t, pool, `INSERT INTO usage_batches
			(node_id, batch_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			"nd_p", batch, contractID, in, out, cache, winStart, winStart.Add(time.Minute), ingested)
	}
	ingestedAt := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	insertContractBatch("b_p1", ct1, 400, 300, 100, &ingestedAt)
	insertContractBatch("b_p2", ct1, 100, 50, 0, nil) // pending
	insertContractBatch("b_po", ctOther, 900000, 800000, 0, &ingestedAt)

	cat := pricing.DefaultCatalog()
	clock := now
	svc, err := NewService(pool, cat, Config{Now: func() time.Time { return clock }, MarketDataMaxAgeDays: 90})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	gen := func(typ Type, wallet string) Report {
		t.Helper()
		r, err := svc.Generate(ctx, Query{WalletID: wallet, Type: typ})
		if err != nil {
			t.Fatalf("Generate(%s, %s): %v", typ, wallet, err)
		}
		return r
	}

	// Summary: the present-conditional plan_purchase key appears; usage/
	// credits/refunds merge the plan charges; net excludes the purchase.
	summary := gen(TypeSummary, w1)
	assertMoney(t, summary.Data, "month_to_date/plan_purchase", "290.00", "CNY")
	assertMoney(t, summary.Data, "month_to_date/usage", "14.50", "CNY")
	assertMoney(t, summary.Data, "month_to_date/credits", "5.00", "CNY")
	assertMoney(t, summary.Data, "month_to_date/refunds", "2.00", "CNY")
	assertMoney(t, summary.Data, "month_to_date/net", "7.50", "CNY") // 14.50 − 5.00 − 2.00
	if ref := summary.SourceRefs["month_to_date/plan_purchase"]; ref != "ledger:cn-gd:1" {
		t.Errorf("summary plan_purchase source_ref = %q, want ledger:cn-gd:1", ref)
	}
	if ref := summary.SourceRefs["month_to_date/usage"]; ref != "ledger:cn-gd:2" {
		t.Errorf("summary usage source_ref = %q, want ledger:cn-gd:2", ref)
	}

	// Usage: totals include the plan batches; by_contract is keyed by
	// contract_id; the other wallet's contract never appears.
	usageRep := gen(TypeUsage, w1)
	assertInt(t, usageRep.Data, "tokens/in", 500)
	assertInt(t, usageRep.Data, "tokens/out", 350)
	assertInt(t, usageRep.Data, "tokens/cache", 100)
	assertInt(t, usageRep.Data, "tokens/batches", 2)
	assertInt(t, usageRep.Data, "tokens/pending_batches", 1)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/tokens_in", 500)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/batches", 2)
	assertInt(t, usageRep.Data, "by_contract/"+ct1+"/pending_batches", 1)
	assertString(t, usageRep.Data, "by_contract/"+ct1+"/model", "DeepSeek-V4.1-Flash")
	if v, _ := lookup(usageRep.Data, "by_contract/"+ctOther); v != nil {
		t.Fatal("usage report leaked other wallet contract")
	}
	if ref := usageRep.SourceRefs["by_contract/"+ct1+"/tokens_in"]; !strings.HasPrefix(ref, "metric:usage:"+ct1+":") {
		t.Errorf("by_contract tokens source_ref = %q, want metric:usage:<contract>:...", ref)
	}

	// Cost: totals carry plan_purchase with its exact ledger ref; by_contract
	// gains the three additive keys with exact refs; net excludes the
	// purchase; the other wallet's contract never appears.
	costRep := gen(TypeCost, w1)
	assertMoney(t, costRep.Data, "totals/plan_purchase", "290.00", "CNY")
	assertMoney(t, costRep.Data, "totals/usage", "14.50", "CNY")
	assertMoney(t, costRep.Data, "totals/credits", "5.00", "CNY")
	assertMoney(t, costRep.Data, "totals/refunds", "2.00", "CNY")
	assertMoney(t, costRep.Data, "totals/net", "7.50", "CNY")
	if ref := costRep.SourceRefs["totals/plan_purchase"]; ref != "ledger:cn-gd:1" {
		t.Errorf("totals plan_purchase source_ref = %q, want ledger:cn-gd:1", ref)
	}
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/plan_purchase", "290.00", "CNY")
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/usage", "14.50", "CNY")
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/credits", "5.00", "CNY")
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/refunds", "2.00", "CNY")
	assertMoney(t, costRep.Data, "by_contract/"+ct1+"/net", "7.50", "CNY")
	if ref := costRep.SourceRefs["by_contract/"+ct1+"/plan_purchase"]; ref != "ledger:cn-gd:1" {
		t.Errorf("by_contract plan_purchase source_ref = %q, want ledger:cn-gd:1", ref)
	}
	if ref := costRep.SourceRefs["by_contract/"+ct1+"/credits"]; ref != "ledger:cn-gd:3" {
		t.Errorf("by_contract credits source_ref = %q, want ledger:cn-gd:3", ref)
	}
	if ref := costRep.SourceRefs["by_contract/"+ct1+"/refunds"]; ref != "ledger:cn-gd:4" {
		t.Errorf("by_contract refunds source_ref = %q, want ledger:cn-gd:4", ref)
	}
	if v, _ := lookup(costRep.Data, "by_contract/"+ctOther); v != nil {
		t.Fatal("cost report leaked other wallet contract")
	}
	// Markdown: the plan rows/columns render because the figures are present.
	costMd, err := RenderMarkdown(costRep)
	if err != nil {
		t.Fatalf("RenderMarkdown(cost): %v", err)
	}
	if !strings.Contains(string(costMd), "| Plan purchases | 290.00 CNY |") ||
		!strings.Contains(string(costMd), "| Contract | Model | Usage | Plan purchase | Credits | Refunds | Net |") ||
		!strings.Contains(string(costMd), "| "+ct1+" | DeepSeek-V4.1-Flash | 14.50 CNY | 290.00 CNY | 5.00 CNY | 2.00 CNY | 7.50 CNY |") {
		t.Errorf("cost markdown missing the plan rows/columns:\n%s", costMd)
	}

	// SLA: the credits section is lease-only — the plan guarantee credit
	// (a contract charge, no lease) never appears in SLA credits.
	sla := gen(TypeSLA, w1)
	assertMoney(t, sla.Data, "credits/total", "0.00", "CNY")
	assertInt(t, sla.Data, "credits/count", 0)
	if items := findSlice(t, sla.Data, "credits/items"); len(items) != 0 {
		t.Fatalf("SLA credits items = %v, want none (plan credits are not SLA credits)", items)
	}

	// Wallet 2 sees its own purchase and none of w1's rows.
	w2Summary := gen(TypeSummary, w2)
	assertMoney(t, w2Summary.Data, "month_to_date/plan_purchase", "999.00", "CNY")
	assertMoney(t, w2Summary.Data, "month_to_date/usage", "0.00", "CNY") // none of w1's
	w2Cost := gen(TypeCost, w2)
	if v, _ := lookup(w2Cost.Data, "by_contract/"+ct1); v != nil {
		t.Fatal("wallet 2 cost report leaked wallet 1 contract")
	}
	assertMoney(t, w2Cost.Data, "totals/plan_purchase", "999.00", "CNY")
	assertMoney(t, w2Cost.Data, "totals/credits", "0.00", "CNY") // none of w1's
}

// TestInt_ReportsComparison pins the B4-03 comparison report end to end
// (IMPLEMENTATION.md §6.19): the wallet's exact C-3 cost per 1k tokens +
// TOU-adjusted effective per-1k price (the router's price), the cited
// fresh/stale official-API baseline (stale omitted with a note, never
// mixed), the region's offerings (catalog + pool deployments, the lessor
// display name untrusted; the pool-deployment lines apply the router's
// admission — B4-05: a future-dated retirement notice and a non-active
// lessor profile are EXCLUDED), wallet/region isolation (hard rule 10) and
// the 400-class input errors.
func TestInt_ReportsComparison(t *testing.T) {
	ctx := context.Background()
	pool := openReportsTestPool(t)
	suffix := fmt.Sprintf("cmp_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 18:00 Asia/Shanghai (TOU peak)

	mustExec(t, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	u1, u2, w1, w2, ag1 := "u_c1_"+suffix, "u_c2_"+suffix, "w_c1_"+suffix, "w_c2_"+suffix, "ag_c1_"+suffix
	mustExec(t, pool, `INSERT INTO users (id, created_at) VALUES ($1, now()), ($2, now())`, u1, u2)
	mustExec(t, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 500, 0), ($3, $4, 'cn-gd', 'CNY', 500, 0)`, w1, u1, w2, u2)
	mustExec(t, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'cmp agent', '\x21', 'ed25519:0000', 'active', now())`, ag1, w1)
	// One platform + one lessor-owned node with an active profile.
	mustExec(t, pool, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ('nd_c1_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'cert-cmp-1', 'active', NULL),
		       ('nd_c2_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-cmp-2', 'active', $2)`,
		suffix, u2)
	mustExec(t, pool, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ('pd_c1_' || $1::text, 'nd_c1_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', now(), now()),
		       ('pd_c2_' || $1::text, 'nd_c2_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', now(), now())`,
		suffix)
	mustExec(t, pool, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, reputation_score, uptime_pct, created_at, updated_at)
		VALUES ($1, 'Acme GPUs', 'cn-gd', 'active', 87.50, 99.10, now(), now())`, u2)
	// B4-05 (MEDIUM fix): the offerings apply the router's admission — a
	// node with a FUTURE-dated retirement notice (effective_at after the
	// pinned report clock 2026-12-18) and an owned node whose lessor
	// profile is NOT active are not sellable, so their deployments are
	// never listed. Before the fix the retiring node was listed: the
	// zero-valued now is a SQL NULL, `effective_at > NULL` is NULL-false,
	// so the NOT EXISTS exclusion never fired.
	mustExec(t, pool, `INSERT INTO users (id, created_at) VALUES ($1, now())`, "u_c3_"+suffix)
	mustExec(t, pool, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ('nd_c3_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'cert-cmp-3', 'active', NULL),
		       ('nd_c4_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-cmp-4', 'active', $2)`,
		suffix, "u_c3_"+suffix)
	mustExec(t, pool, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ('pd_c3_' || $1::text, 'nd_c3_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', now(), now()),
		       ('pd_c4_' || $1::text, 'nd_c4_' || $1::text, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', now(), now())`,
		suffix)
	mustExec(t, pool, `INSERT INTO node_retirements (node_id, announced_at, effective_at, status, created_at, updated_at)
		VALUES ('nd_c3_' || $1::text, '2026-12-01T00:00:00Z', '2027-01-01T00:00:00Z', 'notice', now(), now())`,
		suffix)
	mustExec(t, pool, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, reputation_score, uptime_pct, created_at, updated_at)
		VALUES ($1, 'Suspended GPUs', 'cn-gd', 'suspended', 50.00, 90.00, now(), now())`, "u_c3_"+suffix)
	// The wallet's signed ACTIVE flow contract for the model, with a usage
	// price pin (the seed catalog's cn-gd DSV41F price: 8.00 CNY / 1M out).
	ctID := "ct_c1_" + suffix
	body := fmt.Sprintf(`{"contract_id": %q, "workload": {"model": "DeepSeek-V4.1-Flash", "recipe_id": "rc-12"},
		"pricing": {"usage": {"enabled": true, "price_ref": "usage-cn-gd-dsv41f-2026-12"}}}`, ctID)
	mustExec(t, pool, `INSERT INTO contracts (id, kind, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig)
		VALUES ($1, 'flow', $2, $3, 'cn-gd', $4::text::jsonb, sha256(convert_to($4::text, 'UTF8')), '\xaa', '\xbb')`,
		ctID, w1, ag1, body)
	// Model-scoped month figures: one usage charge + one usage batch.
	inWindow := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	mustExec(t, pool, `INSERT INTO charges (id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'usage', 10.00, 'CNY', $3, $3::timestamptz + interval '1 hour', 50)`,
		"ch_c1_"+suffix, ctID, inWindow)
	mustExec(t, pool, `INSERT INTO usage_batches (node_id, batch_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at)
		VALUES ('nd_c1_' || $1::text, 'b_c1', $2, 1000, 2000, 0, $3, $3::timestamptz + interval '1 minute', now())`,
		suffix, ctID, inWindow)
	// C-7 market data: a FRESH DSV41F entry (as-of 2026-12-08 — 10 days
	// before the pinned clock) and a STALE Qwen3-32B entry (as-of
	// 2026-08-01 — 139 days before it, beyond the 90-day bound). Explicit
	// as-of literals: the service clock is pinned, so now() would drift.
	mustExec(t, pool, `INSERT INTO market_price_refs (id, version, source, as_of, region_id, model, price_in_1k, price_out_1k, imported_at)
		VALUES ('mpr_c1', 1, 'official-api-prices-2026-12', '2026-12-08T00:00:00Z', 'cn-gd', 'DeepSeek-V4.1-Flash', 0.28, 0.42, now()),
		       ('mpr_c2', 5, 'official-api-prices-2026-03', '2026-08-01T00:00:00Z', 'cn-gd', 'Qwen3-32B', 0.30, 0.40, now())`)

	clock := now
	svc, err := NewService(pool, pricing.DefaultCatalog(), Config{Now: func() time.Time { return clock }, MarketDataMaxAgeDays: 90})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. The full comparison: wallet figures (C-3 exact) + effective price
	// (the router's TOU-adjusted price: 8.00 x peak 1.00 / 1000 = 0.008) +
	// the cited fresh baseline (savings 0.008 - 0.42 = -0.412, honest
	// negative) + the offerings with the untrusted lessor name.
	rep, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeComparison, Model: "DeepSeek-V4.1-Flash"})
	if err != nil {
		t.Fatalf("Generate comparison: %v", err)
	}
	if rep.Region != "cn-gd" || rep.Currency != "CNY" {
		t.Fatalf("meta = %+v", rep)
	}
	assertMoney(t, rep.Data, "wallet/cost_per_1k_tokens", "5.00", "CNY") // 10.00 / (2000/1000)
	assertMoney(t, rep.Data, "wallet/effective_per_1k_out", "0.008", "CNY")
	assertInt(t, rep.Data, "wallet/tokens_out", 2000)
	if v, _ := lookup(rep.Data, "baseline"); v == nil {
		t.Fatal("the fresh baseline must be present")
	}
	assertInt(t, rep.Data, "baseline/version", 1)
	assertMoney(t, rep.Data, "baseline/per_1k_out", "0.42", "CNY")
	assertMoney(t, rep.Data, "baseline/savings_per_1k_out", "-0.412", "CNY")
	if v := asMap(rep.Data["baseline"])["source"]; asMap(v)["untrusted"] != true {
		t.Errorf("baseline source = %#v, want untrusted: true", v)
	}
	kinds := map[string]bool{}
	depIDs := map[string]bool{}
	var lessorSeen bool
	for _, raw := range asSlice(rep.Data["offerings"]) {
		o := asMap(raw)
		kinds[o["kind"].(string)] = true
		if o["kind"] == "pool_deployment" {
			depIDs[o["deployment_id"].(string)] = true
		}
		if l := asMap(o["lessor"]); len(l) > 0 {
			lessorSeen = true
			name := asMap(l["display_name"])
			if name["text"] != "Acme GPUs" || name["untrusted"] != true {
				t.Errorf("offering lessor = %#v, want the untrusted-marked name", l)
			}
			if l["reputation_score"] != "87.50" || l["uptime_pct"] != "99.10" {
				t.Errorf("offering lessor terms = %#v, want 87.50 / 99.10", l)
			}
		}
	}
	for _, want := range []string{"usage", "plan", "node_class", "pool_deployment"} {
		if !kinds[want] {
			t.Errorf("offerings missing kind %q: %v", want, kinds)
		}
	}
	if !lessorSeen {
		t.Error("the owned pool deployment is missing its lessor line")
	}
	// B4-05: exactly the two ELIGIBLE pool deployments are listed — the
	// future-dated-retirement platform node and the suspended-lessor owned
	// node are admitted by no router path, so their deployments never
	// appear (the offerings must never list a deployment the router would
	// reject).
	if len(depIDs) != 2 || !depIDs["pd_c1_"+suffix] || !depIDs["pd_c2_"+suffix] {
		t.Errorf("pool deployment offerings = %v, want exactly [pd_c1 pd_c2] (retiring + suspended-lessor excluded)", depIDs)
	}
	// Every figure carries a source_ref.
	for _, path := range []string{"wallet/cost_per_1k_tokens", "wallet/effective_per_1k_out", "baseline/per_1k_out", "baseline/savings_per_1k_out"} {
		if rep.SourceRefs[path] == "" {
			t.Errorf("source_refs missing %q", path)
		}
	}
	if md, err := RenderMarkdown(rep); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	} else if !strings.Contains(string(md), "Acme GPUs (untrusted)") {
		t.Errorf("markdown missing the untrusted lessor label:\n%s", md)
	}

	// 2. The STALE newest entry omits the baseline and cites it (never
	// replaced by an older fresh version — there is none here, and the
	// query returns only the newest anyway).
	rep, err = svc.Generate(ctx, Query{WalletID: w1, Type: TypeComparison, Model: "Qwen3-32B"})
	if err != nil {
		t.Fatalf("Generate stale-baseline comparison: %v", err)
	}
	if v, _ := lookup(rep.Data, "baseline"); v != nil {
		t.Fatalf("stale baseline must be omitted: %#v", v)
	}
	var staleNote string
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		s := asMap(raw)
		if s["code"] == "baseline_stale" {
			staleNote = asMap(s["note"])["text"].(string)
			if asMap(s["note"])["untrusted"] != true {
				t.Errorf("stale note must be untrusted (it names the source): %#v", s["note"])
			}
		}
	}
	if !strings.Contains(staleNote, "version 5") || !strings.Contains(staleNote, "official-api-prices-2026-03") || !strings.Contains(staleNote, "139 days old") {
		t.Fatalf("stale note = %q, want the cited version/source/age", staleNote)
	}

	// 3. A model the wallet has no rows for: an EMPTY wallet section (still
	// a 200 — the offerings are public catalog data).
	rep, err = svc.Generate(ctx, Query{WalletID: w1, Type: TypeComparison, Model: "No-Such-Model"})
	if err != nil {
		t.Fatalf("Generate unknown-model comparison: %v", err)
	}
	if v, _ := lookup(rep.Data, "wallet/cost_per_1k_tokens"); v != nil {
		t.Fatalf("unknown model wallet section = %#v, want null", v)
	}
	if v, _ := lookup(rep.Data, "baseline"); v != nil {
		t.Fatalf("unknown model baseline = %#v, want omitted", v)
	}
	if !suggestionCodePresent(rep, "no_wallet_data") {
		t.Errorf("suggestions = %v, want no_wallet_data", suggestionCodes(rep))
	}

	// 4. Hard rule 10: an explicit region that is not the wallet's region
	// is a generic region mismatch (no cross-region figure, no oracle).
	if _, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeComparison, Region: "us-east", Model: "Qwen3-32B"}); !errors.Is(err, ErrRegionMismatch) {
		t.Fatalf("cross-region comparison err = %v, want ErrRegionMismatch", err)
	}
	// The same model in the wallet's own region (omitted) is fine.
	if _, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeComparison, Region: "cn-gd", Model: "Qwen3-32B"}); err != nil {
		t.Fatalf("same-region comparison err = %v, want nil", err)
	}

	// 5. The model is required (400-class input error, pre-DB).
	if _, err := svc.Generate(ctx, Query{WalletID: w1, Type: TypeComparison}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing model err = %v, want ErrInvalidInput", err)
	}

	// 6. Wallet isolation: the second wallet sees none of w1's figures.
	rep, err = svc.Generate(ctx, Query{WalletID: w2, Type: TypeComparison, Model: "DeepSeek-V4.1-Flash"})
	if err != nil {
		t.Fatalf("Generate other-wallet comparison: %v", err)
	}
	if v, _ := lookup(rep.Data, "wallet/cost_per_1k_tokens"); v != nil {
		t.Fatalf("other wallet cost = %#v, want null (isolation)", v)
	}
	assertInt(t, rep.Data, "wallet/tokens_out", 0)
}

func suggestionCodePresent(rep Report, code string) bool {
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		if s := asMap(raw); s["code"] == code {
			return true
		}
	}
	return false
}

func suggestionCodes(rep Report) []string {
	var out []string
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		out = append(out, asMap(raw)["code"].(string))
	}
	return out
}
