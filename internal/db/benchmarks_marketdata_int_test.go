package db

// B4-05 CI-gated integration tests (no Docker locally — CI gate, see the
// PROGRESS B4-05 verification bullet) for the C-6/C-7 store adapters over
// real Postgres: the benchmark submission lifecycle (the guarded one-way
// status transitions with exactly ONE winner under concurrency, the
// benchmark.submitted / benchmark.recorded events + audit rows in the SAME
// transaction as the rows they describe, the recipes registry upsert from
// the catalog, and the exact-decimal record round-trip — no float) and the
// market-data import (version = MAX+1 per (region, model) pair, the
// market_data.updated event + audit row in the import transaction, the
// per-region catalog read with exact decimal strings, and the
// UNIQUE(version, region_id, model) fail-closed backstop for a concurrent
// import that lost the worker's worker:marketdata.import advisory lock).

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/marketdata"
)

// seedBenchMarketFixture seeds the rows the C-6/C-7 adapters read (region,
// user, wallet, agent, a platform node and an owner node) and returns their
// ids (all suffixed — a shared TEST_DATABASE_URL run never collides).
func seedBenchMarketFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time) (user, wallet, agent, platformNode, ownedNode, recipeID string) {
	t.Helper()
	user, wallet, agent = "u_"+suffix, "w_"+suffix, "ag_"+suffix
	platformNode, ownedNode, recipeID = "nd_plat_"+suffix, "nd_own_"+suffix, "rc-it-"+suffix
	exec := func(sqlText string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sqlText, args...); err != nil {
			t.Fatalf("exec %q: %v", sqlText, err)
		}
	}
	exec(`INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT (id) DO NOTHING`)
	exec(`INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT (id) DO NOTHING`)
	exec(`INSERT INTO users (id, created_at) VALUES ($1, $2)`, user, now)
	exec(`INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, wallet, user)
	exec(`INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'bench it', '\x01', $3, 'active', $4)`, agent, wallet, "fp_"+suffix, now)
	exec(`INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'l40s-48g', 'same_city', 'platform', $2, 'available', NULL)`, platformNode, "fp_plat_"+suffix)
	exec(`INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'l40s-48g', 'same_city', 'community', $2, 'available', $3)`, ownedNode, "fp_own_"+suffix, user)
	return user, wallet, agent, platformNode, ownedNode, recipeID
}

// TestInt_BenchmarkStoreLifecycle pins the C-6 store adapter end to end
// (CI-gated — the B4-04 service-level fakes cover the logic, this covers
// the real SQL): consent reads, the one-transaction submission (row +
// recipes upsert + event + audit), the guarded one-way transitions (one
// winner, terminal states never re-open), the one-transaction immutable
// record, and the exact-decimal round-trip.
func TestInt_BenchmarkStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := fmt.Sprintf("bm_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	_, wallet, agent, platformNode, ownedNode, recipeID := seedBenchMarketFixture(t, ctx, pool, suffix, now)
	store := NewStore(pool)

	// Consent reads: the no-oracle sentinels over the real SQL.
	if _, err := store.GetBenchmarkNode(ctx, "nd_missing_"+suffix); !errors.Is(err, benchmarks.ErrNodeNotFound) {
		t.Fatalf("GetBenchmarkNode(unknown) = %v, want ErrNodeNotFound", err)
	}
	node, err := store.GetBenchmarkNode(ctx, platformNode)
	if err != nil || node.OwnerID != "" || node.RegionID != "cn-gd" || node.NodeClass != "l40s-48g" {
		t.Fatalf("platform node = %+v err=%v, want the ownerless cn-gd l40s-48g row", node, err)
	}
	own, err := store.GetBenchmarkNode(ctx, ownedNode)
	if err != nil || own.OwnerID == "" {
		t.Fatalf("owned node = %+v err=%v, want the owner cited", own, err)
	}
	if region, err := store.GetWalletRegion(ctx, wallet); err != nil || region != "cn-gd" {
		t.Fatalf("GetWalletRegion = %q err=%v, want cn-gd", region, err)
	}
	if owner, err := store.GetWalletOwner(ctx, wallet); err != nil || owner == "" {
		t.Fatalf("GetWalletOwner = %q err=%v, want the user id", owner, err)
	}
	if _, err := store.GetWalletRegion(ctx, "w_missing_"+suffix); !errors.Is(err, benchmarks.ErrWalletNotFound) {
		t.Fatalf("GetWalletRegion(missing) = %v, want ErrWalletNotFound", err)
	}

	recipe := benchmarks.Recipe{
		RecipeID: recipeID, Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
		EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
		CtxIn: 32768, MemRequiredGB: decimal.NewFromInt(40),
	}

	// Submission (platform node): ONE transaction = the row + the recipes
	// registry upsert (the FK) + the benchmark.submitted event + the audit.
	subID := "bsm_" + suffix
	sub, err := store.SubmitBenchmark(ctx, benchmarks.SubmitParams{
		SubmissionID: subID, AgentID: agent, WalletID: wallet, OwnerID: "",
		NodeID: platformNode, NodeClass: "l40s-48g", RecipeID: recipeID,
		Method: "vllm-bench-serving", CtxIn: 32768,
		DecodeTokS: decimal.RequireFromString("64.5"), TtftMs: decimal.RequireFromString("690"),
		Source: benchmarks.SourcePlatform, RecipeCatalog: recipe, Now: now,
	})
	if err != nil || sub.Status != benchmarks.StatusSubmitted {
		t.Fatalf("SubmitBenchmark = %+v err=%v, want the submitted row", sub, err)
	}
	var (
		status, decode, ttft    string
		recipeEngine, recipeVer string
	)
	if err := pool.QueryRow(ctx,
		`SELECT status, decode_tok_s::text, ttft_ms::text FROM benchmark_submissions WHERE id = $1`, subID,
	).Scan(&status, &decode, &ttft); err != nil {
		t.Fatalf("read submission: %v", err)
	}
	if status != "submitted" || decode != "64.5" || ttft != "690" {
		t.Fatalf("submission row = %q %s %s, want submitted 64.5 690 (exact decimals)", status, decode, ttft)
	}
	if err := pool.QueryRow(ctx,
		`SELECT engine_image, engine_version FROM recipes WHERE id = $1`, recipeID,
	).Scan(&recipeEngine, &recipeVer); err != nil {
		t.Fatalf("recipes registry upsert: %v", err)
	}
	if recipeEngine != "vllm/vllm-openai" || recipeVer != "0.11.0" {
		t.Fatalf("recipes upsert = %q %q, want the catalog engine pin", recipeEngine, recipeVer)
	}
	countRows := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countRows(`SELECT COUNT(*) FROM events WHERE type = 'benchmark.submitted' AND wallet_id = $1`, wallet); n != 1 {
		t.Fatalf("benchmark.submitted events for the wallet = %d, want 1 (in the submission transaction)", n)
	}
	if n := countRows(`SELECT COUNT(*) FROM audit_log WHERE action = 'benchmark.submitted' AND agent_id = $1`, agent); n != 1 {
		t.Fatalf("benchmark.submitted audit rows = %d, want 1 (in the submission transaction)", n)
	}

	// Guarded transition: submitted -> validated, exactly once (a stale
	// rerun matches 0 rows).
	if err := store.MarkValidated(ctx, subID, now); err != nil {
		t.Fatalf("MarkValidated: %v", err)
	}
	if err := store.MarkValidated(ctx, subID, now); !errors.Is(err, benchmarks.ErrSubmissionNotPending) {
		t.Fatalf("second MarkValidated = %v, want ErrSubmissionNotPending (one winner)", err)
	}

	// The immutable record: ONE transaction = the benchmarks row + the
	// guarded -> recorded transition + the benchmark.recorded event + audit.
	recID := "bm-it-" + suffix
	rec, err := store.RecordBenchmark(ctx, benchmarks.RecordParams{
		SubmissionID: subID, AgentID: agent, OwnerID: "", WalletID: wallet,
		Record: benchmarks.Record{
			ID: recID, NodeClass: "l40s-48g", RecipeID: recipeID,
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			Method: "vllm-bench-serving", CtxIn: 32768,
			DecodeTokS: decimal.RequireFromString("64.5"), TtftMs: decimal.RequireFromString("690"),
			MeasuredAt: now, NodeID: platformNode, Source: benchmarks.SourcePlatform,
		},
		Now: now,
	})
	if err != nil || rec.ID != recID {
		t.Fatalf("RecordBenchmark = %+v err=%v", rec, err)
	}
	if err := pool.QueryRow(ctx,
		`SELECT status FROM benchmark_submissions WHERE id = $1`, subID,
	).Scan(&status); err != nil {
		t.Fatalf("read submission after record: %v", err)
	}
	if status != "recorded" {
		t.Fatalf("submission status = %q, want recorded (the guarded transition)", status)
	}
	if n := countRows(`SELECT COUNT(*) FROM events WHERE type = 'benchmark.recorded' AND wallet_id = $1`, wallet); n != 1 {
		t.Fatalf("benchmark.recorded events = %d, want 1 (in the record transaction)", n)
	}
	if n := countRows(`SELECT COUNT(*) FROM audit_log WHERE action = 'benchmark.recorded' AND agent_id = $1`, agent); n != 1 {
		t.Fatalf("benchmark.recorded audit rows = %d, want 1 (in the record transaction)", n)
	}
	// Terminal state: the submission never re-opens.
	if err := store.MarkValidated(ctx, subID, now); !errors.Is(err, benchmarks.ErrSubmissionNotPending) {
		t.Fatalf("MarkValidated after recorded = %v, want ErrSubmissionNotPending", err)
	}
	if err := store.MarkRejected(ctx, subID, benchmarks.RejectRunnerFailed, now); !errors.Is(err, benchmarks.ErrSubmissionNotPending) {
		t.Fatalf("MarkRejected after recorded = %v, want ErrSubmissionNotPending", err)
	}

	// The exact-decimal round-trip over the real numeric columns.
	records, err := store.ListBenchmarkRecords(ctx)
	if err != nil {
		t.Fatalf("ListBenchmarkRecords: %v", err)
	}
	var ours *benchmarks.Record
	for i := range records {
		if records[i].ID == recID {
			ours = &records[i]
		}
	}
	if ours == nil {
		t.Fatalf("record %s absent from ListBenchmarkRecords (%d rows)", recID, len(records))
	}
	if ours.DecodeTokS.String() != "64.5" || ours.TtftMs.String() != "690" ||
		ours.Source != benchmarks.SourcePlatform || ours.NodeID != platformNode ||
		ours.EngineImage != "vllm/vllm-openai" || !ours.MeasuredAt.Equal(now) {
		t.Fatalf("record round-trip = %+v, want the exact decimals + citations", *ours)
	}

	// Rejection path: a fresh submission rejects with the allow-listed
	// reason (the column holds the normalised value, never free text) and
	// no record is written.
	recordCount := len(records)
	rejID := "bsm_rej_" + suffix
	if _, err := store.SubmitBenchmark(ctx, benchmarks.SubmitParams{
		SubmissionID: rejID, AgentID: agent, WalletID: wallet,
		NodeID: ownedNode, NodeClass: "l40s-48g", RecipeID: recipeID,
		Method: "vllm-bench-serving", CtxIn: 32768,
		DecodeTokS: decimal.RequireFromString("1"), TtftMs: decimal.RequireFromString("1"),
		Source: benchmarks.SourceOwner, OwnerID: "u_" + suffix, RecipeCatalog: recipe, Now: now,
	}); err != nil {
		t.Fatalf("SubmitBenchmark (reject path): %v", err)
	}
	if err := store.MarkRejected(ctx, rejID, "free text must never reach the column", now); err != nil {
		t.Fatalf("MarkRejected: %v", err)
	}
	var reason string
	if err := pool.QueryRow(ctx,
		`SELECT COALESCE(reject_reason, '') FROM benchmark_submissions WHERE id = $1`, rejID,
	).Scan(&reason); err != nil {
		t.Fatalf("read reject reason: %v", err)
	}
	if reason != string(benchmarks.RejectRunnerFailed) {
		t.Fatalf("reject_reason = %q, want the normalised %q (no free text, hard rule 7)", reason, benchmarks.RejectRunnerFailed)
	}
	records, err = store.ListBenchmarkRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != recordCount {
		t.Fatalf("records grew from %d to %d after a rejection — a rejected submission wrote a record", recordCount, len(records))
	}
}

// TestInt_BenchmarkSubmissionConcurrentTransitionsOneWinner pins the
// guarded transition under real concurrency: N goroutines race
// submitted -> validated and exactly ONE wins (the SQL guard, not the Go
// code, is the arbiter).
func TestInt_BenchmarkSubmissionConcurrentTransitionsOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := fmt.Sprintf("bmc_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	_, wallet, agent, platformNode, _, recipeID := seedBenchMarketFixture(t, ctx, pool, suffix, now)
	store := NewStore(pool)

	subID := "bsm_" + suffix
	recipe := benchmarks.Recipe{
		RecipeID: recipeID, Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
		EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
		CtxIn: 32768, MemRequiredGB: decimal.NewFromInt(40),
	}
	if _, err := store.SubmitBenchmark(ctx, benchmarks.SubmitParams{
		SubmissionID: subID, AgentID: agent, WalletID: wallet,
		NodeID: platformNode, NodeClass: "l40s-48g", RecipeID: recipeID,
		Method: "vllm-bench-serving", CtxIn: 32768,
		DecodeTokS: decimal.RequireFromString("1"), TtftMs: decimal.RequireFromString("1"),
		Source: benchmarks.SourcePlatform, RecipeCatalog: recipe, Now: now,
	}); err != nil {
		t.Fatalf("SubmitBenchmark: %v", err)
	}

	const racers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners int
	)
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.MarkValidated(ctx, subID, now); err == nil {
				mu.Lock()
				winners++
				mu.Unlock()
			} else if !errors.Is(err, benchmarks.ErrSubmissionNotPending) {
				t.Errorf("MarkValidated racer = %v, want nil or ErrSubmissionNotPending", err)
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("concurrent MarkValidated winners = %d, want exactly 1 (the SQL guard)", winners)
	}
	var status string
	if err := pool.QueryRow(ctx,
		`SELECT status FROM benchmark_submissions WHERE id = $1`, subID,
	).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "validated" {
		t.Fatalf("submission status = %q, want validated", status)
	}
}

// TestInt_MarketDataImportVersioning pins the C-7 store adapter (CI-gated):
// version = MAX+1 per (region, model) pair, the market_data.updated event +
// the audit row in the import transaction, the per-region catalog read with
// exact decimal strings (region isolation), and the
// UNIQUE(version, region_id, model) fail-closed backstop when a concurrent
// import lost the worker's advisory lock (exactly one writer, one row).
func TestInt_MarketDataImportVersioning(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := fmt.Sprintf("md_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	asOf := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	model1, model2 := "mdl1_"+suffix, "mdl2_"+suffix
	exec := func(sqlText string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sqlText, args...); err != nil {
			t.Fatalf("exec %q: %v", sqlText, err)
		}
	}
	exec(`INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT (id) DO NOTHING`)
	exec(`INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT (id) DO NOTHING`)
	store := NewStore(pool)

	imports := func(prices map[string]decimal.Decimal) marketdata.ImportResult {
		t.Helper()
		res, err := store.ImportMarketPriceVersion(ctx, marketdata.ImportParams{
			SourceLabel: "official-api-prices-2026-12", SourceName: "seed-fixture",
			AsOf: asOf, ImportedAt: now,
			Entries: []marketdata.Entry{
				{RegionID: "cn-gd", Model: model1, PriceIn1K: prices[model1], PriceOut1K: prices[model1+"o"]},
				{RegionID: "cn-gd", Model: model2, PriceIn1K: prices[model2], PriceOut1K: prices[model2+"o"]},
				{RegionID: "us-east", Model: model1, PriceIn1K: prices["us"], PriceOut1K: prices["uso"]},
			},
		})
		if err != nil {
			t.Fatalf("ImportMarketPriceVersion: %v", err)
		}
		return res
	}
	zero := decimal.RequireFromString("0")

	// Import 1: version 1 for every pair.
	res := imports(map[string]decimal.Decimal{
		model1: decimal.RequireFromString("0.000500"), model1 + "o": decimal.RequireFromString("0.001500"),
		model2: zero, model2 + "o": decimal.RequireFromString("0.002"),
		"us": decimal.RequireFromString("0.000900"), "uso": decimal.RequireFromString("0.002700"),
	})
	if res.Imported != 3 || res.Versions["cn-gd/"+model1] != 1 || res.Versions["cn-gd/"+model2] != 1 || res.Versions["us-east/"+model1] != 1 {
		t.Fatalf("import 1 = %+v, want version 1 for the three pairs", res)
	}

	// Import 2: the SAME pairs write version 2 (per-pair, MAX+1); existing
	// versions are never touched.
	res = imports(map[string]decimal.Decimal{
		model1: decimal.RequireFromString("0.000600"), model1 + "o": decimal.RequireFromString("0.001800"),
		model2: zero, model2 + "o": decimal.RequireFromString("0.002200"),
		"us": decimal.RequireFromString("0.000950"), "uso": decimal.RequireFromString("0.002800"),
	})
	if res.Imported != 3 || res.Versions["cn-gd/"+model1] != 2 || res.Versions["cn-gd/"+model2] != 2 || res.Versions["us-east/"+model1] != 2 {
		t.Fatalf("import 2 = %+v, want version 2 for the three pairs", res)
	}
	var total int
	if err := pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM market_price_refs WHERE region_id IN ('cn-gd','us-east') AND model IN ($1, $2)`, model1, model2,
	).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 6 {
		t.Fatalf("market_price_refs rows = %d, want 6 (two versions per pair — no mutation)", total)
	}
	// ONE event + ONE audit row PER IMPORT (in the import transaction).
	countEvents := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM events WHERE type = 'market_data.updated'
				AND wallet_id = '' AND payload::text LIKE $1`, "%"+model1+"%",
		).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countEvents(); n != 2 {
		t.Fatalf("market_data.updated events = %d, want 2 (one per import)", n)
	}
	var auditN int
	if err := pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM audit_log WHERE action = 'marketdata.import' AND result LIKE $1`, "imported:3%",
	).Scan(&auditN); err != nil {
		t.Fatal(err)
	}
	if auditN != 2 {
		t.Fatalf("marketdata.import audit rows = %d, want 2", auditN)
	}

	// The catalog read: the NEWEST version PER MODEL, region-isolated,
	// exact decimal strings.
	refs, err := store.ListLatestForRegion(ctx, "cn-gd")
	if err != nil || len(refs) != 2 {
		t.Fatalf("ListLatestForRegion(cn-gd) = %+v err=%v, want the two models", refs, err)
	}
	byModel := map[string]marketdata.PriceRef{}
	for _, r := range refs {
		byModel[r.Model] = r
	}
	m1 := byModel[model1]
	m2 := byModel[model2]
	if m1.Version != 2 || m1.PriceIn1K != "0.000600" || m1.PriceOut1K != "0.001800" ||
		m1.Source != "official-api-prices-2026-12" || !m1.AsOf.Equal(asOf) {
		t.Fatalf("cn-gd %s = %+v, want version 2 with the exact decimals + citation", model1, m1)
	}
	if m2.Version != 2 || m2.PriceIn1K != "0.000000" || m2.PriceOut1K != "0.002200" {
		t.Fatalf("cn-gd %s = %+v, want version 2 (the legal zero price, exact string)", model2, m2)
	}
	refs, err = store.ListLatestForRegion(ctx, "us-east")
	if err != nil || len(refs) != 1 || refs[0].PriceIn1K != "0.000950" {
		t.Fatalf("ListLatestForRegion(us-east) = %+v err=%v, want the isolated us-east pair only", refs, err)
	}

	// Fail-closed backstop: two CONCURRENT imports of the same pair with no
	// advisory lock (a lost worker:marketdata.import lock) read the same
	// MAX(version) and both try version 3 — the UNIQUE constraint lets
	// exactly ONE commit; the other rolls back WHOLE (row + event + audit).
	pair := "mdl_race_" + suffix
	importPair := func(price decimal.Decimal) error {
		_, err := store.ImportMarketPriceVersion(ctx, marketdata.ImportParams{
			SourceLabel: "official-api-prices-2026-12", SourceName: "seed-fixture",
			AsOf: asOf, ImportedAt: now,
			Entries: []marketdata.Entry{{RegionID: "cn-gd", Model: pair, PriceIn1K: price, PriceOut1K: zero}},
		})
		return err
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		ok, fail int
	)
	// Hold a lock that lets both imports read MAX(version) but blocks their
	// inserts, so the two really overlap instead of running back to back.
	gate, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin gate tx: %v", err)
	}
	defer func() { _ = gate.Rollback(ctx) }()
	if _, err := gate.Exec(ctx, `LOCK TABLE market_price_refs IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock market_price_refs: %v", err)
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := importPair(decimal.RequireFromString("0.001").Add(decimal.NewFromInt(int64(i))))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
			} else {
				fail++
			}
		}(i)
	}
	waiting := 0
	for deadline := time.Now().Add(15 * time.Second); waiting != 2 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks
			WHERE relation = 'market_price_refs'::regclass AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatalf("query waiting imports: %v", err)
		}
	}
	if err := gate.Rollback(ctx); err != nil {
		t.Fatalf("release gate: %v", err)
	}
	wg.Wait()
	if waiting != 2 {
		t.Fatalf("imports waiting on the gate = %d, want 2", waiting)
	}
	if ok != 1 || fail != 1 {
		t.Fatalf("concurrent imports ok=%d fail=%d, want exactly one winner (the UNIQUE constraint)", ok, fail)
	}
	var raceRows int
	if err := pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM market_price_refs WHERE region_id = 'cn-gd' AND model = $1`, pair,
	).Scan(&raceRows); err != nil {
		t.Fatal(err)
	}
	if raceRows != 1 {
		t.Fatalf("racing pair rows = %d, want exactly 1 (the loser rolled back)", raceRows)
	}
	var raceEvents int
	if err := pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM events WHERE type = 'market_data.updated' AND payload::text LIKE $1`, "%"+pair+"%",
	).Scan(&raceEvents); err != nil {
		t.Fatal(err)
	}
	if raceEvents != 1 {
		t.Fatalf("racing-pair events = %d, want 1 (the loser's event rolled back with it)", raceEvents)
	}
}
