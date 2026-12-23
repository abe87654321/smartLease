package sla

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

type fakeProber struct {
	mu       sync.Mutex
	outcomes []ProbeOutcome
	targets  []ProbeTarget
}

func (f *fakeProber) Probe(_ context.Context, target ProbeTarget) ProbeOutcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.targets = append(f.targets, target)
	if len(f.outcomes) == 0 {
		return ProbeOutcome{Up: true}
	}
	out := f.outcomes[0]
	if len(f.outcomes) > 1 {
		f.outcomes = f.outcomes[1:]
	}
	return out
}

type funcProber func(context.Context, ProbeTarget) ProbeOutcome

func (f funcProber) Probe(ctx context.Context, target ProbeTarget) ProbeOutcome {
	return f(ctx, target)
}

func testContract(t *testing.T, walletID, agentID, contractID string, start time.Time) ([]byte, []byte) {
	t.Helper()
	reg := region.Region{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN", Enabled: true}
	c, err := contract.Build(contract.BuildInput{
		ContractID:    contractID,
		Region:        reg,
		WalletID:      walletID,
		AgentID:       agentID,
		AgentKeyFP:    "ed25519:0123456789abcdef",
		NodeClass:     "dgx-spark-128g",
		NodeTrust:     nodes.TrustPlatform,
		LocationClass: nodes.LocationSameCity,
		Network:       contract.Network{Mode: "frp", TunnelRegion: "cn-gd", TLS: "passthrough_sni"},
		PolicyRef:     "pol_test",
		PolicyVersion: 1,
		PolicyHash:    "sha256:" + strings.Repeat("ab", 32),
		ApprovedAt:    start,
		Workload: contract.Workload{
			Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm", RecipeID: "rc-12",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 300000, CtxOut: 32768, BenchmarkID: "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: contract.TermInput{
			Start: start, PeriodDays: 1,
			Renewal: contract.RenewalInput{
				Mode: "auto", RenewPeriodDays: 1,
				MaxCostPerRenewal:       money.MustParse("80.00", "CNY"),
				NoticeHoursBeforeExpiry: 24,
			},
		},
		Pricing: contract.PricingInput{
			RatePerDayList:             money.MustParse("69.00", "CNY"),
			TOUEnabled:                 true,
			TOUScheduleRef:             "tou-cn-gd-2026",
			UsageEnabled:               true,
			UsagePriceRef:              "usage-cn-gd-dsv41f-2026-12",
			PrepayHold:                 money.MustParse("69.00", "CNY"),
			MinBillableHours:           1,
			RetentionRatePerDay:        money.MustParse("13.80", "CNY"),
			RetentionReleaseAfterHours: 48,
		},
	})
	if err != nil {
		t.Fatalf("contract.Build: %v", err)
	}
	c.Signatures = nil
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	return body, hash[:]
}

// Local unit check that the integration fixture contract is valid.
func TestSLATestContractFixtureBuilds(t *testing.T) {
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	body, sum := testContract(t, "w_fixture", "ag_fixture", "ct_fixture", start)
	if len(body) == 0 || len(sum) != 32 {
		t.Fatalf("contract body=%d hash=%d", len(body), len(sum))
	}
}

func openSLATestPool(t *testing.T) *pgxpool.Pool {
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

type slaSeed struct {
	leaseID    string
	walletID   string
	agentID    string
	userID     string
	contractID string
	holdID     string
}

func seedSLALease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, balance string, periodStart, periodEnd time.Time, holdStatus, rental string) slaSeed {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	seed := slaSeed{
		leaseID:    "ls_" + suffix,
		walletID:   "w_" + suffix,
		agentID:    "ag_" + suffix,
		userID:     "u_" + suffix,
		contractID: "ct_" + suffix,
		holdID:     "h_" + suffix,
	}
	stmts := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, created_at) VALUES ($1, $2)`, []any{seed.userID, periodStart}},
		{`INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
			VALUES ($1, $2, 'cn-gd', 'CNY', $3::numeric, 0)`, []any{seed.walletID, seed.userID, balance}},
		{`INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
			VALUES ($1, $2, 'sla test', '\x01', 'ed25519:0123456789abcdef', 'active', $3)`, []any{seed.agentID, seed.walletID, periodStart}},
		{`INSERT INTO leases (id, wallet_id, agent_id, region_id, contract_id, state, sla_status,
			period_start, period_end, created_at, period_days)
			VALUES ($1, $2, $3, 'cn-gd', $4, 'active', 'ok', $5, $6, $5, 1)`,
			[]any{seed.leaseID, seed.walletID, seed.agentID, seed.contractID, periodStart, periodEnd}},
		{`INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status, period_days)
			VALUES ($1, $2, $3, 69.00, 'CNY', $4, $5, $6, 1)`,
			[]any{seed.holdID, seed.leaseID, seed.walletID, periodStart, periodEnd, holdStatus}},
	}
	for _, st := range stmts {
		if _, err := pool.Exec(ctx, st.sql, st.args...); err != nil {
			t.Fatalf("seed %q: %v", st.sql, err)
		}
	}
	body, hash := testContract(t, seed.walletID, seed.agentID, seed.contractID, periodStart)
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`,
		seed.contractID, seed.leaseID, seed.walletID, seed.agentID, string(body), hash); err != nil {
		t.Fatalf("seed contract: %v", err)
	}
	if rental != "" {
		if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, 'rental_hour', $3::numeric, 'CNY', $4, $5, 1)`,
			"ch_rent_"+suffix, seed.leaseID, rental, periodStart.Add(time.Hour), periodStart.Add(2*time.Hour)); err != nil {
			t.Fatalf("seed rental charge: %v", err)
		}
	}
	return seed
}

func insertSamples(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, source string, at time.Time, count int, up bool) {
	t.Helper()
	for i := 0; i < count; i++ {
		var rtt any
		if up {
			rtt = "10"
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
			VALUES ($1, $2, $3, $4, $5::numeric)`, leaseID, at.Add(time.Duration(i)*time.Microsecond), source, up, rtt); err != nil {
			t.Fatalf("insert sample: %v", err)
		}
	}
}

// TestInt_SLACreditBaseIsChargedRentalOnlyForDownHours covers C-5 / no double
// compensation: a platform-down hour is not billed, so the period's SLA
// credit applies to the smaller charged-rental base (rental_charged *
// credit_tier), never to the list rate of the skipped hour.
func TestInt_SLACreditBaseIsChargedRentalOnlyForDownHours(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	// Local 16:00/17:00 (peak, multiplier 1.00) -> 69/24 = 2.875 -> 2.88 CNY
	// per hour; two list hours = 5.76, charged base = 2.88 after the skip.
	periodStart := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	periodEnd := periodStart.Add(2 * time.Hour)
	seed := seedSLALease(t, ctx, pool, suffix, "0", periodStart, periodEnd, "open", "")
	// The real billing path captures from the wallet's held amount, so fund
	// the prepay hold exactly like Reserve would.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET held = 69 WHERE id = $1`, seed.walletID); err != nil {
		t.Fatalf("fund hold: %v", err)
	}
	// Platform up in hour 1, down in hour 2 -> uptime 1/2 = 0.5 -> 50% tier.
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(30*time.Minute), 1, true)
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(90*time.Minute), 1, false)

	// Billing first: hour 1 charged (2.88), hour 2 skipped, hold closed.
	billClock := periodEnd.Add(time.Minute)
	billSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return billClock }})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	results, err := billSvc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("billing RunHourly: %v", err)
	}
	var bill billing.Settlement
	for _, r := range results {
		if r.LeaseID == seed.leaseID {
			bill = r
		}
	}
	if bill.ChargedHours != 1 || bill.SkippedDownHours != 1 || bill.Charged.ValueString() != "2.88" ||
		!bill.PeriodClosed || bill.Released.ValueString() != "66.12" {
		t.Fatalf("billing settlement = %+v, want 1 charged / 1 skipped / 2.88 / released 66.12", bill)
	}
	// The down hour must have no rental_hour charge row.
	var downHourCharges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges
		WHERE lease_id = $1 AND kind = 'rental_hour'
		  AND window_start >= $2 AND window_start < $3`,
		seed.leaseID, periodStart.Add(time.Hour), periodEnd).Scan(&downHourCharges); err != nil || downHourCharges != 0 {
		t.Fatalf("down-hour rental charges = %d err=%v, want 0", downHourCharges, err)
	}

	// SLA settlement: 50% credit on the charged base 2.88 = 1.44, not on the
	// 5.76 list total.
	slaClock := periodEnd.Add(10 * time.Minute)
	svc, err := NewService(pool, Config{Now: func() time.Time { return slaClock }})
	if err != nil {
		t.Fatalf("sla NewService: %v", err)
	}
	settlements, err := svc.RunSettlement(ctx)
	if err != nil {
		t.Fatalf("RunSettlement: %v", err)
	}
	if len(settlements) != 1 || settlements[0].LeaseID != seed.leaseID {
		t.Fatalf("settlements = %+v, want lease %s only", settlements, seed.leaseID)
	}
	r := settlements[0]
	if !r.CreditPercent.Equal(d("0.50")) || r.RentalAmount.ValueString() != "2.88" ||
		r.CreditAmount.ValueString() != "1.44" || !r.CreditApplied {
		t.Fatalf("settlement = %+v, want 50%% credit on charged base 2.88 = 1.44", r)
	}
	wantCredit, err := CreditAmount(r.RentalAmount, r.CreditPercent)
	if err != nil {
		t.Fatal(err)
	}
	if cmp, err := r.CreditAmount.Cmp(wantCredit); err != nil || cmp != 0 {
		t.Fatalf("credit = %s, want rental_charged * tier = %s (err=%v)", r.CreditAmount.ValueString(), wantCredit.ValueString(), err)
	}
	var balance string
	// The hold was fake-funded (held=69 without a balance debit), so the
	// period close released 66.12 back to the 0-balance wallet, and the
	// credit adds 1.44 on top: 66.12 + 1.44 = 67.56.
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, seed.walletID).Scan(&balance); err != nil || balance != "67.560000" {
		t.Fatalf("wallet balance = %q err=%v, want 67.560000 (66.12 released + 1.44 credit)", balance, err)
	}
	var creditCharges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges
		WHERE lease_id = $1 AND kind = 'credit' AND amount = 1.44`, seed.leaseID).Scan(&creditCharges); err != nil || creditCharges != 1 {
		t.Fatalf("credit charges = %d err=%v, want 1", creditCharges, err)
	}
	var storedRental, storedCredit string
	if err := pool.QueryRow(ctx, `SELECT rental_amount::text, credit_amount::text
		FROM sla_period_settlements WHERE lease_id = $1`, seed.leaseID).Scan(&storedRental, &storedCredit); err != nil ||
		storedRental != "2.880000" || storedCredit != "1.440000" {
		t.Fatalf("stored settlement = %s / %s err=%v, want 2.88 / 1.44", storedRental, storedCredit, err)
	}

	// Idempotent: a second run creates no further credit.
	settlements, err = svc.RunSettlement(ctx)
	if err != nil || len(settlements) != 0 {
		t.Fatalf("second RunSettlement = %+v err=%v, want empty", settlements, err)
	}
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, seed.walletID).Scan(&balance); err != nil || balance != "67.560000" {
		t.Fatalf("wallet balance after rerun = %q err=%v, want 67.560000", balance, err)
	}
}

// TestInt_SLACreditBaseIncludesBilledDownHoursForV11Contract pins the 1.1
// twin of the 1.2 test above: a stored lease-contract/1.1 carries no signed
// downtime term, so the platform-down hour is still billed (charge-then-SLA-
// credit). The 50% credit applies to the full charged rental including the
// billed down hour — unlike the 1.2 lease in the test above, which skips the
// hour and credits the smaller base. Neither version double-compensates:
// credit is always tier × rental actually charged.
func TestInt_SLACreditBaseIncludesBilledDownHoursForV11Contract(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	// Local 16:00/17:00 (peak, multiplier 1.00) -> 69/24 = 2.875 -> 2.88 CNY
	// per hour; both hours billed = 5.76.
	periodStart := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	periodEnd := periodStart.Add(2 * time.Hour)
	seed := seedSLALease(t, ctx, pool, suffix, "0", periodStart, periodEnd, "open", "")
	// The real billing path captures from the wallet's held amount, so fund
	// the prepay hold exactly like Reserve would.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET held = 69 WHERE id = $1`, seed.walletID); err != nil {
		t.Fatalf("fund hold: %v", err)
	}
	// Downgrade the stored contract to lease-contract/1.1 (no downtime term).
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, seed.contractID).Scan(&body); err != nil {
		t.Fatalf("query contract body: %v", err)
	}
	var c contract.Contract
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatalf("decode contract: %v", err)
	}
	c.SpecVersion = contract.SpecVersionV11
	c.Pricing.Retention = nil // a v1.2 term
	c.Pricing.Billing.Downtime = ""
	c.Workload.EngineVersion = ""
	c.Workload.EngineImage = ""
	canonical, err := contract.CanonicalBody(c)
	if err != nil {
		t.Fatalf("CanonicalBody 1.1: %v", err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatalf("Hash 1.1: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $2::jsonb, body_hash = $3 WHERE id = $1`,
		seed.contractID, string(canonical), hash[:]); err != nil {
		t.Fatalf("downgrade contract: %v", err)
	}
	// Platform up in hour 1, down in hour 2 -> uptime 1/2 = 0.5 -> 50% tier.
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(30*time.Minute), 1, true)
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(90*time.Minute), 1, false)

	// Billing: 1.1 has no downtime term -> both hours bill (5.76), no skip.
	billClock := periodEnd.Add(time.Minute)
	billSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return billClock }})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	results, err := billSvc.RunHourly(ctx)
	if err != nil {
		t.Fatalf("billing RunHourly: %v", err)
	}
	var bill billing.Settlement
	for _, r := range results {
		if r.LeaseID == seed.leaseID {
			bill = r
		}
	}
	if bill.ChargedHours != 2 || bill.SkippedDownHours != 0 || bill.Charged.ValueString() != "5.76" ||
		bill.Captured.ValueString() != "5.76" || !bill.PeriodClosed || bill.Released.ValueString() != "63.24" {
		t.Fatalf("1.1 billing settlement = %+v, want 2 charged / 0 skipped / 5.76 / released 63.24", bill)
	}

	// SLA settlement: 50% of the full charged base 5.76 = 2.88 — not 1.44,
	// which would result if the down hour had been skipped as on 1.2.
	slaClock := periodEnd.Add(10 * time.Minute)
	svc, err := NewService(pool, Config{Now: func() time.Time { return slaClock }})
	if err != nil {
		t.Fatalf("sla NewService: %v", err)
	}
	settlements, err := svc.RunSettlement(ctx)
	if err != nil {
		t.Fatalf("RunSettlement: %v", err)
	}
	if len(settlements) != 1 || settlements[0].LeaseID != seed.leaseID {
		t.Fatalf("settlements = %+v, want lease %s only", settlements, seed.leaseID)
	}
	r := settlements[0]
	if !r.CreditPercent.Equal(d("0.50")) || r.RentalAmount.ValueString() != "5.76" ||
		r.CreditAmount.ValueString() != "2.88" || !r.CreditApplied {
		t.Fatalf("1.1 settlement = %+v, want 50%% credit on full charged base 5.76 = 2.88", r)
	}
	var balance, storedRental, storedCredit string
	// Fake-funded hold: 69 - 5.76 = 63.24 released at period close, then
	// the 2.88 credit: 63.24 + 2.88 = 66.12.
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, seed.walletID).Scan(&balance); err != nil || balance != "66.120000" {
		t.Fatalf("wallet balance = %q err=%v, want 66.120000 (63.24 released + 2.88 credit)", balance, err)
	}
	if err := pool.QueryRow(ctx, `SELECT rental_amount::text, credit_amount::text
		FROM sla_period_settlements WHERE lease_id = $1`, seed.leaseID).Scan(&storedRental, &storedCredit); err != nil ||
		storedRental != "5.760000" || storedCredit != "2.880000" {
		t.Fatalf("stored settlement = %s / %s err=%v, want 5.76 / 2.88", storedRental, storedCredit, err)
	}

	// Idempotent: a second run creates no further credit.
	settlements, err = svc.RunSettlement(ctx)
	if err != nil || len(settlements) != 0 {
		t.Fatalf("second RunSettlement = %+v err=%v, want empty", settlements, err)
	}
}

// TestInt_RecordClientProbeNeverCreatesPlatformSamples pins the service-level
// side of the C-5 boundary: RecordClientProbe (the only path the agent route
// POST /v1/sla/probes can reach) stores samples with source='client' only.
// source='platform' rows — the billing-skip input — exist only when the
// worker's platform probe writes them.
func TestInt_RecordClientProbeNeverCreatesPlatformSamples(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	start := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	seed := seedSLALease(t, ctx, pool, suffix, "100", start, start.Add(24*time.Hour), "open", "")
	svc, err := NewService(pool, Config{})
	if err != nil {
		t.Fatalf("sla NewService: %v", err)
	}
	rec, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, Up: false,
	})
	if err != nil {
		t.Fatalf("RecordClientProbe: %v", err)
	}
	if rec.Source != "client" || !rec.Inserted {
		t.Fatalf("probe record = %+v, want inserted client sample", rec)
	}
	var clientCount, platformCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sla_samples
		WHERE lease_id = $1 AND source = 'client'`, seed.leaseID).Scan(&clientCount); err != nil || clientCount != 1 {
		t.Fatalf("client samples = %d err=%v, want 1", clientCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sla_samples
		WHERE lease_id = $1 AND source = 'platform'`, seed.leaseID).Scan(&platformCount); err != nil || platformCount != 0 {
		t.Fatalf("platform samples = %d err=%v, want 0 (agent route cannot create platform samples)", platformCount, err)
	}
}

func TestInt_SLAProbesStatusEventsAndClientProbes(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	periodEnd := periodStart.Add(24 * time.Hour)
	seed := seedSLALease(t, ctx, pool, suffix, "0", periodStart, periodEnd, "open", "")

	clock := now
	rttUp := d("12.5")
	prober := &fakeProber{outcomes: []ProbeOutcome{{Up: true, RTTMs: &rttUp}, {Up: false}, {Up: true}}}
	svc, err := NewService(pool, Config{Now: func() time.Time { return clock }, Prober: prober})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// First platform probe: healthy, no status change.
	res, err := svc.RunPlatformProbes(ctx)
	if err != nil || len(res) != 1 || !res[0].Inserted || !res[0].Up || res[0].Source != "platform" {
		t.Fatalf("first probe = %+v err=%v", res, err)
	}
	if res[0].SLAStatus != "ok" || res[0].StatusChanged {
		t.Fatalf("first probe status = %+v", res[0])
	}

	// Second probe fails: uptime 1/2 < 0.99 → breached + sla_breach event.
	clock = now.Add(time.Minute)
	res, err = svc.RunPlatformProbes(ctx)
	if err != nil || len(res) != 1 || !res[0].StatusChanged || res[0].SLAStatus != "breached" {
		t.Fatalf("second probe = %+v err=%v", res, err)
	}
	var leaseStatus string
	if err := pool.QueryRow(ctx, `SELECT sla_status FROM leases WHERE id = $1`, seed.leaseID).Scan(&leaseStatus); err != nil || leaseStatus != "breached" {
		t.Fatalf("lease status = %q err=%v, want breached", leaseStatus, err)
	}
	var eventCount int
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'sla_breach' AND payload->>'lease_id' = $1`, seed.leaseID).Scan(&eventCount); err != nil || eventCount != 1 {
		t.Fatalf("sla_breach events = %d err=%v", eventCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT payload FROM events WHERE type = 'sla_breach' AND payload->>'lease_id' = $1 LIMIT 1`, seed.leaseID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if err := json.Unmarshal(payload, &ev); err != nil || ev["from"] != "ok" || ev["to"] != "breached" || ev["status"] != "breached" {
		t.Fatalf("sla_breach payload = %s", payload)
	}
	var auditRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'sla.status_changed' AND result = 'ok->breached'`).Scan(&auditRows); err != nil || auditRows != 1 {
		t.Fatalf("status audit rows = %d err=%v", auditRows, err)
	}

	// Recovery: seed enough healthy platform samples so uptime >= 0.99, then
	// one more successful probe flips back to ok + sla_recovered.
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart, 100, true)
	clock = now.Add(2 * time.Minute)
	res, err = svc.RunPlatformProbes(ctx)
	if err != nil || len(res) != 1 || !res[0].StatusChanged || res[0].SLAStatus != "ok" {
		t.Fatalf("recovery probe = %+v err=%v", res, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'sla_recovered' AND payload->>'lease_id' = $1`, seed.leaseID).Scan(&eventCount); err != nil || eventCount != 1 {
		t.Fatalf("sla_recovered events = %d err=%v", eventCount, err)
	}

	// Client probe: recorded once, duplicate at same timestamp idempotent.
	at := now.Add(3 * time.Minute)
	rec, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID,
		At: at, Up: true, RTTMs: &rttUp,
	})
	if err != nil || !rec.Inserted || rec.Source != "client" || rec.SLAStatus != "ok" {
		t.Fatalf("client probe = %+v err=%v", rec, err)
	}
	rec, err = svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID,
		At: at, Up: true, RTTMs: &rttUp,
	})
	if err != nil || rec.Inserted {
		t.Fatalf("duplicate client probe = %+v err=%v", rec, err)
	}
	if _, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: "ag_other", WalletID: seed.walletID, LeaseID: seed.leaseID, Up: true, RTTMs: &rttUp,
	}); !errors.Is(err, ErrLeaseNotFound) {
		t.Errorf("foreign agent probe err = %v, want ErrLeaseNotFound", err)
	}
	if _, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, At: now.Add(-10 * time.Minute), Up: false,
	}); !errors.Is(err, ErrProbeClockSkew) {
		t.Errorf("past skewed client probe err = %v, want ErrProbeClockSkew", err)
	}
	if _, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, At: now.Add(10 * time.Minute), Up: false,
	}); !errors.Is(err, ErrProbeClockSkew) {
		t.Errorf("future skewed client probe err = %v, want ErrProbeClockSkew", err)
	}
	// Cross-wallet probe: same agent id with another wallet (or another
	// wallet's agent) must not see the lease.
	if _, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: "w_other_wallet", LeaseID: seed.leaseID, Up: false,
	}); !errors.Is(err, ErrLeaseNotFound) {
		t.Errorf("cross-wallet probe err = %v, want ErrLeaseNotFound", err)
	}
	if _, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: "ag_other_wallet", WalletID: seed.walletID, LeaseID: seed.leaseID, Up: false,
	}); !errors.Is(err, ErrLeaseNotFound) {
		t.Errorf("other-wallet agent probe err = %v, want ErrLeaseNotFound", err)
	}
	if _, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, Up: true,
	}); !errors.Is(err, ErrInvalidRTT) {
		t.Errorf("up without rtt err = %v, want ErrInvalidRTT", err)
	}
}

func TestInt_SLAClientProbeEvaluationDebounced(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	periodEnd := periodStart.Add(24 * time.Hour)
	seed := seedSLALease(t, ctx, pool, suffix, "0", periodStart, periodEnd, "open", "")
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(time.Hour), 100, true)

	clock := now
	svc, err := NewService(pool, Config{Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	rtt := d("10")
	at1 := now.Add(-2 * time.Minute)
	rec, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, At: at1, Up: true, RTTMs: &rtt,
	})
	if err != nil || !rec.Inserted {
		t.Fatalf("first client probe = %+v err=%v", rec, err)
	}
	// Downtime samples arrive and a down client probe within the debounce
	// interval would breach if evaluated (platform 100/200=0.5, client 1/2=0.5).
	// It must not trigger a full-period evaluation.
	insertSamples(t, ctx, pool, seed.leaseID, "platform", periodStart.Add(50*time.Minute), 100, false)
	at2 := at1.Add(5 * time.Second)
	rec, err = svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, At: at2, Up: false,
	})
	if err != nil || !rec.Inserted || rec.Up || rec.StatusChanged || rec.SLAStatus != "ok" {
		t.Fatalf("debounced client probe = %+v err=%v", rec, err)
	}
	var status string
	if err := pool.QueryRow(ctx, `SELECT sla_status FROM leases WHERE id = $1`, seed.leaseID).Scan(&status); err != nil || status != "ok" {
		t.Fatalf("lease status after debounced probe = %q err=%v, want ok", status, err)
	}
	var breaches int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'sla_breach' AND payload->>'lease_id' = $1`, seed.leaseID).Scan(&breaches); err != nil || breaches != 0 {
		t.Fatalf("breach events after debounce = %d err=%v", breaches, err)
	}
	// After the debounce interval, the next (down) client probe evaluates:
	// client 1/3 ≈ 0.333 vs platform 100/200 = 0.5 (diff > 1pp → higher = 0.5)
	// → uptime below target → breached.
	clock = now.Add(ClientProbeEvalMinInterval + time.Second)
	at3 := at1.Add(ClientProbeEvalMinInterval + time.Second)
	rec, err = svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: seed.agentID, WalletID: seed.walletID, LeaseID: seed.leaseID, At: at3, Up: false,
	})
	if err != nil || !rec.Inserted || rec.StatusChanged == false || rec.SLAStatus != "breached" {
		t.Fatalf("post-debounce client probe = %+v err=%v", rec, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'sla_breach' AND payload->>'lease_id' = $1`, seed.leaseID).Scan(&breaches); err != nil || breaches != 1 {
		t.Fatalf("breach events after debounce interval = %d err=%v", breaches, err)
	}
}

// Platform probe ticks always re-evaluate even within the client-probe debounce
// interval, and a server clock rollback forces client-probe evaluation.
func TestInt_SLAPlatformTickEvaluatesWithinDebounceAndClockRollback(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	periodEnd := periodStart.Add(24 * time.Hour)

	// Lease J: platform tick within 30s of a client evaluation still evaluates.
	leaseJ := seedSLALease(t, ctx, pool, suffix+"j", "0", periodStart, periodEnd, "open", "")
	insertSamples(t, ctx, pool, leaseJ.leaseID, "platform", periodStart.Add(time.Hour), 100, true)
	clock := now
	svc, err := NewService(pool, Config{
		Now: func() time.Time { return clock },
		Prober: funcProber(func(_ context.Context, target ProbeTarget) ProbeOutcome {
			if target.LeaseID == leaseJ.leaseID {
				return ProbeOutcome{Up: false}
			}
			return ProbeOutcome{Up: true}
		}),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	// Client down probe sets evaluated_at=now (first evaluation; platform 1.0
	// vs client 0.0 → higher platform 1.0 → ok).
	rec, err := svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: leaseJ.agentID, WalletID: leaseJ.walletID, LeaseID: leaseJ.leaseID, At: now.Add(-time.Minute), Up: false,
	})
	if err != nil || rec.StatusChanged || rec.SLAStatus != "ok" {
		t.Fatalf("lease J client probe = %+v err=%v", rec, err)
	}
	insertSamples(t, ctx, pool, leaseJ.leaseID, "platform", periodStart.Add(50*time.Minute), 100, false)
	clock = now.Add(5 * time.Second) // still inside the 30s debounce window
	results, err := svc.RunPlatformProbes(ctx)
	if err != nil {
		t.Fatalf("RunPlatformProbes: %v", err)
	}
	sawJ := false
	for _, r := range results {
		if r.LeaseID == leaseJ.leaseID {
			sawJ = true
			if !r.StatusChanged || r.SLAStatus != "breached" {
				t.Fatalf("lease J platform tick = %+v, want breached change", r)
			}
		}
	}
	if !sawJ {
		t.Fatal("lease J not probed by RunPlatformProbes")
	}

	// Lease K: server clock rollback forces client-probe evaluation even when
	// the stored evaluated_at appears to be in the future.
	leaseK := seedSLALease(t, ctx, pool, suffix+"k", "0", periodStart, periodEnd, "open", "")
	insertSamples(t, ctx, pool, leaseK.leaseID, "platform", periodStart.Add(time.Hour), 100, true)
	clock = now.Add(10 * time.Minute)
	rtt := d("10")
	rec, err = svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: leaseK.agentID, WalletID: leaseK.walletID, LeaseID: leaseK.leaseID, At: clock, Up: true, RTTMs: &rtt,
	})
	if err != nil || rec.StatusChanged || rec.SLAStatus != "ok" {
		t.Fatalf("lease K first client probe = %+v err=%v", rec, err)
	}
	insertSamples(t, ctx, pool, leaseK.leaseID, "platform", periodStart.Add(50*time.Minute), 100, false)
	clock = now // 10 minutes earlier than evaluated_at
	rec, err = svc.RecordClientProbe(ctx, ClientProbeInput{
		AgentID: leaseK.agentID, WalletID: leaseK.walletID, LeaseID: leaseK.leaseID, At: clock, Up: false,
	})
	if err != nil || !rec.StatusChanged || rec.SLAStatus != "breached" {
		t.Fatalf("lease K clock-rollback probe = %+v err=%v, want immediate evaluation", rec, err)
	}
}

func TestInt_SLAMaintenanceNotices(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	periodEnd := periodStart.Add(30 * 24 * time.Hour)
	seed := seedSLALease(t, ctx, pool, suffix, "0", periodStart, periodEnd, "open", "")

	clock := now
	svc, err := NewService(pool, Config{Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	local, _ := time.LoadLocation("Asia/Shanghai")

	// Valid window: 2026-12-22 02:00-04:00 local (>=72h ahead), inside valley.
	start1 := time.Date(2026, 12, 22, 2, 0, 0, 0, local)
	end1 := start1.Add(2 * time.Hour)
	mw, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: start1, EndsAt: end1, AdminID: "u_admin_maintenance"})
	if err != nil {
		t.Fatalf("ScheduleMaintenance: %v", err)
	}
	if mw.ID == "" || !mw.AnnouncedAt.Equal(now) {
		t.Fatalf("maintenance = %+v", mw)
	}
	var mwRows, evRows, auditRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM maintenance_windows WHERE id = $1 AND region_id = 'cn-gd'`, mw.ID).Scan(&mwRows); err != nil || mwRows != 1 {
		t.Fatalf("maintenance rows = %d err=%v", mwRows, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'maintenance.scheduled' AND wallet_id = $1 AND payload->>'maintenance_id' = $2`,
		seed.walletID, mw.ID).Scan(&evRows); err != nil || evRows != 1 {
		t.Fatalf("maintenance events = %d err=%v", evRows, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'maintenance.scheduled' AND result = $1 AND user_id = 'u_admin_maintenance'`, mw.ID).Scan(&auditRows); err != nil || auditRows != 1 {
		t.Fatalf("maintenance admin audit = %d err=%v, want 1 with the acting admin principal", auditRows, err)
	}

	// Too short notice.
	shortStart := now.Add(24 * time.Hour).In(local)
	if _, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: shortStart, EndsAt: shortStart.Add(time.Hour)}); !errors.Is(err, ErrMaintenanceNoticeTooShort) {
		t.Errorf("short notice err = %v", err)
	}
	// Outside valley hours.
	outStart := time.Date(2026, 12, 23, 1, 0, 0, 0, local)
	if _, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: outStart, EndsAt: outStart.Add(time.Hour)}); !errors.Is(err, ErrMaintenanceConstraint) {
		t.Errorf("out of valley err = %v", err)
	}
	// Holiday blackout date.
	if _, err := pool.Exec(ctx, `INSERT INTO region_maintenance_blackouts (region_id, date, reason)
		VALUES ('cn-gd', '2026-12-24', 'test holiday')`); err != nil {
		t.Fatalf("seed blackout: %v", err)
	}
	blackoutStart := time.Date(2026, 12, 24, 2, 0, 0, 0, local)
	if _, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: blackoutStart, EndsAt: blackoutStart.Add(time.Hour)}); !errors.Is(err, ErrMaintenanceConstraint) {
		t.Errorf("blackout err = %v", err)
	}
	// Monthly budget: existing 2h + second 2h = 4h ok, third 1h exceeds budget.
	start2 := time.Date(2026, 12, 23, 2, 0, 0, 0, local)
	directMW, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: start2, EndsAt: start2.Add(2 * time.Hour)})
	if err != nil {
		t.Fatalf("second window: %v", err)
	}
	// A direct (no AdminID) schedule records a NULL audit principal (never '').
	var directAuditNull int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'maintenance.scheduled' AND result = $1 AND user_id IS NULL`, directMW.ID).Scan(&directAuditNull); err != nil || directAuditNull != 1 {
		t.Fatalf("direct maintenance NULL-principal audit rows = %d err=%v, want 1", directAuditNull, err)
	}
	start3 := time.Date(2026, 12, 25, 3, 0, 0, 0, local)
	if _, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: start3, EndsAt: start3.Add(time.Hour)}); !errors.Is(err, ErrMaintenanceConstraint) {
		t.Errorf("over budget err = %v", err)
	}

	// Concurrent scheduling in a fresh month: one pre-existing 2h window plus
	// two concurrent 2h requests must allow exactly one (monthly budget 4h).
	jan4 := time.Date(2027, 1, 4, 2, 0, 0, 0, local)
	if _, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: jan4, EndsAt: jan4.Add(2 * time.Hour)}); err != nil {
		t.Fatalf("seed January window: %v", err)
	}
	var wg sync.WaitGroup
	startCh := make(chan struct{})
	errCh := make(chan error, 2)
	for _, day := range []int{5, 6} {
		day := day
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			s := time.Date(2027, 1, day, 2, 0, 0, 0, local)
			_, err := svc.ScheduleMaintenance(ctx, MaintenanceInput{RegionID: "cn-gd", StartsAt: s, EndsAt: s.Add(2 * time.Hour)})
			errCh <- err
		}()
	}
	close(startCh)
	wg.Wait()
	close(errCh)
	var success, constraint int
	for err := range errCh {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrMaintenanceConstraint):
			constraint++
		default:
			t.Errorf("concurrent maintenance err = %v", err)
		}
	}
	if success != 1 || constraint != 1 {
		t.Fatalf("concurrent maintenance success=%d constraint=%d, want 1/1", success, constraint)
	}
	var janWindows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM maintenance_windows
		WHERE region_id = 'cn-gd' AND starts_at >= '2027-01-01T00:00:00Z' AND starts_at < '2027-02-01T00:00:00Z'`).Scan(&janWindows); err != nil || janWindows != 2 {
		t.Fatalf("January maintenance windows = %d err=%v, want 2", janWindows, err)
	}
}

func TestInt_SLASettlementCreditsTiersMaintenanceAndIdempotency(t *testing.T) {
	ctx := context.Background()
	pool := openSLATestPool(t)
	base := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	periodStart := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	periodEnd := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

	// Lease A: 97/100 uptime -> 25% of 100.00 = 25.00; balance 50 -> 75.
	leaseA := seedSLALease(t, ctx, pool, base+"a", "50", periodStart, periodEnd, "released", "100.00")
	insertSamples(t, ctx, pool, leaseA.leaseID, "platform", periodStart.Add(time.Hour), 97, true)
	insertSamples(t, ctx, pool, leaseA.leaseID, "platform", periodStart.Add(50*time.Minute), 3, false)
	// Lease B: 90/100 -> 50% of 69.00 = 34.50.
	leaseB := seedSLALease(t, ctx, pool, base+"b", "0", periodStart, periodEnd, "released", "69.00")
	insertSamples(t, ctx, pool, leaseB.leaseID, "platform", periodStart.Add(time.Hour), 90, true)
	insertSamples(t, ctx, pool, leaseB.leaseID, "platform", periodStart.Add(50*time.Minute), 10, false)
	// Lease C: 99.5% -> no credit.
	leaseC := seedSLALease(t, ctx, pool, base+"c", "10", periodStart, periodEnd, "released", "69.00")
	insertSamples(t, ctx, pool, leaseC.leaseID, "platform", periodStart.Add(time.Hour), 199, true)
	insertSamples(t, ctx, pool, leaseC.leaseID, "platform", periodStart.Add(50*time.Minute), 1, false)
	// Lease D: no samples -> no credit, uptime null.
	leaseD := seedSLALease(t, ctx, pool, base+"d", "10", periodStart, periodEnd, "released", "69.00")
	// Lease E: announced maintenance excludes downtime -> uptime 1.0 -> no credit.
	leaseE := seedSLALease(t, ctx, pool, base+"e", "10", periodStart, periodEnd, "released", "69.00")
	insertSamples(t, ctx, pool, leaseE.leaseID, "platform", periodStart.Add(6*time.Hour), 2, true)
	insertSamples(t, ctx, pool, leaseE.leaseID, "platform", periodStart.Add(8*time.Hour), 5, false)
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_windows (id, region_id, starts_at, ends_at, announced_at, created_at)
		VALUES ($1, 'cn-gd', $2, $3, $4, $4)`,
		"mw_ann_"+base, periodStart.Add(7*time.Hour), periodStart.Add(9*time.Hour), periodStart.Add(-72*time.Hour)); err != nil {
		t.Fatalf("seed announced maintenance: %v", err)
	}
	// Lease F: late-announced maintenance does NOT exclude downtime -> 50% credit.
	leaseF := seedSLALease(t, ctx, pool, base+"f", "10", periodStart, periodEnd, "released", "10.00")
	insertSamples(t, ctx, pool, leaseF.leaseID, "platform", periodStart.Add(6*time.Hour), 2, true)
	insertSamples(t, ctx, pool, leaseF.leaseID, "platform", periodStart.Add(9*time.Hour), 8, false)
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_windows (id, region_id, starts_at, ends_at, announced_at, created_at)
		VALUES ($1, 'cn-gd', $2, $3, $4, $4)`,
		"mw_late_"+base, periodStart.Add(8*time.Hour), periodStart.Add(10*time.Hour), periodStart.Add(1*time.Hour)); err != nil {
		t.Fatalf("seed late maintenance: %v", err)
	}
	// Lease H: billing has not closed this period's hold yet (hold still open,
	// final rental hour not written). SLA settlement must wait for billing.
	leaseH := seedSLALease(t, ctx, pool, base+"h", "0", periodStart, periodEnd, "open", "68.28")
	insertSamples(t, ctx, pool, leaseH.leaseID, "platform", periodStart.Add(time.Hour), 90, true)
	insertSamples(t, ctx, pool, leaseH.leaseID, "platform", periodStart.Add(50*time.Minute), 10, false)

	svc, err := NewService(pool, Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	results, err := svc.RunSettlement(ctx)
	if err != nil {
		t.Fatalf("RunSettlement: %v", err)
	}
	byLease := map[string]SettlementResult{}
	for _, r := range results {
		byLease[r.LeaseID] = r
	}
	checkCredit := func(id string, wantPct, wantCredit string, wantApplied bool) SettlementResult {
		t.Helper()
		r, ok := byLease[id]
		if !ok {
			t.Fatalf("lease %s not settled", id)
		}
		if !r.CreditPercent.Equal(d(wantPct)) || r.CreditAmount.ValueString() != wantCredit || r.CreditApplied != wantApplied {
			t.Errorf("lease %s result = %+v, want pct=%s credit=%s applied=%v", id, r, wantPct, wantCredit, wantApplied)
		}
		return r
	}
	ra := checkCredit(leaseA.leaseID, "0.25", "25.00", true)
	checkCredit(leaseB.leaseID, "0.50", "34.50", true)
	checkCredit(leaseC.leaseID, "0", "0.00", false)
	rd := checkCredit(leaseD.leaseID, "0", "0.00", false)
	if rd.HasUptime {
		t.Errorf("lease D HasUptime = true, want false")
	}
	checkCredit(leaseE.leaseID, "0", "0.00", false)
	checkCredit(leaseF.leaseID, "0.50", "5.00", true)
	if _, ok := byLease[leaseH.leaseID]; ok {
		t.Fatalf("lease H with open hold was settled before billing closed the period: %+v", byLease[leaseH.leaseID])
	}
	var hSettlements int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sla_period_settlements WHERE lease_id = $1`, leaseH.leaseID).Scan(&hSettlements); err != nil || hSettlements != 0 {
		t.Fatalf("lease H settlements before billing close = %d err=%v, want 0", hSettlements, err)
	}

	// Once billing closes the hold and writes the final hour's charge (68.28 +
	// 0.72 = 69.00), settlement applies 50% to the full rental (34.50, not
	// 34.14 from the partial total).
	if _, err := pool.Exec(ctx, `UPDATE holds SET status = 'captured' WHERE id = $1`, leaseH.holdID); err != nil {
		t.Fatalf("close lease H hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'rental_hour', 0.72, 'CNY', $3, $4, 3)`,
		"ch_final_"+base, leaseH.leaseID, periodStart.Add(23*time.Hour), periodStart.Add(24*time.Hour)); err != nil {
		t.Fatalf("insert lease H final hour charge: %v", err)
	}
	hResults, err := svc.RunSettlement(ctx)
	if err != nil {
		t.Fatalf("RunSettlement after closing lease H hold: %v", err)
	}
	if len(hResults) != 1 || hResults[0].LeaseID != leaseH.leaseID {
		t.Fatalf("post-close settlement results = %+v, want lease H only", hResults)
	}
	rh := hResults[0]
	if !rh.CreditPercent.Equal(d("0.50")) || rh.CreditAmount.ValueString() != "34.50" || rh.RentalAmount.ValueString() != "69.00" || !rh.CreditApplied {
		t.Fatalf("lease H settlement = %+v, want full-rental 50%% credit 34.50", rh)
	}
	var hBalance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, leaseH.walletID).Scan(&hBalance); err != nil || hBalance != "34.500000" {
		t.Fatalf("lease H wallet balance = %q err=%v, want 34.500000", hBalance, err)
	}

	// Wallet A credited exactly once; charge, ledger, event, audit, settlement.
	var balance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, leaseA.walletID).Scan(&balance); err != nil || balance != "75.000000" {
		t.Fatalf("wallet A balance = %q err=%v, want 75.000000", balance, err)
	}
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1 AND kind = 'credit' AND amount = 25.00`, leaseA.leaseID).Scan(&charges); err != nil || charges != 1 {
		t.Fatalf("lease A credit charges = %d err=%v", charges, err)
	}
	if ra.ChargeID == "" || ra.LedgerSeq == 0 {
		t.Fatalf("lease A settlement missing charge/ledger: %+v", ra)
	}
	var ledgerKind string
	if err := pool.QueryRow(ctx, `SELECT kind FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`, ra.LedgerSeq).Scan(&ledgerKind); err != nil || ledgerKind != "sla.credit" {
		t.Fatalf("ledger entry = %q err=%v, want sla.credit", ledgerKind, err)
	}
	var creditEvents, breachEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'sla.credit' AND payload->>'reason' = 'sla_credit' AND payload->>'lease_id' = $1 AND (payload->'credit_amount'->>'amount') = '25.00'`, leaseA.leaseID).Scan(&creditEvents); err != nil || creditEvents != 1 {
		t.Fatalf("credit events = %d err=%v", creditEvents, err)
	}
	// Lease A never had a status flip during the period; settlement must not
	// fabricate a duplicate sla_breach event.
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'sla_breach' AND payload->>'lease_id' = $1`, leaseA.leaseID).Scan(&breachEvents); err != nil || breachEvents != 0 {
		t.Fatalf("lease A sla_breach events = %d err=%v, want 0", breachEvents, err)
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'sla.credit' AND ledger_seq = $1`, ra.LedgerSeq).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("sla.credit audit = %d err=%v", audits, err)
	}
	var settled int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM sla_period_settlements WHERE lease_id = $1 AND credit_amount = 25.00 AND charge_id = $2`, leaseA.leaseID, ra.ChargeID).Scan(&settled); err != nil || settled != 1 {
		t.Fatalf("settlement rows = %d err=%v", settled, err)
	}

	// Second run is idempotent: no new settlements or credits.
	results2, err := svc.RunSettlement(ctx)
	if err != nil || len(results2) != 0 {
		t.Fatalf("second RunSettlement = %+v err=%v, want empty", results2, err)
	}
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, leaseA.walletID).Scan(&balance); err != nil || balance != "75.000000" {
		t.Fatalf("wallet A balance after rerun = %q err=%v", balance, err)
	}
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, leaseH.walletID).Scan(&hBalance); err != nil || hBalance != "34.500000" {
		t.Fatalf("lease H wallet balance after rerun = %q err=%v, want 34.500000", hBalance, err)
	}

	// Concurrent settlement of a fresh lease credits exactly once.
	leaseG := seedSLALease(t, ctx, pool, base+"g", "0", periodStart, periodEnd, "released", "100.00")
	insertSamples(t, ctx, pool, leaseG.leaseID, "platform", periodStart.Add(time.Hour), 90, true)
	insertSamples(t, ctx, pool, leaseG.leaseID, "platform", periodStart.Add(50*time.Minute), 10, false)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.RunSettlement(ctx)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RunSettlement: %v", err)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, leaseG.walletID).Scan(&balance); err != nil || balance != "50.000000" {
		t.Fatalf("wallet G balance = %q err=%v, want 50.000000 (single 50%% credit)", balance, err)
	}
	var gCharges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1 AND kind = 'credit'`, leaseG.leaseID).Scan(&gCharges); err != nil || gCharges != 1 {
		t.Fatalf("lease G credit charges = %d err=%v, want 1", gCharges, err)
	}
}
