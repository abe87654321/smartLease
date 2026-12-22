package billing_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// flowBillingFixture is the B1-08 seeding unit: a region, user, wallet,
// active agent (real Ed25519 keypair) and one approved policy.
type flowBillingFixture struct {
	userID     string
	walletID   string
	agentID    string
	policyID   string
	lesseePub  ed25519.PublicKey
	lesseePriv ed25519.PrivateKey
}

func seedFlowBillingFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, balance, monthlyCap, dailyCap string, now time.Time) flowBillingFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	f := flowBillingFixture{
		userID:   "u_" + suffix,
		walletID: "w_" + suffix,
		agentID:  "ag_" + suffix,
		policyID: "pol_" + suffix,
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, f.userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', $3::numeric, 0)`, f.walletID, f.userID, balance); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.lesseePub, f.lesseePriv = pub, priv
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'flow billing test agent', $3, $4, 'active', $5)`,
		f.agentID, f.walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent: f.agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "10000.00",
			SpendPerMonthMax:       monthlyCap,
			UsagePerLeasePerDayMax: dailyCap,
			MaxConcurrentLeases:    5,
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
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, f.policyID, f.agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	return f
}

// newFlowPlatformSigner returns the deterministic platform signing key the
// test contracts are signed with (same pattern as the tokenflow suite).
func newFlowPlatformSigner(t *testing.T) contract.Signer {
	t.Helper()
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatalf("platform signer: %v", err)
	}
	return signer
}

// createSignedFlowContract creates a flow token contract through the real
// tokenflow service (create + lessee signature + platform lessor signature +
// ledger anchor) and returns its id.
func createSignedFlowContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f flowBillingFixture, platform contract.Signer, now time.Time) string {
	t.Helper()
	svc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), platform, tokenflow.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	res, err := svc.CreateFlow(ctx, tokenflow.CreateInput{
		AgentID: f.agentID, WalletID: f.walletID, Region: "cn-gd", RecipeID: "rc-12",
	})
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	c := res.Contract
	if err := tokencontract.SignAsLessee(&c, f.lesseePriv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	signed, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
		LesseeSig: c.Signatures.LesseeAgent.Sig,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signed.State != tokenflow.StateSigned || signed.LedgerSeq < 1 {
		t.Fatalf("sign result = %+v", signed)
	}
	return signed.ContractID
}

func newFlowBillingService(t *testing.T, pool *pgxpool.Pool, platform contract.Signer, now time.Time) *billing.Service {
	t.Helper()
	cfg := billing.Config{Now: func() time.Time { return now }}
	if platform != nil {
		cfg.PlatformSigner = platform
	}
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), cfg)
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	return svc
}

func insertFlowUsageBatch(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, batchID, contractID, sessionID string, tokensIn, tokensOut, tokensCache int64, start time.Time) {
	t.Helper()
	var session any
	if sessionID != "" {
		session = sessionID
	}
	if _, err := pool.Exec(ctx, `INSERT INTO usage_batches (
		node_id, batch_id, contract_id, session_id, tokens_in, tokens_out, tokens_cache, window_start, window_end
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		nodeID, batchID, contractID, session, tokensIn, tokensOut, tokensCache, start, start.Add(time.Second)); err != nil {
		t.Fatalf("insert flow usage batch: %v", err)
	}
}

func assertFlowWallet(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID, wantBalance, wantHeld string) {
	t.Helper()
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, walletID).Scan(&balance, &held); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if balance != wantBalance || held != wantHeld {
		t.Fatalf("wallet %s balance=%s held=%s, want %s / %s", walletID, balance, held, wantBalance, wantHeld)
	}
}

func assertNoHolds(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID string) {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE wallet_id = $1`, walletID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("holds count = %d err=%v, want 0", count, err)
	}
}

func assertContractCharges(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string, wantCount int, wantTotal string) {
	t.Helper()
	var count int
	var total string
	if err := pool.QueryRow(ctx, `SELECT count(*), coalesce(sum(amount), 0)::text FROM charges
		WHERE contract_id = $1`, contractID).Scan(&count, &total); err != nil {
		t.Fatalf("query contract charges: %v", err)
	}
	if count != wantCount {
		t.Fatalf("contract charges count = %d, want %d", count, wantCount)
	}
	if wantTotal != "" && total != wantTotal {
		t.Fatalf("contract charges total = %s, want %s", total, wantTotal)
	}
}

func assertBatchStillPending(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, batchID string) {
	t.Helper()
	var pending bool
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NULL FROM usage_batches
		WHERE node_id = $1 AND batch_id = $2`, nodeID, batchID).Scan(&pending); err != nil {
		t.Fatalf("query batch: %v", err)
	}
	if !pending {
		t.Fatalf("batch %s/%s was ingested, want pending", nodeID, batchID)
	}
}

// removePendingBatch deletes a (intentionally failed) batch so it cannot
// poison the next RunUsageIngest tick of another subtest.
func removePendingBatch(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, batchID string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `DELETE FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, batchID); err != nil {
		t.Fatalf("delete batch: %v", err)
	}
}

// TestInt_FlowUsageIngestChargesExactWithoutHold pins the B1-08 happy path:
// a pool (contract) usage batch is priced from the contract's pinned usage
// price, charged against the wallet with no hold, recorded as a contract
// charge + billing.usage ledger entry + audit row, and marked ingested.
// Re-running the ingest is a no-op.
func TestInt_FlowUsageIngestChargesExactWithoutHold(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("flow1_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "1000.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	contractID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	svc := newFlowBillingService(t, pool, platform, now)

	// 10M in (2M cached) + 1M out at the cn-gd DeepSeek-V4.1-Flash price
	// (2.00 / 8.00 / 0.50 CNY per 1M): 8M*2 + 2M*0.5 + 1M*8 = 25.00 CNY.
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_f1", contractID, "", 10_000_000, 1_000_000, 2_000_000, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.ContractID != contractID || r.LeaseID != "" {
		t.Fatalf("result owner = lease %q contract %q, want contract %q only", r.LeaseID, r.ContractID, contractID)
	}
	if r.Priced.ValueString() != "25.00" || r.Charged.ValueString() != "25.00" ||
		r.Absorbed.ValueString() != "0.00" || r.Currency != "CNY" ||
		!strings.HasPrefix(r.ChargeID, "ch_") || r.LedgerSeq < 1 || r.Throttled {
		t.Fatalf("result = %+v", r)
	}
	if len(r.Events) != 0 {
		t.Fatalf("events = %v, want none (25.00 is 0.83%% of the monthly cap)", r.Events)
	}

	// No hold was opened; the wallet was debited directly.
	assertNoHolds(t, ctx, pool, f.walletID)
	assertFlowWallet(t, ctx, pool, f.walletID, "975.000000", "0.000000")

	var ingested bool
	var chargeID, absorbed string
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL, coalesce(charge_id,''), absorbed_amount::text
		FROM usage_batches WHERE node_id = 'nd_flow' AND batch_id = 'ub_f1'`).Scan(&ingested, &chargeID, &absorbed); err != nil {
		t.Fatal(err)
	}
	if !ingested || chargeID != r.ChargeID || absorbed != "0.000000" {
		t.Fatalf("batch row ingested=%t charge=%s absorbed=%s", ingested, chargeID, absorbed)
	}

	var kind, leaseID, contractRef string
	var amount string
	var seq int64
	if err := pool.QueryRow(ctx, `SELECT kind, coalesce(lease_id,''), coalesce(contract_id,''), amount::text, ledger_seq
		FROM charges WHERE id = $1`, r.ChargeID).Scan(&kind, &leaseID, &contractRef, &amount, &seq); err != nil {
		t.Fatalf("query charge: %v", err)
	}
	if kind != "usage" || leaseID != "" || contractRef != contractID || amount != "25.000000" || seq != r.LedgerSeq {
		t.Fatalf("charge row = kind %s lease %q contract %q amount %s seq %d", kind, leaseID, contractRef, amount, seq)
	}

	var ledgerKind, ledgerRef string
	var ledgerBody []byte
	var entryHash []byte
	if err := pool.QueryRow(ctx, `SELECT kind, ref_id, body, hash FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		r.LedgerSeq).Scan(&ledgerKind, &ledgerRef, &ledgerBody, &entryHash); err != nil {
		t.Fatalf("query ledger entry: %v", err)
	}
	if ledgerKind != "billing.usage" || ledgerRef != contractID ||
		!strings.Contains(string(ledgerBody), contractID) || !strings.Contains(string(ledgerBody), r.ChargeID) {
		t.Fatalf("ledger entry = %s %s %s", ledgerKind, ledgerRef, ledgerBody)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, r.LedgerSeq); err != nil {
		t.Fatalf("ledger verify: %v", err)
	}

	var auditAction, auditResult string
	var auditDigest []byte
	if err := pool.QueryRow(ctx, `SELECT action, coalesce(result,''), params_digest FROM audit_log
		WHERE agent_id = $1 AND action = 'billing.usage' ORDER BY id DESC LIMIT 1`, f.agentID).
		Scan(&auditAction, &auditResult, &auditDigest); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if auditResult != r.ChargeID || !bytes.Equal(auditDigest, entryHash) {
		t.Fatalf("audit row = action %s result %s digest match %v", auditAction, auditResult, bytes.Equal(auditDigest, entryHash))
	}

	// Idempotent rerun: nothing pending, no second charge, wallet unchanged.
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("rerun RunUsageIngest: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "975.000000", "0.000000")
	assertContractCharges(t, ctx, pool, contractID, 1, "25.000000")
}

// seedFlowLease adds an active lease + valid lease contract for a flow
// billing fixture's agent/wallet so the lease usage ingest path can run in
// the same wallet (the monthly-cap union test).
func seedFlowLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f flowBillingFixture, leaseID string, now time.Time) {
	t.Helper()
	reg, err := region.DefaultRegistry().Get("cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := reg.Location()
	if err != nil {
		t.Fatal(err)
	}
	contractID := "ct-ls" + strings.ReplaceAll(leaseID, "_", "")
	var policyBody []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM policies WHERE id = $1`, f.policyID).Scan(&policyBody); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse(policyBody)
	if err != nil {
		t.Fatal(err)
	}
	_, polHash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	lastCost := money.MustParse("69.00", "CNY")
	c, err := contract.Build(contract.BuildInput{
		ContractID:    contractID,
		Region:        reg,
		WalletID:      f.walletID,
		AgentID:       f.agentID,
		AgentKeyFP:    auth.KeyFingerprint(f.lesseePub),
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
		PolicyHash:    "sha256:" + hex.EncodeToString(polHash[:]),
		ApprovedAt:    now,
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
			Start:      now,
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
		t.Fatal(err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (
		id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
		period_start, period_end, version, confirmation_id, created_at
	) VALUES ($1, $2, $3, 'cn-gd', NULL, $4, 'active', 'ok', $5, $6, 0, NULL, $5)`,
		leaseID, f.walletID, f.agentID, contractID, now, now.In(loc).AddDate(0, 0, 1).UTC()); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`, contractID, leaseID, f.walletID, f.agentID, string(body), hash[:]); err != nil {
		t.Fatalf("seed lease contract: %v", err)
	}
}

// TestInt_FlowUsageMonthlyCapSharedWithLease pins both directions of the
// shared monthly cap: lease charges reduce flow headroom and flow charges
// reduce lease headroom (GetCapsMonthlyCharges union, B1-08).
func TestInt_FlowUsageMonthlyCapSharedWithLease(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("flow2_%d", time.Now().UnixNano())
	// Monthly cap 100.00, daily cap out of the way (10000.00).
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "1000.00", "100.00", "10000.00", now)
	seedFlowLease(t, ctx, pool, f, "ls_"+suffix, now)
	platform := newFlowPlatformSigner(t)
	contractID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	svc := newFlowBillingService(t, pool, platform, now)

	// 10M input tokens = 20.00 CNY at the cn-gd DeepSeek price; 20M = 40.00.
	leaseBatch := func(id string, tokensIn int64) {
		insertUsageBatchRow(t, ctx, pool, "nd_usage", id, "ls_"+suffix, tokensIn, 0, 0, now, now.Add(time.Second))
	}
	flowBatch := func(id string, tokensIn int64) {
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", id, contractID, "", tokensIn, 0, 0, now)
	}

	// Direction 1: the lease charge lands first (40M in = 80.00; monthly
	// used 80 -> 80% warning).
	leaseBatch("ub_l1", 40_000_000)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest lease1: %v", err)
	}
	if len(results) != 1 || results[0].Charged.ValueString() != "80.00" || results[0].LeaseID != "ls_"+suffix {
		t.Fatalf("lease1 results = %+v err=%v", results, err)
	}
	if len(results[0].Events) != 1 || results[0].Events[0] != "cap.warning" {
		t.Fatalf("lease1 events = %v, want [cap.warning] (80/100)", results[0].Events)
	}

	// Direction 2: the flow charge sees the lease charge in its monthly
	// headroom: 100 - 80 = 20, so 20.00 is charged and 20.00 absorbed. If
	// lease spend did not count toward the flow cap this batch would charge
	// 40.00.
	flowBatch("ub_f1", 20_000_000)
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest flow1: %v", err)
	}
	if len(results) != 1 || results[0].ContractID != contractID ||
		results[0].Priced.ValueString() != "40.00" || results[0].Charged.ValueString() != "20.00" ||
		results[0].Absorbed.ValueString() != "20.00" {
		t.Fatalf("flow1 results = %+v, want priced 40 charged 20 absorbed 20", results)
	}
	if len(results[0].Events) != 1 || results[0].Events[0] != "cap.reached" {
		t.Fatalf("flow1 events = %v, want [cap.reached] (100/100, warning deduped)", results[0].Events)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "900.000000", "0.000000")

	// Both directions exhausted: the cap is spent (80 lease + 20 flow).
	flowBatch("ub_f2", 20_000_000)
	leaseBatch("ub_l2", 5_000_000) // 10.00
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest exhausted: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("exhausted results = %+v, want 2", results)
	}
	var flow2, lease2 *billing.UsageIngestResult
	for i := range results {
		switch {
		case results[i].ContractID != "":
			flow2 = &results[i]
		case results[i].LeaseID != "":
			lease2 = &results[i]
		}
	}
	if flow2 == nil || flow2.Charged.ValueString() != "0.00" || flow2.Absorbed.ValueString() != "40.00" {
		t.Fatalf("flow2 result = %+v, want charged 0 absorbed 40", flow2)
	}
	if lease2 == nil || lease2.Charged.ValueString() != "0.00" || lease2.Absorbed.ValueString() != "10.00" {
		t.Fatalf("lease2 result = %+v, want charged 0 absorbed 10", lease2)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "900.000000", "0.000000")
	assertContractCharges(t, ctx, pool, contractID, 1, "20.000000")

	// The cap events were each emitted exactly once for the agent-month,
	// across both the lease and flow paths.
	scope := fmt.Sprintf("agent:%s:month:2026-12", f.agentID)
	for _, eventType := range []string{"cap.warning", "cap.reached"} {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = $1 AND payload->>'scope_key' = $2 AND payload->>'cap' = $3`,
			eventType, scope, billing.UsageCapMonthly).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s events for scope %s = %d err=%v, want 1", eventType, scope, count, err)
		}
	}

	// caps.Check (the rental hold path) must see flow spend: month-to-date
	// is 100 (80 lease + 20 flow), so any positive hold is over the monthly
	// cap.
	var policyBody []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM policies WHERE id = $1`, f.policyID).Scan(&policyBody); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse(policyBody)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, checkErr := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: f.agentID, WalletID: f.walletID, RegionID: "cn-gd",
		Policy: pol, Hold: money.MustParse("1.00", "CNY"), Now: now,
	})
	_ = tx.Rollback(ctx)
	if !errors.Is(checkErr, caps.ErrOverMonthlyCap) {
		t.Fatalf("caps.Check error = %v, want ErrOverMonthlyCap (flow spend must count)", checkErr)
	}

	// The lease is throttled after the monthly cap is reached.
	var throttled bool
	if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, "ls_"+suffix).Scan(&throttled); err != nil || !throttled {
		t.Fatalf("lease throttled = %v err=%v, want true", throttled, err)
	}
}

// TestInt_FlowUsageInsufficientWalletAbsorbs pins that a flow charge is
// bounded by the wallet's available balance: the wallet is debited down to
// zero, never negative, and the remainder is absorbed (no hold, no debt).
func TestInt_FlowUsageInsufficientWalletAbsorbs(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("flow3_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "10.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	contractID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	svc := newFlowBillingService(t, pool, platform, now)

	// 20M input = 40.00 CNY; only 10.00 is available.
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_f1", contractID, "", 20_000_000, 0, 0, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest1: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	if results[0].Priced.ValueString() != "40.00" || results[0].Charged.ValueString() != "10.00" ||
		results[0].Absorbed.ValueString() != "30.00" {
		t.Fatalf("result = %+v, want priced 40 charged 10 absorbed 30", results[0])
	}
	assertNoHolds(t, ctx, pool, f.walletID)
	assertFlowWallet(t, ctx, pool, f.walletID, "0.000000", "0.000000")

	// Wallet empty: the next batch is fully absorbed, still ingested, no
	// charge row and no ledger entry.
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_f2", contractID, "", 10_000_000, 0, 0, now.Add(2*time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest2: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results2 = %+v, want 1", results)
	}
	if results[0].Charged.ValueString() != "0.00" || results[0].Absorbed.ValueString() != "20.00" ||
		results[0].ChargeID != "" || results[0].LedgerSeq != 0 {
		t.Fatalf("result2 = %+v, want charged 0 absorbed 20 with no charge", results[0])
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "0.000000", "0.000000")
	assertContractCharges(t, ctx, pool, contractID, 1, "10.000000")
	var pending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches WHERE contract_id = $1 AND ingested_at IS NULL`, contractID).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending batches = %d err=%v, want 0", pending, err)
	}
}

// TestInt_FlowUsageFailsClosedWithoutMoney pins that every tamper/unsigned/
// misconfigured contract batch fails closed: no wallet movement, no charge
// row, no ledger entry, and the batch stays pending for later re-ingest.
func TestInt_FlowUsageFailsClosedWithoutMoney(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	platform := newFlowPlatformSigner(t)
	suffix := fmt.Sprintf("flow4_%d", time.Now().UnixNano())

	assertNoMoneyMovement := func(t *testing.T, walletID, contractID, nodeID, batchID string, walletBalance string) {
		t.Helper()
		assertFlowWallet(t, ctx, pool, walletID, walletBalance, "0.000000")
		assertNoHolds(t, ctx, pool, walletID)
		assertContractCharges(t, ctx, pool, contractID, 0, "")
		assertBatchStillPending(t, ctx, pool, nodeID, batchID)
	}

	t.Run("unsigned_contract", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_u1", "500.00", "3000.00", "10000.00", now)
		svc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), platform, tokenflow.Config{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.CreateFlow(ctx, tokenflow.CreateInput{
			AgentID: sub.agentID, WalletID: sub.walletID, Region: "cn-gd", RecipeID: "rc-12",
		})
		if err != nil {
			t.Fatal(err)
		}
		billingSvc := newFlowBillingService(t, pool, platform, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_unsigned", res.ContractID, "", 1_000_000, 0, 0, now)
		_, err = billingSvc.RunUsageIngest(ctx)
		if !errors.Is(err, billing.ErrContractInvalid) {
			t.Fatalf("error = %v, want ErrContractInvalid", err)
		}
		assertNoMoneyMovement(t, sub.walletID, res.ContractID, "nd_flow", "ub_unsigned", "500.000000")
		// Keep the shared test DB clean: the failed batch stays pending and
		// would error the next RunUsageIngest tick of a later test.
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_unsigned")
	})

	t.Run("tampered_body", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_u2", "500.00", "3000.00", "10000.00", now)
		contractID := createSignedFlowContract(t, ctx, pool, sub, platform, now)
		// Flip the model inside the signed body without re-signing or
		// re-hashing: the body_hash check must catch it.
		if _, err := pool.Exec(ctx, `UPDATE contracts SET body = jsonb_set(body, '{workload,model}', '"Qwen3-32B"') WHERE id = $1`, contractID); err != nil {
			t.Fatal(err)
		}
		billingSvc := newFlowBillingService(t, pool, platform, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_tampered", contractID, "", 1_000_000, 0, 0, now)
		_, err := billingSvc.RunUsageIngest(ctx)
		if !errors.Is(err, billing.ErrContractInvalid) {
			t.Fatalf("error = %v, want ErrContractInvalid", err)
		}
		assertNoMoneyMovement(t, sub.walletID, contractID, "nd_flow", "ub_tampered", "500.000000")
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_tampered")
	})

	t.Run("wrong_price_model_resigned", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_u3", "500.00", "3000.00", "10000.00", now)
		contractID := createSignedFlowContract(t, ctx, pool, sub, platform, now)
		// Re-sign the contract with a valid signature over a body whose
		// pinned usage price belongs to a different model: verification
		// passes, the price/model match check must fail.
		var body []byte
		if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, contractID).Scan(&body); err != nil {
			t.Fatal(err)
		}
		var c tokencontract.TokenContract
		if err := json.Unmarshal(body, &c); err != nil {
			t.Fatal(err)
		}
		c.Pricing.Usage.PriceRef = "usage-cn-gd-qwen3-32b-2026-12"
		c.Signatures = nil
		if err := tokencontract.SignAsLessee(&c, sub.lesseePriv, now); err != nil {
			t.Fatal(err)
		}
		if err := tokencontract.SignAsLessor(ctx, &c, platform, now); err != nil {
			t.Fatal(err)
		}
		canonical, err := tokencontract.CanonicalBody(c)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := tokencontract.Hash(c)
		if err != nil {
			t.Fatal(err)
		}
		lesseeRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.LesseeAgent.Sig)
		if err != nil {
			t.Fatal(err)
		}
		lessorRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.Lessor.Sig)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $2::jsonb, body_hash = $3, lessee_sig = $4, lessor_sig = $5 WHERE id = $1`,
			contractID, string(canonical), hash[:], lesseeRaw, lessorRaw); err != nil {
			t.Fatal(err)
		}
		billingSvc := newFlowBillingService(t, pool, platform, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_wrongprice", contractID, "", 1_000_000, 0, 0, now)
		_, err = billingSvc.RunUsageIngest(ctx)
		if !errors.Is(err, billing.ErrContractInvalid) {
			t.Fatalf("error = %v, want ErrContractInvalid", err)
		}
		assertNoMoneyMovement(t, sub.walletID, contractID, "nd_flow", "ub_wrongprice", "500.000000")
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_wrongprice")
	})

	t.Run("no_platform_signer", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_u4", "500.00", "3000.00", "10000.00", now)
		contractID := createSignedFlowContract(t, ctx, pool, sub, platform, now)
		// A billing service without the platform key must fail closed on a
		// signed contract batch.
		billingSvc := newFlowBillingService(t, pool, nil, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_nosigner", contractID, "", 1_000_000, 0, 0, now)
		_, err := billingSvc.RunUsageIngest(ctx)
		if !errors.Is(err, billing.ErrNoPlatformSigner) {
			t.Fatalf("error = %v, want ErrNoPlatformSigner", err)
		}
		assertNoMoneyMovement(t, sub.walletID, contractID, "nd_flow", "ub_nosigner", "500.000000")
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_nosigner")
	})
}

// TestInt_FlowUsageSessionValidation pins the session rules at billing time:
// a non-empty session_id must resolve to a token_sessions row of the batch's
// contract; expired and revoked sessions are still billed (the usage was
// metered while the key was valid, DECISIONS B1-06(5)); an unknown or
// foreign session fails closed with no money movement.
func TestInt_FlowUsageSessionValidation(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("flow5_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "500.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	contractID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	svc := newFlowBillingService(t, pool, platform, now)

	// Seed the session chain: node -> deployment -> pool key -> session.
	nodeID, deploymentID, poolKeyID, sessionID := "nd_sess", "pd_sess_"+suffix, "ek_sess_"+suffix, "ts_sess_"+suffix
	mustExecFlow(t, pool, ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'fp-sess', 'active', $2)`, nodeID, now)
	mustExecFlow(t, pool, ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`, deploymentID, nodeID, now)
	mustExecFlow(t, pool, ctx, `INSERT INTO endpoint_keys (id, contract_id, scope_kind, key_hash, last4, created_at)
		VALUES ($1, $2, 'flow', sha256(convert_to($1::text, 'UTF8')), 'abcd', $3)`, poolKeyID, contractID, now)
	mustExecFlow(t, pool, ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at)
		VALUES ($1, $2, $3, $4, sha256(convert_to($1::text, 'UTF8')), 'abcd', 'cn-gd', $5, $5::timestamptz + interval '1 hour')`,
		sessionID, contractID, poolKeyID, deploymentID, now)

	// A batch with a session that does not resolve fails closed.
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_bad_session", contractID, "ts_missing_"+suffix, 1_000_000, 0, 0, now)
	if _, err := svc.RunUsageIngest(ctx); !errors.Is(err, billing.ErrInvalidInput) {
		t.Fatalf("unknown session error = %v, want ErrInvalidInput", err)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "500.000000", "0.000000")
	assertContractCharges(t, ctx, pool, contractID, 0, "")
	assertBatchStillPending(t, ctx, pool, "nd_flow", "ub_bad_session")
	removePendingBatch(t, ctx, pool, "nd_flow", "ub_bad_session")

	// A valid session bills normally.
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_good_session", contractID, sessionID, 1_000_000, 0, 0, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest good session: %v", err)
	}
	if len(results) != 1 || results[0].Charged.ValueString() != "2.00" {
		t.Fatalf("good session results = %+v, want charged 2.00", results)
	}

	// Revoked session: still billed.
	mustExecFlow(t, pool, ctx, `UPDATE token_sessions SET revoked_at = $2 WHERE id = $1`, sessionID, now)
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_revoked_session", contractID, sessionID, 1_000_000, 0, 0, now.Add(2*time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest revoked session: %v", err)
	}
	if len(results) != 1 || results[0].Charged.ValueString() != "2.00" {
		t.Fatalf("revoked session results = %+v, want charged 2.00", results)
	}

	// Expired session: still billed.
	mustExecFlow(t, pool, ctx, `UPDATE token_sessions SET expires_at = $2 WHERE id = $1`, sessionID, now.Add(-time.Hour))
	insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_expired_session", contractID, sessionID, 1_000_000, 0, 0, now.Add(4*time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("ingest expired session: %v", err)
	}
	if len(results) != 1 || results[0].Charged.ValueString() != "2.00" {
		t.Fatalf("expired session results = %+v, want charged 2.00", results)
	}
	assertContractCharges(t, ctx, pool, contractID, 3, "6.000000")
	assertFlowWallet(t, ctx, pool, f.walletID, "494.000000", "0.000000")
}

func mustExecFlow(t *testing.T, pool *pgxpool.Pool, ctx context.Context, sqlText string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sqlText, args...); err != nil {
		t.Fatalf("exec %q: %v", sqlText, err)
	}
}

// TestInt_FlowUsageConcurrentChargesAggregateBounded pins the concurrency
// contract of flow billing: overlapping RunUsageIngest ticks serialize on
// the wallet row lock (FOR UPDATE), each batch is processed by exactly one
// tick (GetPendingUsageBatchForUpdate SKIP LOCKED + ingested_at guard), and
// the aggregate charge is bounded by min(total priced, monthly headroom,
// starting balance) — the wallet ends exactly at zero, never negative, with
// no cap events and no double charge.
func TestInt_FlowUsageConcurrentChargesAggregateBounded(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("flowc_%d", time.Now().UnixNano())
	// The 50.00 balance is the binding bound (monthly cap 3000.00 is loose).
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "50.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	contractID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	svc := newFlowBillingService(t, pool, platform, now)

	// 5 batches x 20M input tokens = 40.00 CNY priced each (2.00 CNY/1M in
	// the cn-gd DeepSeek-V4.1-Flash price); total priced 200.00.
	const n = 5
	for i := 1; i <= n; i++ {
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", fmt.Sprintf("ub_cc%d_%s", i, suffix), contractID, "", 20_000_000, 0, 0, now.Add(time.Duration(i)*time.Second))
	}

	var wg sync.WaitGroup
	errs := make([]error, 3)
	for g := 0; g < 3; g++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.RunUsageIngest(ctx)
		}(g)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent tick %d: %v", i, err)
		}
	}

	// Deterministic aggregates, independent of tick interleaving: the first
	// batch to commit charges min(40, 3000, 50) = 40.00, the second
	// min(40, 2960, 10) = 10.00, the rest min(40, ..., 0) = 0.00. So total
	// charged = 50.00 (= min(200 priced, 3000 headroom, 50 balance)) across
	// exactly two charge rows; absorbed = 200 - 50 = 150.00; wallet 0.
	assertNoHolds(t, ctx, pool, f.walletID)
	assertFlowWallet(t, ctx, pool, f.walletID, "0.000000", "0.000000")

	var count int
	var total string
	if err := pool.QueryRow(ctx, `SELECT count(*), coalesce(sum(amount), 0)::text FROM charges WHERE contract_id = $1`, contractID).Scan(&count, &total); err != nil {
		t.Fatalf("query charges: %v", err)
	}
	if count != 2 || total != "50.000000" {
		t.Fatalf("contract charges = %d rows totaling %s, want exactly 2 rows totaling 50.000000", count, total)
	}

	var ingested int
	var absorbed string
	if err := pool.QueryRow(ctx, `SELECT count(*), coalesce(sum(absorbed_amount), 0)::text
		FROM usage_batches WHERE contract_id = $1 AND ingested_at IS NOT NULL`, contractID).Scan(&ingested, &absorbed); err != nil {
		t.Fatalf("query batches: %v", err)
	}
	if ingested != n {
		t.Fatalf("ingested contract batches = %d, want %d (each processed exactly once)", ingested, n)
	}
	if absorbed != "150.000000" {
		t.Fatalf("total absorbed = %s, want 150.000000 (200.00 priced - 50.00 charged)", absorbed)
	}

	// Per-batch invariant: charged + absorbed == priced (40.00) for every batch.
	var badSplits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches b
		LEFT JOIN charges c ON c.id = b.charge_id
		WHERE b.contract_id = $1
		  AND (coalesce(c.amount, 0) + b.absorbed_amount)::numeric <> 40.000000`, contractID).Scan(&badSplits); err != nil {
		t.Fatalf("query splits: %v", err)
	}
	if badSplits != 0 {
		t.Fatalf("%d batches violate charged+absorbed == priced (40.00)", badSplits)
	}

	// Ledger: exactly one billing.usage append per charged batch.
	var ledgerCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE region_id = 'cn-gd' AND kind = 'billing.usage' AND ref_id = $1`, contractID).Scan(&ledgerCount); err != nil {
		t.Fatalf("query ledger: %v", err)
	}
	if ledgerCount != 2 {
		t.Fatalf("ledger billing.usage entries = %d, want 2", ledgerCount)
	}
	var maxSeq int64
	if err := pool.QueryRow(ctx, `SELECT max(seq) FROM ledger_entries WHERE region_id = 'cn-gd'`).Scan(&maxSeq); err != nil {
		t.Fatalf("query max seq: %v", err)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, maxSeq); err != nil {
		t.Fatalf("ledger verify: %v", err)
	}

	// 50.00 of a 3000.00 monthly cap (1.67%%) emits no cap events.
	scope := fmt.Sprintf("agent:%s:month:2026-12", f.agentID)
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type IN ('cap.warning', 'cap.reached') AND payload->>'scope_key' = $1`, scope).Scan(&events); err != nil {
		t.Fatalf("query events: %v", err)
	}
	if events != 0 {
		t.Fatalf("cap events = %d, want 0 (1.67%% of the monthly cap)", events)
	}
}

// TestInt_FlowUsageCrossRegionCurrencyFailsClosed pins hard rule 10 + hard
// rule 1 at the flow ingest boundary: a contract row whose region disagrees
// with the wallet (a signed-body invariant violation) fails with a
// RegionMismatchError, and a wallet whose currency disagrees with the signed
// contract fails with a CurrencyMismatchError — both before any money moves,
// with the batch left pending.
func TestInt_FlowUsageCrossRegionCurrencyFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	platform := newFlowPlatformSigner(t)
	suffix := fmt.Sprintf("flowx_%d", time.Now().UnixNano())

	t.Run("cross_region", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_r", "500.00", "3000.00", "10000.00", now)
		contractID := createSignedFlowContract(t, ctx, pool, sub, platform, now)
		// Invariant violation: the row's region is flipped to another region
		// while the signed body and the wallet stay cn-gd. The signatures
		// still verify; the row/body-vs-wallet region check must reject.
		mustExecFlow(t, pool, ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
			VALUES ('us-west', 'USD', 'America/Los_Angeles', 'US', true) ON CONFLICT DO NOTHING`)
		mustExecFlow(t, pool, ctx, `UPDATE contracts SET region_id = 'us-west' WHERE id = $1`, contractID)
		svc := newFlowBillingService(t, pool, platform, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_xregion_"+suffix, contractID, "", 1_000_000, 0, 0, now)
		_, err := svc.RunUsageIngest(ctx)
		var mismatch *region.RegionMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("cross-region error = %v, want *region.RegionMismatchError", err)
		}
		assertFlowWallet(t, ctx, pool, sub.walletID, "500.000000", "0.000000")
		assertNoHolds(t, ctx, pool, sub.walletID)
		assertContractCharges(t, ctx, pool, contractID, 0, "")
		assertBatchStillPending(t, ctx, pool, "nd_flow", "ub_xregion_"+suffix)
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_xregion_"+suffix)
	})

	t.Run("cross_currency", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_c", "500.00", "3000.00", "10000.00", now)
		contractID := createSignedFlowContract(t, ctx, pool, sub, platform, now)
		// Invariant violation: the wallet's currency is flipped away from the
		// signed contract's currency (the schema allows the row state; the
		// ingest check is the defense).
		mustExecFlow(t, pool, ctx, `UPDATE wallets SET currency = 'USD' WHERE id = $1`, sub.walletID)
		svc := newFlowBillingService(t, pool, platform, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_xcurrency_"+suffix, contractID, "", 1_000_000, 0, 0, now)
		_, err := svc.RunUsageIngest(ctx)
		var mismatch *money.CurrencyMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("cross-currency error = %v, want *money.CurrencyMismatchError", err)
		}
		assertFlowWallet(t, ctx, pool, sub.walletID, "500.000000", "0.000000")
		assertNoHolds(t, ctx, pool, sub.walletID)
		assertContractCharges(t, ctx, pool, contractID, 0, "")
		assertBatchStillPending(t, ctx, pool, "nd_flow", "ub_xcurrency_"+suffix)
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_xcurrency_"+suffix)
	})
}

// TestInt_FlowUsageContractKindFailsClosed pins the kind gate at the flow
// ingest boundary: a usage batch referencing a kind-'plan' contract fails
// with ErrContractInvalid at the row-level kind check (before any lock,
// decode or signature work), and a batch referencing a kind-'lease' contract
// fails with ErrContractNotFound because the kind-pinned
// GetTokenContract (kind IN ('flow','plan')) never returns lease rows —
// both with no money movement and the batch left pending.
func TestInt_FlowUsageContractKindFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	platform := newFlowPlatformSigner(t)
	suffix := fmt.Sprintf("flowk_%d", time.Now().UnixNano())

	t.Run("plan_kind", func(t *testing.T) {
		sub := seedFlowBillingFixture(t, ctx, pool, suffix+"_p", "500.00", "3000.00", "10000.00", now)
		// A kind-'plan' contract row (0022: plan requires lease_id NULL).
		// The body content is irrelevant: the row-level kind check fires
		// before decode or signature verification.
		planID := "ct-plan-" + suffix
		mustExecFlow(t, pool, ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, NULL, 'plan', $2, $3, 'cn-gd', $4::jsonb, $5)`,
			planID, sub.walletID, sub.agentID, `{"kind":"plan"}`, make([]byte, 32))
		svc := newFlowBillingService(t, pool, platform, now)
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_plankind_"+suffix, planID, "", 1_000_000, 0, 0, now)
		_, err := svc.RunUsageIngest(ctx)
		if !errors.Is(err, billing.ErrContractInvalid) {
			t.Fatalf("plan-kind error = %v, want ErrContractInvalid", err)
		}
		assertFlowWallet(t, ctx, pool, sub.walletID, "500.000000", "0.000000")
		assertNoHolds(t, ctx, pool, sub.walletID)
		assertContractCharges(t, ctx, pool, planID, 0, "")
		assertBatchStillPending(t, ctx, pool, "nd_flow", "ub_plankind_"+suffix)
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_plankind_"+suffix)
	})

	t.Run("lease_kind", func(t *testing.T) {
		// The settle fixture carries a kind-'lease' contract (with its
		// lease_id): a usage batch referencing it by contract_id must be
		// invisible to the kind-pinned token contract read.
		settleF := seedSettleFixture(t, ctx, pool, suffix+"_l", now)
		svc := newFlowBillingService(t, pool, platform, now)
		leaseContractID := settleF.contractID
		insertFlowUsageBatch(t, ctx, pool, "nd_flow", "ub_leasekind_"+suffix, leaseContractID, "", 1_000_000, 0, 0, now)
		_, err := svc.RunUsageIngest(ctx)
		if !errors.Is(err, billing.ErrContractNotFound) {
			t.Fatalf("lease-kind error = %v, want ErrContractNotFound", err)
		}
		assertFlowWallet(t, ctx, pool, settleF.walletID, "931.000000", "69.000000")
		assertContractCharges(t, ctx, pool, leaseContractID, 0, "")
		assertBatchStillPending(t, ctx, pool, "nd_flow", "ub_leasekind_"+suffix)
		removePendingBatch(t, ctx, pool, "nd_flow", "ub_leasekind_"+suffix)
	})
}
