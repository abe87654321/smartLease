package billing_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

var usageSuffixSeq atomic.Int64

// nextUsageSuffix returns an alphanumeric suffix so seedSettleFixture's
// contract id (ct-<suffix>) satisfies contract.contractIDPattern.
func nextUsageSuffix() string {
	return fmt.Sprintf("%d%d", time.Now().UnixNano(), usageSuffixSeq.Add(1))
}

func cloneLeaseForSameAgent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f settleFixture, newLeaseID string, now time.Time) {
	t.Helper()
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, f.contractID).Scan(&body); err != nil {
		t.Fatalf("query source contract: %v", err)
	}
	var c contract.Contract
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatalf("decode source contract: %v", err)
	}
	newContractID := f.contractID + "b"
	c.ContractID = newContractID
	canonical, err := contract.CanonicalBody(c)
	if err != nil {
		t.Fatalf("canonical cloned contract: %v", err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatalf("hash cloned contract: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (
		id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status,
		period_start, period_end, version, confirmation_id, created_at, period_days
	) VALUES ($1, $2, $3, 'cn-gd', NULL, $4, 'active', 'ok', $5, $6, 0, NULL, $5, 1)`,
		newLeaseID, f.walletID, f.agentID, newContractID, now, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("insert cloned lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`, newContractID, newLeaseID, f.walletID, f.agentID, string(canonical), hash[:]); err != nil {
		t.Fatalf("insert cloned contract: %v", err)
	}
}

func insertUsageBatchRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, batchID, leaseID string, tokensIn, tokensOut, tokensCache int64, start, end time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO usage_batches (
		node_id, batch_id, lease_id, tokens_in, tokens_out, tokens_cache, window_start, window_end
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		nodeID, batchID, leaseID, tokensIn, tokensOut, tokensCache, start, end); err != nil {
		t.Fatalf("insert usage batch: %v", err)
	}
}

func updateUsagePolicy(t *testing.T, ctx context.Context, pool *pgxpool.Pool, policyID string, mutate func(*policy.Policy)) {
	t.Helper()
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM policies WHERE id = $1`, policyID).Scan(&body); err != nil {
		t.Fatalf("query policy: %v", err)
	}
	pol, err := policy.Parse(body)
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	mutate(&pol)
	canonical, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("CanonicalBody policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE policies SET body = $2::jsonb, body_hash = $3 WHERE id = $1`,
		policyID, string(canonical), hash[:]); err != nil {
		t.Fatalf("update policy: %v", err)
	}
}

func usageGateway(t *testing.T, upstreamURL, leaseID, token string, throttled bool) *gateway.Gateway {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "usage-test-gateway"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_usage", UpstreamURL: upstreamURL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:      usageGatewaySink{},
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	sum := sha256.Sum256([]byte(token))
	if err := gw.SetLease(leaseID, [][]byte{sum[:]}, upstreamURL); err != nil {
		t.Fatalf("gateway.SetLease: %v", err)
	}
	gw.SetThrottled(leaseID, throttled)
	return gw
}

type usageGatewaySink struct{}

func (usageGatewaySink) EmitUsageBatch(context.Context, gateway.UsageBatch) error { return nil }

func TestInt_UsageIngestChargesWarnsAndThrottlesGatewayAt100Percent(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 18:00 Asia/Shanghai
	suffix := nextUsageSuffix()
	f := seedSettleFixture(t, ctx, pool, suffix, now)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`)
	}))
	defer upstream.Close()
	const token = "qlk_cn-gd_usage_test_key_0123456789"
	gatewayBefore := usageGateway(t, upstream.URL, f.leaseID, token, false)

	// Batch 1: 20M input tokens * 2 CNY/1M = 40.00 CNY = 80% of the 50 CNY daily cap.
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_1", f.leaseID, 20_000_000, 0, 0, now, now.Add(time.Second))
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest batch1: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("batch1 results = %+v", results)
	}
	r1 := results[0]
	if r1.Priced.ValueString() != "40.00" || r1.Charged.ValueString() != "40.00" ||
		r1.Absorbed.ValueString() != "0.00" || r1.Currency != "CNY" ||
		!strings.HasPrefix(r1.ChargeID, "ch_") || r1.LedgerSeq < 1 || r1.Throttled {
		t.Fatalf("batch1 result = %+v", r1)
	}
	if len(r1.Events) != 1 || r1.Events[0] != "cap.warning" {
		t.Fatalf("batch1 events = %v, want [cap.warning]", r1.Events)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "891.000000", "69.000000")
	var ingested, chargeID string
	var absorbed string
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL, coalesce(charge_id,''), absorbed_amount::text
		FROM usage_batches WHERE node_id = 'nd_usage' AND batch_id = 'ub_1'`).Scan(&ingested, &chargeID, &absorbed); err != nil {
		t.Fatal(err)
	}
	if ingested != "true" || chargeID != r1.ChargeID || absorbed != "0.000000" {
		t.Fatalf("batch1 row ingested=%s charge=%s absorbed=%s", ingested, chargeID, absorbed)
	}
	var chargeKind, chargeAmount string
	var chargeSeq int64
	if err := pool.QueryRow(ctx, `SELECT kind, amount::text, ledger_seq FROM charges WHERE id = $1`, r1.ChargeID).
		Scan(&chargeKind, &chargeAmount, &chargeSeq); err != nil {
		t.Fatal(err)
	}
	if chargeKind != "usage" || chargeAmount != "40.000000" || chargeSeq != r1.LedgerSeq {
		t.Fatalf("charge row = kind %s amount %s seq %d", chargeKind, chargeAmount, chargeSeq)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, r1.LedgerSeq); err != nil {
		t.Fatalf("ledger verify: %v", err)
	}
	var warnEvents, warnAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.warning' AND payload->>'cap' = 'usage_daily'
		AND payload->>'lease_id' = $1 AND payload->>'threshold_percent' = '80' AND payload->>'scope_key' = $2`,
		f.leaseID, "lease:"+f.leaseID+":day:2026-12-18").Scan(&warnEvents); err != nil || warnEvents != 1 {
		t.Fatalf("cap.warning events = %d err=%v", warnEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'cap.warning'`, f.agentID).Scan(&warnAudits); err != nil || warnAudits != 1 {
		t.Fatalf("cap.warning audits = %d err=%v", warnAudits, err)
	}
	var throttled bool
	if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, f.leaseID).Scan(&throttled); err != nil || throttled {
		t.Fatalf("lease throttled after 80%% = %v err=%v", throttled, err)
	}

	// Gateway is not throttled at 80%: request succeeds.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	gatewayBefore.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gateway at 80%% status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Idempotent rerun: no pending batches, no duplicate charge/event/wallet movement.
	results, err = svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 0 {
		t.Fatalf("rerun results=%+v err=%v", results, err)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "891.000000", "69.000000")

	// Batch 2: 6M input = 12.00 priced, but only 10.00 daily cap remains;
	// 2.00 is absorbed, 50.00 total reached, lease is throttled.
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_2", f.leaseID, 6_000_000, 0, 0, now.Add(time.Minute), now.Add(time.Minute+time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("batch2 results=%+v err=%v", results, err)
	}
	r2 := results[0]
	if r2.Priced.ValueString() != "12.00" || r2.Charged.ValueString() != "10.00" ||
		r2.Absorbed.ValueString() != "2.00" || !r2.Throttled {
		t.Fatalf("batch2 result = %+v", r2)
	}
	if len(r2.Events) != 1 || r2.Events[0] != "cap.reached" {
		t.Fatalf("batch2 events = %v, want [cap.reached]", r2.Events)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "881.000000", "69.000000")
	if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, f.leaseID).Scan(&throttled); err != nil || !throttled {
		t.Fatalf("lease throttled at 100%% = %v err=%v", throttled, err)
	}
	var reachedEvents, warningEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.reached' AND payload->>'cap' = 'usage_daily' AND payload->>'lease_id' = $1`, f.leaseID).Scan(&reachedEvents); err != nil || reachedEvents != 1 {
		t.Fatalf("cap.reached events = %d err=%v", reachedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.warning' AND payload->>'lease_id' = $1`, f.leaseID).Scan(&warningEvents); err != nil || warningEvents != 1 {
		t.Fatalf("cap.warning duplicated = %d err=%v", warningEvents, err)
	}

	// 100% -> throttled gateway returns 429 CAP_REACHED before upstream.
	gatewayAfter := usageGateway(t, upstream.URL, f.leaseID, token, throttled)
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	gatewayAfter.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("gateway at 100%% status=%d body=%s, want 429", rec.Code, rec.Body.String())
	}
	var errResp apierr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.Error.Code != apierr.CodeCapReached {
		t.Fatalf("throttled gateway error = %+v err=%v", errResp, err)
	}

	// Batch 3: cap remaining is zero -> whole 10.00 is absorbed, no charge row.
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_3", f.leaseID, 5_000_000, 0, 0, now.Add(2*time.Minute), now.Add(2*time.Minute+time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("batch3 results=%+v err=%v", results, err)
	}
	r3 := results[0]
	if r3.Priced.ValueString() != "10.00" || !r3.Charged.IsZero() || r3.Absorbed.ValueString() != "10.00" ||
		r3.ChargeID != "" || !r3.Throttled || len(r3.Events) != 0 {
		t.Fatalf("batch3 result = %+v", r3)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "881.000000", "69.000000")
	if err := pool.QueryRow(ctx, `SELECT coalesce(charge_id,''), absorbed_amount::text FROM usage_batches WHERE batch_id = 'ub_3'`).Scan(&chargeID, &absorbed); err != nil || chargeID != "" || absorbed != "10.000000" {
		t.Fatalf("batch3 row charge=%q absorbed=%s err=%v", chargeID, absorbed, err)
	}
	var usageCharges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1 AND kind = 'usage'`, f.leaseID).Scan(&usageCharges); err != nil || usageCharges != 2 {
		t.Fatalf("usage charge rows = %d err=%v, want 2", usageCharges, err)
	}

	// Next local day (2026-12-19 00:05 Asia/Shanghai = 2026-12-18 16:05 UTC):
	// the daily cap resets, throttle clears, and new usage is charged normally.
	now = time.Date(2026, 12, 18, 16, 5, 0, 0, time.UTC)
	if _, err := svc.RunUsageIngest(ctx); err != nil {
		t.Fatalf("next-day RunUsageIngest: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, f.leaseID).Scan(&throttled); err != nil || throttled {
		t.Fatalf("lease throttled after local day rollover = %v err=%v", throttled, err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_4", f.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("batch4 results=%+v err=%v", results, err)
	}
	if results[0].Charged.ValueString() != "2.00" || results[0].Absorbed.ValueString() != "0.00" || results[0].Throttled {
		t.Fatalf("batch4 result = %+v", results[0])
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "879.000000", "69.000000")
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, results[0].LedgerSeq); err != nil {
		t.Fatalf("ledger verify after batch4: %v", err)
	}
}

func TestInt_UsageIngestMonthlySpendCapAndWalletBalanceAbsorption(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	suffix := nextUsageSuffix()
	f := seedSettleFixture(t, ctx, pool, suffix, now)
	updateUsagePolicy(t, ctx, pool, f.policyID, func(p *policy.Policy) {
		p.Caps.SpendPerMonthMax = "100.00"
	})
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// A second active lease of the same agent shares the agent-scoped monthly
	// cap; it must be throttled too and must not duplicate monthly cap events.
	secondLeaseID := "ls_second_" + suffix
	cloneLeaseForSameAgent(t, ctx, pool, f, secondLeaseID, now)

	// Monthly spend starts at the open hold (69.00). Batch 1 = 15.00 -> mtd 84.00
	// (84% >= 80%) => monthly cap.warning, not throttled.
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_m1", f.leaseID, 7_500_000, 0, 0, now, now.Add(time.Second))
	results, err := svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("batch m1 results=%+v err=%v", results, err)
	}
	if results[0].Charged.ValueString() != "15.00" || results[0].Throttled || len(results[0].Events) != 1 || results[0].Events[0] != "cap.warning" {
		t.Fatalf("batch m1 = %+v", results[0])
	}
	var monthlyWarn, dailyWarn int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.warning' AND payload->>'cap' = 'monthly_spend'
		AND payload->>'agent_id' = $1 AND payload->>'scope_key' = $2`, f.agentID, "agent:"+f.agentID+":month:2026-12").Scan(&monthlyWarn); err != nil || monthlyWarn != 1 {
		t.Fatalf("monthly cap.warning = %d err=%v", monthlyWarn, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.warning' AND payload->>'cap' = 'usage_daily' AND payload->>'lease_id' = $1`, f.leaseID).Scan(&dailyWarn); err != nil || dailyWarn != 0 {
		t.Fatalf("unexpected daily warning = %d err=%v", dailyWarn, err)
	}

	// Batch 2 = 16.00 -> mtd 100.00 reached; only 16.00 monthly room remains.
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_m2", f.leaseID, 8_000_000, 0, 0, now.Add(time.Minute), now.Add(time.Minute+time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("batch m2 results=%+v err=%v", results, err)
	}
	if results[0].Charged.ValueString() != "16.00" || results[0].Absorbed.ValueString() != "0.00" || !results[0].Throttled ||
		len(results[0].Events) != 1 || results[0].Events[0] != "cap.reached" {
		t.Fatalf("batch m2 = %+v", results[0])
	}
	var monthlyReached int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.reached' AND payload->>'cap' = 'monthly_spend' AND payload->>'agent_id' = $1`, f.agentID).Scan(&monthlyReached); err != nil || monthlyReached != 1 {
		t.Fatalf("monthly cap.reached = %d err=%v", monthlyReached, err)
	}
	// Both leases of the agent are throttled; monthly events remain deduped.
	for _, leaseID := range []string{f.leaseID, secondLeaseID} {
		var flag bool
		if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, leaseID).Scan(&flag); err != nil || !flag {
			t.Fatalf("lease %s throttled at monthly cap = %v err=%v", leaseID, flag, err)
		}
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.warning' AND payload->>'cap' = 'monthly_spend' AND payload->>'agent_id' = $1`, f.agentID).Scan(&monthlyWarn); err != nil || monthlyWarn != 1 {
		t.Fatalf("monthly cap.warning after multi-lease = %d err=%v", monthlyWarn, err)
	}
	// Batch 3 priced 40.00, but both daily/monthly remaining caps are below 40
	// (daily remaining 19.00, monthly remaining 0) -> absorbed without charge.
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_m3", f.leaseID, 20_000_000, 0, 0, now.Add(2*time.Minute), now.Add(2*time.Minute+time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("batch m3 results=%+v err=%v", results, err)
	}
	if !results[0].Charged.IsZero() || results[0].Absorbed.ValueString() != "40.00" || !results[0].Throttled {
		t.Fatalf("batch m3 = %+v", results[0])
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "900.000000", "69.000000")

	// Wallet balance absorption: a second fixture with only 5.00 available
	// charges at most 5.00 and absorbs the rest without failing the CHECK.
	suffix2 := nextUsageSuffix()
	f2 := seedSettleFixture(t, ctx, pool, suffix2, now)
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 5, held = 69 WHERE id = $1`, f2.walletID); err != nil {
		t.Fatal(err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_w1", f2.leaseID, 5_000_000, 0, 0, now, now.Add(time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("wallet absorption RunUsageIngest: %v", err)
	}
	var found bool
	for _, r := range results {
		if r.LeaseID != f2.leaseID {
			continue
		}
		found = true
		if r.Priced.ValueString() != "10.00" || r.Charged.ValueString() != "5.00" || r.Absorbed.ValueString() != "5.00" || r.Throttled {
			t.Fatalf("wallet absorption result = %+v", r)
		}
	}
	if !found {
		t.Fatal("wallet absorption batch not processed")
	}
	assertSettleWallet(t, ctx, pool, f2.walletID, "0.000000", "69.000000")

	// Local month rollover: monthly cap resets at 2027-01-01 00:00 Asia/Shanghai
	// (= 2026-12-31 16:00 UTC), clearing the throttle.
	now = time.Date(2026, 12, 31, 16, 5, 0, 0, time.UTC)
	if _, err := svc.RunUsageIngest(ctx); err != nil {
		t.Fatalf("local month rollover ingest: %v", err)
	}
	for _, leaseID := range []string{f.leaseID, secondLeaseID} {
		var throttled bool
		if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, leaseID).Scan(&throttled); err != nil || throttled {
			t.Fatalf("lease %s throttled after local month rollover = %v err=%v", leaseID, throttled, err)
		}
	}
	insertUsageBatchRow(t, ctx, pool, "nd_usage", "ub_m4", f.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("post-rollover batch: %v", err)
	}
	found = false
	for _, r := range results {
		if r.LeaseID == f.leaseID && r.BatchID == "ub_m4" {
			found = true
			if r.Charged.ValueString() != "2.00" || r.Throttled {
				t.Fatalf("post-rollover batch result = %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("post-rollover batch not processed")
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "898.000000", "69.000000")
}

func TestInt_UsageIngestConcurrentWorkersChargeOnce(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	suffix := nextUsageSuffix()
	f := seedSettleFixture(t, ctx, pool, suffix, now)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_race", "ub_race", f.leaseID, 20_000_000, 0, 0, now, now.Add(time.Second))
	var wg sync.WaitGroup
	resultsCh := make(chan []billing.UsageIngestResult, 2)
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.RunUsageIngest(ctx)
			if err != nil {
				errCh <- err
				return
			}
			resultsCh <- res
		}()
	}
	wg.Wait()
	close(errCh)
	close(resultsCh)
	for err := range errCh {
		t.Fatalf("concurrent RunUsageIngest: %v", err)
	}
	total := 0
	for res := range resultsCh {
		total += len(res)
	}
	if total != 1 {
		t.Fatalf("concurrent processed batch count = %d, want exactly 1", total)
	}
	var charges, ledgerRows, audits, events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1 AND kind = 'usage'`, f.leaseID).Scan(&charges); err != nil || charges != 1 {
		t.Fatalf("usage charges = %d err=%v", charges, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.usage'`, f.leaseID).Scan(&ledgerRows); err != nil || ledgerRows != 1 {
		t.Fatalf("billing.usage ledger rows = %d err=%v", ledgerRows, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'billing.usage'`, f.agentID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("billing.usage audits = %d err=%v", audits, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'cap.warning' AND payload->>'lease_id' = $1`, f.leaseID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("cap.warning events = %d err=%v", events, err)
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "891.000000", "69.000000")
}

func TestInt_UsageIngestZeroCapDisabledUsageAndFuturePrice(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)

	// Zero daily cap end-to-end: fully absorbed, cap.reached, throttled.
	suffix := nextUsageSuffix()
	f := seedSettleFixture(t, ctx, pool, suffix, now)
	updateUsagePolicy(t, ctx, pool, f.policyID, func(p *policy.Policy) {
		p.Caps.UsagePerLeasePerDayMax = "0.00"
	})
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_zero", "ub_zero", f.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	results, err := svc.RunUsageIngest(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("zero cap results=%+v err=%v", results, err)
	}
	if results[0].Priced.ValueString() != "2.00" || !results[0].Charged.IsZero() || results[0].Absorbed.ValueString() != "2.00" ||
		!results[0].Throttled || len(results[0].Events) != 1 || results[0].Events[0] != "cap.reached" {
		t.Fatalf("zero cap result = %+v", results[0])
	}
	assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
	var throttleFlag bool
	if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, f.leaseID).Scan(&throttleFlag); err != nil || !throttleFlag {
		t.Fatalf("zero cap lease throttled=%v err=%v", throttleFlag, err)
	}
	// Raising the policy cap clears the throttle on the next tick without new usage.
	updateUsagePolicy(t, ctx, pool, f.policyID, func(p *policy.Policy) {
		p.Caps.UsagePerLeasePerDayMax = "50.00"
	})
	if _, err := svc.RunUsageIngest(ctx); err != nil {
		t.Fatalf("policy raise ingest: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT usage_throttled FROM leases WHERE id = $1`, f.leaseID).Scan(&throttleFlag); err != nil || throttleFlag {
		t.Fatalf("lease throttled after policy cap raise = %v err=%v", throttleFlag, err)
	}

	// usage.enabled=false: batch ingested with zero charge/absorption and no
	// ledger/charge rows.
	suffixDisabled := nextUsageSuffix()
	fOff := seedSettleFixture(t, ctx, pool, suffixDisabled, now)
	updateFixtureContract(t, ctx, pool, fOff, func(c *contract.Contract) {
		c.Pricing.Usage.Enabled = false
		c.Pricing.Usage.PriceRef = ""
	})
	insertUsageBatchRow(t, ctx, pool, "nd_off", "ub_off", fOff.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("disabled usage ingest: %v", err)
	}
	foundOff := false
	for _, r := range results {
		if r.BatchID == "ub_off" {
			foundOff = true
			if !r.Priced.IsZero() || !r.Charged.IsZero() || !r.Absorbed.IsZero() || r.ChargeID != "" || r.Throttled {
				t.Fatalf("disabled usage result = %+v", r)
			}
		}
	}
	if !foundOff {
		t.Fatal("disabled usage batch not processed")
	}
	var offCharges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, fOff.leaseID).Scan(&offCharges); err != nil || offCharges != 0 {
		t.Fatalf("disabled usage charges = %d err=%v", offCharges, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, fOff.leaseID).Scan(&offCharges); err != nil || offCharges != 0 {
		t.Fatalf("disabled usage ledger rows = %d err=%v", offCharges, err)
	}

	// Pinned usage price not yet valid at ingest time fails closed.
	futureNow := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	suffixFuture := nextUsageSuffix()
	fFuture := seedSettleFixture(t, ctx, pool, suffixFuture, futureNow)
	futureSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return futureNow }})
	if err != nil {
		t.Fatal(err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_future", "ub_future_price", fFuture.leaseID, 1_000_000, 0, 0, futureNow, futureNow.Add(time.Second))
	if _, err := futureSvc.RunUsageIngest(ctx); !errors.Is(err, billing.ErrContractInvalid) {
		t.Fatalf("future usage price error = %v, want ErrContractInvalid", err)
	}
	var futureIngested bool
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL FROM usage_batches WHERE batch_id = 'ub_future_price'`).Scan(&futureIngested); err != nil || futureIngested {
		t.Fatalf("future-price batch ingested=%v err=%v, want pending", futureIngested, err)
	}
	assertSettleWallet(t, ctx, pool, fFuture.walletID, "931.000000", "69.000000")
}

func TestInt_UsageIngestRejectsTamperedContractPolicyAndInvalidBatches(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	run := func(suffix string) (settleFixture, *billing.Service) {
		f := seedSettleFixture(t, ctx, pool, suffix, now)
		svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return f, svc
	}
	assertPending := func(f settleFixture, batchID string) {
		t.Helper()
		var ingested bool
		if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL FROM usage_batches WHERE batch_id = $1`, batchID).Scan(&ingested); err != nil {
			t.Fatal(err)
		}
		if ingested {
			t.Fatalf("invalid batch %s was marked ingested", batchID)
		}
		assertSettleWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
	}

	// Usage price ref for another region.
	f1, svc1 := run(nextUsageSuffix())
	updateFixtureContract(t, ctx, pool, f1, func(c *contract.Contract) {
		c.Pricing.Usage.PriceRef = "usage-us-east-dsv41f-2026-12"
	})
	insertUsageBatchRow(t, ctx, pool, "nd_bad", "ub_bad1", f1.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	if _, err := svc1.RunUsageIngest(ctx); err == nil {
		t.Fatal("RunUsageIngest accepted usage price from another region")
	}
	assertPending(f1, "ub_bad1")

	// Tampered policy body without matching body_hash.
	f2, svc2 := run(nextUsageSuffix())
	if _, err := pool.Exec(ctx, `UPDATE policies SET body = jsonb_set(body, '{caps,usage_per_lease_per_day_max}', '"100000.00"') WHERE id = $1`, f2.policyID); err != nil {
		t.Fatal(err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_bad", "ub_bad2", f2.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	if _, err := svc2.RunUsageIngest(ctx); err == nil {
		t.Fatal("RunUsageIngest accepted tampered policy body")
	}
	assertPending(f2, "ub_bad2")

	// Tampered contract body (hash mismatch).
	f3, svc3 := run(nextUsageSuffix())
	var body []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, f3.contractID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(body), `"DeepSeek-V4.1-Flash"`, `"Qwen3-32B"`, 1)
	if _, err := pool.Exec(ctx, `UPDATE contracts SET body = $2::jsonb WHERE id = $1`, f3.contractID, tampered); err != nil {
		t.Fatal(err)
	}
	insertUsageBatchRow(t, ctx, pool, "nd_bad", "ub_bad3", f3.leaseID, 1_000_000, 0, 0, now, now.Add(time.Second))
	if _, err := svc3.RunUsageIngest(ctx); err == nil {
		t.Fatal("RunUsageIngest accepted tampered contract body")
	}
	assertPending(f3, "ub_bad3")

	// Negative token counts inserted directly are rejected fail-closed.
	f4, svc4 := run(nextUsageSuffix())
	insertUsageBatchRow(t, ctx, pool, "nd_bad", "ub_bad4", f4.leaseID, -1, 0, 0, now, now.Add(time.Second))
	if _, err := svc4.RunUsageIngest(ctx); !errors.Is(err, billing.ErrInvalidInput) {
		t.Fatalf("negative tokens error = %v, want ErrInvalidInput", err)
	}
	assertPending(f4, "ub_bad4")
}
