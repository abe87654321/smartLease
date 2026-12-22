package tokenflow_test

// Plan contract unit tests (B2-04, DESIGN.md §4.1): plan term input
// validation, and the purchase-at-sign one-transaction write shape — catalog
// price recompute and match, cap re-check (per-lease, monthly, balance),
// wallet debit, plan_purchase charge (window_start = window_end = sign time),
// billing.plan_purchase ledger anchor, plan_quotas insert and the guarded
// signature update, with both events — no hold, no money before every check
// passes. No database: the transaction is recorded in memory (recordingTx
// from sessions_test.go).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// TestCreatePlanInputValidation pins the plan term bounds checked before any
// database access (fail fast with ErrInvalidInput -> 400).
func TestCreatePlanInputValidation(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	valid := tokenflow.PlanCreateInput{
		AgentID: "ag_1", WalletID: "w_1", Region: "cn-gd", RecipeID: "rc-12",
		QuotaIn: 1_000_000, QuotaOut: 1_000_000, QuotaCache: 0,
		ValidDays: 30, MaxConcurrency: 4, MaxContext: 300000, OverflowPolicy: tokencontract.OverflowFlow,
	}
	mutate := map[string]func(*tokenflow.PlanCreateInput){
		"missing agent":      func(in *tokenflow.PlanCreateInput) { in.AgentID = "" },
		"missing wallet":     func(in *tokenflow.PlanCreateInput) { in.WalletID = "" },
		"missing region":     func(in *tokenflow.PlanCreateInput) { in.Region = "" },
		"missing recipe":     func(in *tokenflow.PlanCreateInput) { in.RecipeID = "" },
		"quota_in zero":      func(in *tokenflow.PlanCreateInput) { in.QuotaIn = 0 },
		"quota_out zero":     func(in *tokenflow.PlanCreateInput) { in.QuotaOut = 0 },
		"quota_cache neg":    func(in *tokenflow.PlanCreateInput) { in.QuotaCache = -1 },
		"quota_in too big":   func(in *tokenflow.PlanCreateInput) { in.QuotaIn = 1_000_000_000_001 },
		"valid_days zero":    func(in *tokenflow.PlanCreateInput) { in.ValidDays = 0 },
		"valid_days too big": func(in *tokenflow.PlanCreateInput) { in.ValidDays = 366 },
		"concurrency zero":   func(in *tokenflow.PlanCreateInput) { in.MaxConcurrency = 0 },
		"concurrency big":    func(in *tokenflow.PlanCreateInput) { in.MaxConcurrency = 1025 },
		"context zero":       func(in *tokenflow.PlanCreateInput) { in.MaxContext = 0 },
		"bad overflow":       func(in *tokenflow.PlanCreateInput) { in.OverflowPolicy = "bounce" },
	}
	for name, m := range mutate {
		t.Run(name, func(t *testing.T) {
			in := valid
			m(&in)
			// The stub beginner fails Begin, so a non-ErrInvalidInput result
			// proves validation did not run before the transaction.
			svc := newSessionUnitService(t, stubTxBeginner{}, nil, nil, nil, now)
			if _, err := svc.CreatePlan(ctx, in); !errors.Is(err, tokenflow.ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
}

const planPolicyJSON = `{"agent":"ag_1","version":1,"currency":"CNY","caps":{"spend_per_lease_max":%q,"spend_per_month_max":%q,"usage_per_lease_per_day_max":"1000.00","max_concurrent_leases":2},"renewal":{"mode":"off","renew_period_days":1,"max_cost_per_renewal":"0.00"}}`

// planSignFixture wires a recorded transaction around a real kind-plan
// contract for the seeded catalog (cn-gd / rc-12 / DeepSeek, exact price
// 500.00 CNY for 200M in / 10M out / 40M cache): one draft plan contract
// (ct_1), its wallet (w_1), agent (ag_1) and approved policy, plus the
// canned rows the sign transaction reads (caps sums, the guarded debit,
// the ledger tail).
type planSignFixture struct {
	svc       *tokenflow.Service
	tx        *recordingTx
	c         tokencontract.TokenContract
	price     money.Amount
	lesseeSig string
	agentPriv ed25519.PrivateKey
	now       time.Time
}

func newPlanSignFixture(t *testing.T, perLease, monthly, walletBalance, monthlyCharges string) *planSignFixture {
	t.Helper()
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	catalog := pricing.DefaultCatalog()
	workload, err := catalog.ValidateFlowWorkload("cn-gd", "rc-12", "", 0, 0)
	if err != nil {
		t.Fatalf("ValidateFlowWorkload: %v", err)
	}
	usageRef, err := catalog.FlowUsagePriceRef("cn-gd", workload.Model, now)
	if err != nil {
		t.Fatalf("FlowUsagePriceRef: %v", err)
	}
	price, err := catalog.PlanPrice("cn-gd", workload.Model, "rc-12", 200_000_000, 10_000_000, 40_000_000)
	if err != nil {
		t.Fatalf("PlanPrice: %v", err)
	}
	if price.ValueString() != "500.00" {
		t.Fatalf("seeded catalog price = %s, want 500.00", price.ValueString())
	}
	benchmark, err := catalog.PlanBenchmark("cn-gd", "rc-12", workload.BenchmarkID)
	if err != nil {
		t.Fatalf("PlanBenchmark: %v", err)
	}
	minDecode, err := contract.DecimalFromStringPlain(benchmark.DecodeTokS.String())
	if err != nil {
		t.Fatalf("decode floor: %v", err)
	}
	maxTTFT, err := contract.DecimalFromStringPlain(benchmark.TtftMs.String())
	if err != nil {
		t.Fatalf("ttft floor: %v", err)
	}
	if benchmark.DecodeTokS.String() != "52" || benchmark.TtftMs.String() != "1500" {
		t.Fatalf("seeded benchmark floors = %s / %s, want 52 / 1500", benchmark.DecodeTokS, benchmark.TtftMs)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tokencontract.BuildPlan(tokencontract.PlanBuildInput{
		BuildInput: tokencontract.BuildInput{
			ContractID: "ct_1",
			Region:     "cn-gd",
			Parties: tokencontract.Parties{
				Wallet: "w_1", Agent: "ag_1",
				AgentKeyFP: auth.KeyFingerprint(agentPub), Platform: contract.Platform,
			},
			Authorization: tokencontract.Authorization{
				PolicyRef: "pol_1", PolicyVersion: 1,
				PolicyHash: "sha256:" + strings.Repeat("00", 32),
				ApprovedBy: "human_token (passkey) 2026-12-20T12:00:00+08:00",
			},
			Workload: tokencontract.Workload{
				Model:         workload.Model,
				Quant:         workload.Quant,
				Engine:        workload.Engine,
				RecipeID:      workload.RecipeID,
				EngineImage:   workload.EngineImage,
				EngineVersion: workload.EngineVersion,
				CtxIn:         workload.CtxIn,
				CtxOut:        workload.CtxOut,
				BenchmarkID:   workload.BenchmarkID,
			},
			UsagePriceRef: usageRef,
		},
		Plan: tokencontract.Plan{
			Quota:          tokencontract.Quota{In: 200_000_000, Out: 10_000_000, Cache: 40_000_000},
			ValidDays:      30,
			MaxConcurrency: 4,
			MaxContext:     workload.CtxIn,
			Price:          price,
			OverflowPolicy: tokencontract.OverflowFlow,
			ThroughputGuarantee: tokencontract.ThroughputGuarantee{
				BenchmarkID:   benchmark.ID,
				MinDecodeTokS: minDecode,
				MaxTTFTMs:     maxTTFT,
				CreditTiers:   tokencontract.StandardCreditTiers,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	hash, err := tokencontract.Hash(c)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	body, err := tokencontract.CanonicalBody(c)
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	lesseeSig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPriv, hash[:]))
	pol, err := policy.Parse([]byte(fmt.Sprintf(planPolicyJSON, perLease, monthly)))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	polBody, polHash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("policy.CanonicalBody: %v", err)
	}
	tx := &recordingTx{rows: []pgx.Row{
		planContractRow("ct_1", "w_1", "ag_1", body, hash),
		planWalletRow("w_1", "u_1", "cn-gd", "CNY", walletBalance),
		planAgentRow("ag_1", "w_1", auth.KeyFingerprint(agentPub), agentPub, "active", "u_1", "cn-gd", "CNY"),
		planPolicyRow("pol_1", 1, "ag_1", polBody, polHash, now),
		queuedRow{cols: []any{monthlyCharges}},                     // GetCapsMonthlyCharges
		queuedRow{cols: []any{"0.00"}},                             // GetCapsOpenHolds
		planWalletRow("w_1", "u_1", "cn-gd", "CNY", walletBalance), // ChargeWalletBalance RETURNING
		queuedRow{cols: []any{true}},                               // RegionExists
		queuedRow{err: pgx.ErrNoRows},                              // GetLastLedgerEntry (genesis)
	}}
	svc := newSessionUnitService(t, recordingBeginner{tx}, nil, nil, nil, now)
	return &planSignFixture{svc: svc, tx: tx, c: c, price: price, lesseeSig: lesseeSig, agentPriv: agentPriv, now: now}
}

// planContractRow is a signed-pending (all-NULL signatures) plan contract row.
func planContractRow(id, walletID, agentID string, body []byte, hash [32]byte) queuedRow {
	return queuedRow{cols: []any{
		id, tokencontract.KindPlan, pgtype.Text{}, walletID, agentID, "cn-gd",
		body, hash[:], []byte(nil), []byte(nil), pgtype.Int8{},
	}}
}

func planWalletRow(id, userID, regionID, currency, balance string) queuedRow {
	return queuedRow{cols: []any{id, userID, regionID, currency, balance, "0.00"}}
}

func planAgentRow(id, walletID, keyFP string, pub ed25519.PublicKey, status, userID, regionID, currency string) queuedRow {
	return queuedRow{cols: []any{id, walletID, "plan agent", keyFP, []byte(pub), status, userID, regionID, currency}}
}

func planPolicyRow(id string, version int32, agentID string, body []byte, hash [32]byte, approvedAt time.Time) queuedRow {
	return queuedRow{cols: []any{id, version, agentID, body, hash[:], pgtype.Timestamptz{Time: approvedAt, Valid: true}}}
}

// TestSignPlanPurchaseOneShotUnit pins the one-transaction purchase
// (DESIGN.md §4.1): nothing is written before the checks pass, the wallet is
// debited exactly once by the catalog-recomputed price, and the charge,
// ledger anchor, plan_quotas row, signatures and both events commit
// together.
func TestSignPlanPurchaseOneShotUnit(t *testing.T) {
	ctx := context.Background()
	f := newPlanSignFixture(t, "1000.00", "10000.00", "1000.00", "0.00")
	validUntil := f.now.AddDate(0, 0, 30)

	res, err := f.svc.Sign(ctx, tokenflow.SignInput{
		ContractID: "ct_1", AgentID: "ag_1", WalletID: "w_1", LesseeSig: f.lesseeSig,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if res.State != tokenflow.StateSigned || res.LedgerSeq != 1 {
		t.Fatalf("sign result = %+v, want signed with ledger seq 1", res)
	}
	// The response carries the just-purchased plan state.
	ps := res.PlanState
	if ps == nil {
		t.Fatal("sign result has no plan state")
	}
	if ps.QuotaInTotal != 200_000_000 || ps.QuotaInRemaining != 200_000_000 ||
		ps.QuotaOutTotal != 10_000_000 || ps.QuotaOutRemaining != 10_000_000 ||
		ps.QuotaCacheTotal != 40_000_000 || ps.QuotaCacheRemaining != 40_000_000 {
		t.Fatalf("plan state quotas = %+v", ps)
	}
	if !ps.ValidUntil.Equal(validUntil) || !ps.PurchasedAt.Equal(f.now) || ps.Throttled ||
		ps.OverflowPolicy != "flow" || ps.MaxConcurrency != 4 || ps.MaxContext != 300000 {
		t.Fatalf("plan state = %+v", ps)
	}
	if ps.Guarantee == nil || ps.Guarantee.WindowMinutes != 60 ||
		ps.Guarantee.MinDecodeTokS != "52" || ps.Guarantee.MaxTTFTMs != "1500" {
		t.Fatalf("plan state guarantee = %+v", ps.Guarantee)
	}
	if res.Contract.Signatures == nil || res.Contract.Signatures.Lessor.Alg != "ed25519" ||
		res.Contract.Signatures.Ledger == nil || res.Contract.Signatures.Ledger.Seq != 1 {
		t.Fatalf("signatures = %+v", res.Contract.Signatures)
	}

	// The whole purchase is ONE committed transaction (17 statements):
	// contract lock, wallet lock, agent lock, policy lock, cap reads, the
	// guarded debit, region check, advisory lock, ledger tail, ledger insert,
	// charge, plan_quotas, guarded signature update, both events, audit.
	if len(f.tx.sqls) != 17 || !f.tx.commit {
		t.Fatalf("transaction = %d statements committed=%v, want 17 committed:\n%v", len(f.tx.sqls), f.tx.commit, f.tx.sqls)
	}
	idx := func(frag string) int {
		for i, s := range f.tx.sqls {
			if strings.Contains(s, frag) {
				return i
			}
		}
		t.Fatalf("statement %q not found in %v", frag, f.tx.sqls)
		return -1
	}
	for frag, want := range map[string]int{
		"FROM contracts":             0,
		"SET balance = balance -":    6,
		"INSERT INTO ledger_entries": 10,
		"INSERT INTO charges":        11,
		"INSERT INTO plan_quotas":    12,
		"SET lessee_sig = $2":        13,
		"INSERT INTO events":         14,
		"INSERT INTO audit_log":      16,
	} {
		if got := idx(frag); got != want {
			t.Errorf("statement %q at index %d, want %d:\n%v", frag, got, want, f.tx.sqls)
		}
	}
	// The debit: exactly the catalog price, guarded by the SQL balance check.
	debited := f.tx.args[6]
	if debited[0] != "w_1" || debited[1] != "500.00" {
		t.Fatalf("ChargeWalletBalance args = %v, want w_1 / 500.00", debited)
	}
	// The ledger anchor: the plan purchase kind, ref'd to the contract.
	entry := f.tx.args[10]
	if entry[0] != "cn-gd" || entry[1] != int64(1) || entry[2] != tokenflow.LedgerPlanPurchase || entry[3] != "ct_1" {
		t.Fatalf("ledger entry args = %v, want cn-gd / 1 / billing.plan_purchase / ct_1", entry[:4])
	}
	// The ledger body carries the plan terms of the purchase
	// (IMPLEMENTATION.md §6.13: price, currency, quota, valid_days,
	// overflow_policy) — money as exact decimal strings.
	body, ok := entry[7].(string)
	if !ok {
		t.Fatalf("ledger entry body type = %T, want string", entry[7])
	}
	for _, frag := range []string{
		`"contract_id":"ct_1"`, `"charge_id":"`, `"kind":"plan_purchase"`,
		`"amount":"500.00"`, `"currency":"CNY"`,
		`"quota_in":200000000`, `"quota_out":10000000`, `"quota_cache":40000000`,
		`"valid_days":30`, `"overflow_policy":"flow"`,
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("ledger body %s missing %q", body, frag)
		}
	}
	// The charge: kind plan_purchase, point-in-time window (start = end),
	// exactly-one owner (contract, no lease), exact decimal amount.
	charge := f.tx.args[11]
	if charge[1] != (pgtype.Text{}) || charge[2] != "plan_purchase" || charge[3] != "CNY" ||
		charge[4] != (pgtype.Timestamptz{Time: f.now, Valid: true}) ||
		charge[5] != (pgtype.Timestamptz{Time: f.now, Valid: true}) ||
		charge[6] != int64(1) || charge[7] != (pgtype.Text{String: "ct_1", Valid: true}) ||
		charge[8] != "500.00" {
		t.Fatalf("charge args = %v", charge)
	}
	// The plan_quotas row: totals start equal to remaining, lifetime from
	// sign time, guarantee floors as exact decimal strings.
	pqArgs := f.tx.args[12]
	if pqArgs[0] != "ct_1" || pqArgs[1] != int64(200_000_000) || pqArgs[2] != int64(10_000_000) ||
		pqArgs[3] != int64(40_000_000) || pqArgs[4] != int64(200_000_000) || pqArgs[5] != int64(10_000_000) ||
		pqArgs[6] != int64(40_000_000) ||
		pqArgs[7] != (pgtype.Timestamptz{Time: validUntil, Valid: true}) ||
		pqArgs[8] != int32(4) || pqArgs[9] != int32(300000) || pqArgs[10] != "flow" ||
		pqArgs[11] != "500.00" || pqArgs[12] != "CNY" ||
		pqArgs[13] != (pgtype.Timestamptz{Time: f.now, Valid: true}) ||
		pqArgs[14] != int32(60) || pqArgs[15] != "52" || pqArgs[16] != "1500" {
		t.Fatalf("plan_quotas args = %v", pqArgs)
	}
	// The guarded signature update carries both raw signatures and the
	// ledger anchor.
	signedArgs := f.tx.args[13]
	if signedArgs[0] != "ct_1" ||
		len(signedArgs[1].([]byte)) != ed25519.SignatureSize ||
		len(signedArgs[2].([]byte)) != ed25519.SignatureSize ||
		signedArgs[3] != (pgtype.Int8{Int64: 1, Valid: true}) {
		t.Fatalf("signature update args = %v", signedArgs)
	}
	// Both events, plan.signed first, then token_contract.signed (DESIGN §4.1).
	if f.tx.args[14][1] != tokenflow.EventPlanSigned || f.tx.args[15][1] != tokenflow.EventSigned {
		t.Fatalf("event types = %v / %v, want plan.signed then token_contract.signed",
			f.tx.args[14][1], f.tx.args[15][1])
	}
	// The audit records the plan.signed action with the ledger anchor.
	audit := f.tx.args[16]
	if audit[2] != tokenflow.EventPlanSigned ||
		audit[4] != (pgtype.Text{String: tokenflow.StateSigned, Valid: true}) ||
		audit[5] != (pgtype.Int8{Int64: 1, Valid: true}) {
		t.Fatalf("audit args = %v", audit)
	}
	// No hold anywhere in the transaction (DESIGN.md §4.1: no hold).
	for i, s := range f.tx.sqls {
		if strings.Contains(s, "INSERT INTO holds") || strings.Contains(s, "UPDATE holds") {
			t.Fatalf("statement %d touches holds: %q", i, s)
		}
	}
}

// noMoneyWritten fails the test when a failed sign left any money row behind
// (hard rule 2: caps are enforced in the transaction that writes the money —
// a failed purchase writes NOTHING).
func noMoneyWritten(t *testing.T, f *planSignFixture) {
	t.Helper()
	for _, frag := range []string{
		"SET balance = balance",
		"INSERT INTO charges",
		"INSERT INTO plan_quotas",
		"INSERT INTO ledger_entries",
		"SET lessee_sig = $2",
	} {
		for i, s := range f.tx.sqls {
			if strings.Contains(s, frag) {
				t.Fatalf("failed sign wrote %q (statement %d)", frag, i)
			}
		}
	}
	if f.tx.commit {
		t.Fatal("failed sign committed a transaction")
	}
}

// TestSignPlanPurchaseFailClosed pins that every failing check stops the
// purchase with ZERO money movement: the per-lease cap, the monthly cap, the
// wallet balance and the catalog price match.
func TestSignPlanPurchaseFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("over per-lease cap", func(t *testing.T) {
		f := newPlanSignFixture(t, "100.00", "10000.00", "1000.00", "0.00")
		_, err := f.svc.Sign(ctx, tokenflow.SignInput{
			ContractID: "ct_1", AgentID: "ag_1", WalletID: "w_1", LesseeSig: f.lesseeSig,
		})
		if !errors.Is(err, caps.ErrOverPerLeaseCap) {
			t.Fatalf("err = %v, want ErrOverPerLeaseCap", err)
		}
		noMoneyWritten(t, f)
	})

	t.Run("over monthly cap with month-to-date charges", func(t *testing.T) {
		// Month-to-date 200.00 + price 500.00 = 700.00 > monthly cap 600.00.
		f := newPlanSignFixture(t, "1000.00", "600.00", "1000.00", "200.00")
		_, err := f.svc.Sign(ctx, tokenflow.SignInput{
			ContractID: "ct_1", AgentID: "ag_1", WalletID: "w_1", LesseeSig: f.lesseeSig,
		})
		if !errors.Is(err, caps.ErrOverMonthlyCap) {
			t.Fatalf("err = %v, want ErrOverMonthlyCap", err)
		}
		noMoneyWritten(t, f)
	})

	t.Run("insufficient balance", func(t *testing.T) {
		f := newPlanSignFixture(t, "1000.00", "10000.00", "499.99", "0.00")
		_, err := f.svc.Sign(ctx, tokenflow.SignInput{
			ContractID: "ct_1", AgentID: "ag_1", WalletID: "w_1", LesseeSig: f.lesseeSig,
		})
		if !errors.Is(err, caps.ErrInsufficientBalance) {
			t.Fatalf("err = %v, want ErrInsufficientBalance", err)
		}
		noMoneyWritten(t, f)
	})

	t.Run("signed price does not match the catalog", func(t *testing.T) {
		f := newPlanSignFixture(t, "1000.00", "10000.00", "1000.00", "0.00")
		// Tamper with the stored price: the catalog recompute at sign must
		// reject it before any money moves (fail closed, 500).
		tampered := f.c
		delta, err := money.Parse("0.01", "CNY")
		if err != nil {
			t.Fatal(err)
		}
		tampered.Plan.Price, err = tampered.Plan.Price.Add(delta)
		if err != nil {
			t.Fatal(err)
		}
		tamperedHash, err := tokencontract.Hash(tampered)
		if err != nil {
			t.Fatal(err)
		}
		tamperedBody, err := tokencontract.CanonicalBody(tampered)
		if err != nil {
			t.Fatal(err)
		}
		tamperedSig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.agentPriv, tamperedHash[:]))
		// Rebuild the stored rows with the tampered contract body/hash
		// (wallet, agent and the read tail are unchanged).
		rest := f.tx.rows[1:]
		f.tx.rows = append([]pgx.Row{planContractRow("ct_1", "w_1", "ag_1", tamperedBody, tamperedHash)}, rest...)
		_, err = f.svc.Sign(ctx, tokenflow.SignInput{
			ContractID: "ct_1", AgentID: "ag_1", WalletID: "w_1", LesseeSig: tamperedSig,
		})
		if !errors.Is(err, tokenflow.ErrContractInvalid) {
			t.Fatalf("err = %v, want ErrContractInvalid (price mismatch fails closed)", err)
		}
		noMoneyWritten(t, f)
	})
}
