package tokenflow

// Plan state unit tests (B2-08, DESIGN.md §10.1): plan_state.guarantee
// mirrors the signed plan.throughput_guarantee term — the numeric floors
// come from the plan_quotas row, while benchmark_id and credit_tiers come
// from the verified signed body (exact decimal threshold strings, SI-1).

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/tokencontract"
)

var standardPlanCreditTiersInternal = []PlanCreditTier{
	{Metric: tokencontract.MetricDecodeShortfallPct, Threshold: "0", CreditPct: 10},
	{Metric: tokencontract.MetricDecodeShortfallPct, Threshold: "10", CreditPct: 25},
	{Metric: tokencontract.MetricDecodeShortfallPct, Threshold: "20", CreditPct: 50},
	{Metric: tokencontract.MetricTTFTRatio, Threshold: "1.1", CreditPct: 25},
	{Metric: tokencontract.MetricTTFTRatio, Threshold: "1.25", CreditPct: 50},
}

func TestPlanCreditTiersMirrorsSignedStandardTiers(t *testing.T) {
	if got := planCreditTiers(nil); got != nil {
		t.Fatalf("planCreditTiers(nil) = %v, want nil", got)
	}
	got := planCreditTiers(tokencontract.StandardCreditTiers)
	if len(got) != len(standardPlanCreditTiersInternal) {
		t.Fatalf("len = %d, want %d", len(got), len(standardPlanCreditTiersInternal))
	}
	for i, want := range standardPlanCreditTiersInternal {
		if got[i] != want {
			t.Errorf("tier[%d] = %+v, want %+v", i, got[i], want)
		}
	}
}

func TestPlanStateAtPurchaseMirrorsSignedTerm(t *testing.T) {
	c := tokencontract.TokenContract{
		Plan: &tokencontract.Plan{
			Quota:          tokencontract.Quota{In: 100, Out: 200, Cache: 300},
			ValidDays:      30,
			MaxConcurrency: 4,
			MaxContext:     32768,
			OverflowPolicy: tokencontract.OverflowFlow,
			ThroughputGuarantee: tokencontract.ThroughputGuarantee{
				BenchmarkID:   "bm-unit",
				MinDecodeTokS: contract.MustDecimal("52.5"),
				MaxTTFTMs:     contract.MustDecimal("1500.25"),
				WindowMinutes: 45,
				CreditTiers:   tokencontract.StandardCreditTiers,
			},
		},
	}
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ps := planStateAtPurchase(c, now)
	g := ps.Guarantee
	if g == nil {
		t.Fatal("planStateAtPurchase has no guarantee")
	}
	if g.BenchmarkID != "bm-unit" || g.MinDecodeTokS != "52.5" || g.MaxTTFTMs != "1500.25" ||
		g.WindowMinutes != 45 {
		t.Fatalf("guarantee = %+v", g)
	}
	for i, want := range standardPlanCreditTiersInternal {
		if i >= len(g.CreditTiers) || g.CreditTiers[i] != want {
			t.Fatalf("credit_tiers = %+v, want %+v", g.CreditTiers, standardPlanCreditTiersInternal)
		}
	}
	if ps.QuotaInTotal != 100 || ps.QuotaOutTotal != 200 || ps.QuotaCacheTotal != 300 {
		t.Fatalf("quotas = %+v", ps)
	}
	if !ps.ValidUntil.Equal(now.AddDate(0, 0, 30)) || !ps.PurchasedAt.Equal(now) || ps.Throttled {
		t.Fatalf("lifetime = %+v", ps)
	}
}

func TestPlanStateFromRowJoinsRowAndSignedGuarantee(t *testing.T) {
	ts := func(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
	purchased := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	row := db.GetPlanQuotasRow{
		ContractID:    "ct_unit",
		TokensInTotal: 100, TokensInRemaining: 40,
		TokensOutTotal: 200, TokensOutRemaining: 0,
		TokensCacheTotal: 300, TokensCacheRemaining: 100,
		ValidUntil:     ts(purchased.AddDate(0, 0, 30)),
		MaxConcurrency: 4,
		MaxContext:     32768,
		OverflowPolicy: "hard_stop",
		Price:          "10.00", Currency: "CNY",
		PurchasedAt:            ts(purchased),
		Throttled:              true,
		RefundedAt:             ts(purchased.AddDate(0, 0, 12)),
		RefundAmount:           "6.25",
		GuaranteeWindowMinutes: 45,
		GuaranteeMinDecodeTokS: "52.5",
		GuaranteeMaxTtftMs:     "1500.25",
	}
	g := &tokencontract.ThroughputGuarantee{
		BenchmarkID:   "bm-unit",
		MinDecodeTokS: contract.MustDecimal("52.5"),
		MaxTTFTMs:     contract.MustDecimal("1500.25"),
		WindowMinutes: 45,
		CreditTiers:   tokencontract.StandardCreditTiers,
	}
	ps, err := planStateFromRow(row, g)
	if err != nil {
		t.Fatalf("planStateFromRow: %v", err)
	}
	if ps.QuotaInRemaining != 40 || ps.QuotaOutRemaining != 0 || !ps.Throttled {
		t.Fatalf("plan state = %+v", ps)
	}
	if ps.RefundedAt == nil || !ps.RefundedAt.Equal(purchased.AddDate(0, 0, 12)) ||
		ps.RefundAmount == nil || ps.RefundAmount.ValueString() != "6.25" {
		t.Fatalf("refund = %v %v", ps.RefundedAt, ps.RefundAmount)
	}
	// The numeric floors come from the row; the benchmark + tiers from the
	// signed body.
	if ps.Guarantee.BenchmarkID != "bm-unit" || ps.Guarantee.MinDecodeTokS != "52.5" ||
		ps.Guarantee.MaxTTFTMs != "1500.25" || ps.Guarantee.WindowMinutes != 45 {
		t.Fatalf("guarantee = %+v", ps.Guarantee)
	}
	for i, want := range standardPlanCreditTiersInternal {
		if i >= len(ps.Guarantee.CreditTiers) || ps.Guarantee.CreditTiers[i] != want {
			t.Fatalf("credit_tiers = %+v, want %+v", ps.Guarantee.CreditTiers, standardPlanCreditTiersInternal)
		}
	}

	// Without the signed body (never reached for a signed plan) the row
	// floors are still exposed; benchmark/tiers stay empty.
	row2 := row
	row2.RefundedAt = pgtype.Timestamptz{}
	row2.RefundAmount = ""
	ps2, err := planStateFromRow(row2, nil)
	if err != nil {
		t.Fatalf("planStateFromRow(nil): %v", err)
	}
	if ps2.Guarantee.BenchmarkID != "" || len(ps2.Guarantee.CreditTiers) != 0 ||
		ps2.Guarantee.MinDecodeTokS != "52.5" || ps2.RefundedAt != nil || ps2.RefundAmount != nil {
		t.Fatalf("row-only plan state = %+v", ps2)
	}
}

// TestPlanStateGuaranteeCreditTiersNeverNullOnTheWire pins the B2-10
// (B2-08 review low) wire-format guarantee: every plan state the API can
// produce — the Sign response (planStateAtPurchase) and Get
// (planStateFromRow with the verified signed body) — marshals
// `guarantee.credit_tiers` as the five-element standard tier array, never
// `"credit_tiers": null`. The row-only fallback (nil signed body, which
// would render null) is unreachable from the API: Get passes the
// hash-verified ThroughputGuarantee and Sign passes the just-signed body,
// and tokencontract.Validate rejects a plan body whose credit_tiers are not
// the closed standard set — so a nil tier slice cannot reach the wire
// through a valid signed plan. This pin fails closed if that invariant is
// ever weakened (e.g. a future optional guarantee term).
func TestPlanStateGuaranteeCreditTiersNeverNullOnTheWire(t *testing.T) {
	c := tokencontract.TokenContract{
		Plan: &tokencontract.Plan{
			Quota:          tokencontract.Quota{In: 100, Out: 200, Cache: 300},
			ValidDays:      30,
			MaxConcurrency: 4,
			MaxContext:     32768,
			OverflowPolicy: tokencontract.OverflowFlow,
			ThroughputGuarantee: tokencontract.ThroughputGuarantee{
				BenchmarkID:   "bm-unit",
				MinDecodeTokS: contract.MustDecimal("52.5"),
				MaxTTFTMs:     contract.MustDecimal("1500.25"),
				WindowMinutes: 45,
				CreditTiers:   tokencontract.StandardCreditTiers,
			},
		},
	}
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	check := func(name string, ps *PlanState) {
		t.Helper()
		if ps == nil || ps.Guarantee == nil {
			t.Fatalf("%s: no plan state / guarantee", name)
		}
		b, err := json.Marshal(ps)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		s := string(b)
		if strings.Contains(s, `:null`) {
			t.Fatalf("%s: JSON carries a null field: %s", name, s)
		}
		if n := strings.Count(s, `"credit_pct"`); n != len(standardPlanCreditTiersInternal) {
			t.Fatalf("%s: %d credit_pct fields, want %d: %s", name, n, len(standardPlanCreditTiersInternal), s)
		}
	}
	check("sign response", planStateAtPurchase(c, now))

	ts := func(tm time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: tm, Valid: true} }
	row := db.GetPlanQuotasRow{
		ContractID:    "ct_unit",
		TokensInTotal: 100, TokensInRemaining: 100,
		TokensOutTotal: 200, TokensOutRemaining: 200,
		TokensCacheTotal: 300, TokensCacheRemaining: 300,
		ValidUntil:     ts(now.AddDate(0, 0, 30)),
		MaxConcurrency: 4,
		MaxContext:     32768,
		OverflowPolicy: "flow",
		Price:          "10.00", Currency: "CNY",
		PurchasedAt:            ts(now),
		GuaranteeWindowMinutes: 45,
		GuaranteeMinDecodeTokS: "52.5",
		GuaranteeMaxTtftMs:     "1500.25",
	}
	ps, err := planStateFromRow(row, &c.Plan.ThroughputGuarantee)
	if err != nil {
		t.Fatalf("planStateFromRow: %v", err)
	}
	check("get response", ps)
}
