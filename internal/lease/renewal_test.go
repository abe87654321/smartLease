package lease

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
)

func contractDecPtr(s string) *contract.Decimal {
	d := contract.MustDecimal(s)
	return &d
}

func renewalBaseInput(t *testing.T) RenewalEvalInput {
	t.Helper()
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.Policy{
		Agent: "ag_1", Version: 1, Currency: "CNY",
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
	snap := contract.Renewal{
		Mode:                           "auto",
		RenewPeriodDays:                1,
		MaxCostPerRenewal:              contract.MustDecimal("80.00"),
		IfLastPeriodActualCostPerDayLe: contractDecPtr("69.00"),
		IfSLARolling7dGe:               contractDecPtr("0.99"),
		StopAfter:                      "2027-01-31",
		NoticeHoursBeforeExpiry:        24,
	}
	return RenewalEvalInput{
		Policy:                  pol,
		Snapshot:                snap,
		AgentActive:             true,
		Now:                     time.Date(2026, 12, 18, 0, 0, 0, 0, loc),
		Location:                loc,
		LastPeriodRentalCharges: money.MustParse("138.00", "CNY"),
		LastPeriodDays:          2,
		LastPeriodKnown:         true,
		SLA7d:                   decimal.RequireFromString("0.995"),
		SLAKnown:                true,
		PendingContractProposal: false,
		CapsState: caps.State{
			MonthToDate:     money.MustParse("138.00", "CNY"),
			ActiveLeases:    0,
			WalletAvailable: money.MustParse("862.00", "CNY"),
		},
		ListRatePerDay: money.MustParse("69.00", "CNY"),
	}
}

func TestStrictestRenewalMode(t *testing.T) {
	cases := []struct {
		a, b string
		want string
	}{
		{"off", "auto", "off"},
		{"auto", "off", "off"},
		{"ask", "auto", "ask"},
		{"auto", "ask", "ask"},
		{"auto", "auto", "auto"},
		{"off", "ask", "off"},
	}
	for _, tc := range cases {
		got, err := StrictestRenewalMode(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("StrictestRenewalMode(%q,%q) = %q err=%v, want %q", tc.a, tc.b, got, err, tc.want)
		}
	}
	for _, bad := range [][2]string{{"auto", "always"}, {"", "auto"}} {
		if _, err := StrictestRenewalMode(bad[0], bad[1]); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("StrictestRenewalMode(%q,%q) err = %v, want ErrInvalidInput", bad[0], bad[1], err)
		}
	}
}

func TestEvaluateRenewalModesAndConditions(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*RenewalEvalInput)
		wantAction string
		wantReason string
	}{
		{
			name:       "auto all conditions pass",
			mutate:     func(in *RenewalEvalInput) {},
			wantAction: RenewalActionRenewAuto,
			wantReason: ReasonRenewalAllowed,
		},
		{
			name: "policy off wins over snapshot auto",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.Mode = "off"
			},
			wantAction: RenewalActionExpire,
			wantReason: ReasonRenewalOff,
		},
		{
			name: "snapshot off wins over policy auto",
			mutate: func(in *RenewalEvalInput) {
				in.Snapshot.Mode = "off"
			},
			wantAction: RenewalActionExpire,
			wantReason: ReasonRenewalOff,
		},
		{
			name: "policy ask forces confirmation",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.Mode = "ask"
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonRenewalAsk,
		},
		{
			name: "snapshot ask is stricter than policy auto",
			mutate: func(in *RenewalEvalInput) {
				in.Snapshot.Mode = "ask"
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonRenewalAsk,
		},
		{
			name: "inactive agent never renews",
			mutate: func(in *RenewalEvalInput) {
				in.AgentActive = false
			},
			wantAction: RenewalActionExpire,
			wantReason: ReasonAgentInactive,
		},
		{
			name: "stop_after reached",
			mutate: func(in *RenewalEvalInput) {
				in.Now = time.Date(2027, 1, 31, 0, 0, 0, 0, in.Location)
			},
			wantAction: RenewalActionExpire,
			wantReason: ReasonStopAfterReached,
		},
		{
			name: "stricter snapshot stop_after wins",
			mutate: func(in *RenewalEvalInput) {
				in.Snapshot.StopAfter = "2027-01-15"
				in.Now = time.Date(2027, 1, 20, 0, 0, 0, 0, in.Location)
			},
			wantAction: RenewalActionExpire,
			wantReason: ReasonStopAfterReached,
		},
		{
			name: "cost above stricter snapshot threshold",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.IfLastPeriodActualCostPerDayLe = "70.00"
				in.Snapshot.IfLastPeriodActualCostPerDayLe = contractDecPtr("60.00")
				in.LastPeriodRentalCharges = money.MustParse("130.00", "CNY")
				in.CapsState.MonthToDate = money.MustParse("130.00", "CNY")
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonCostConditionUnmet,
		},
		{
			name: "missing cost condition fails closed",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.IfLastPeriodActualCostPerDayLe = ""
				in.Snapshot.IfLastPeriodActualCostPerDayLe = nil
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonCostConditionUnmet,
		},
		{
			name: "no completed last period fails closed",
			mutate: func(in *RenewalEvalInput) {
				in.LastPeriodKnown = false
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonCostConditionUnmet,
		},
		{
			name: "SLA below stricter snapshot threshold",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.IfSLARolling7dGe = "0.99"
				in.Snapshot.IfSLARolling7dGe = contractDecPtr("0.995")
				in.SLA7d = decimal.RequireFromString("0.992")
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonSLAConditionUnmet,
		},
		{
			name: "missing SLA condition fails closed",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.IfSLARolling7dGe = ""
				in.Snapshot.IfSLARolling7dGe = nil
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonSLAConditionUnmet,
		},
		{
			name: "missing SLA samples fails closed",
			mutate: func(in *RenewalEvalInput) {
				in.SLAKnown = false
				in.SLA7d = decimal.Zero
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonSLAConditionUnmet,
		},
		{
			name: "pending contract proposal blocks auto renewal",
			mutate: func(in *RenewalEvalInput) {
				in.PendingContractProposal = true
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonContractProposed,
		},
		{
			name: "hold above max_cost_per_renewal requires confirmation",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.MaxCostPerRenewal = "80.00"
				in.Snapshot.MaxCostPerRenewal = contract.MustDecimal("75.00")
				in.ListRatePerDay = money.MustParse("76.00", "CNY")
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonMaxCostExceeded,
		},
		{
			name: "over per-lease cap requires confirmation",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Caps.SpendPerLeaseMax = "60.00"
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonOverPerLeaseCap,
		},
		{
			name: "over monthly cap requires confirmation",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Caps.SpendPerMonthMax = "200.00"
				in.CapsState.MonthToDate = money.MustParse("138.00", "CNY")
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonOverMonthlyCap,
		},
		{
			name: "max concurrent reached requires confirmation",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Caps.MaxConcurrentLeases = 1
				in.CapsState.ActiveLeases = 1
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonMaxConcurrent,
		},
		{
			name: "insufficient wallet balance requires confirmation",
			mutate: func(in *RenewalEvalInput) {
				in.CapsState.WalletAvailable = money.MustParse("60.00", "CNY")
			},
			wantAction: RenewalActionNeedsConfirmation,
			wantReason: ReasonInsufficientBalance,
		},
		{
			name: "stop_after optional when absent in both",
			mutate: func(in *RenewalEvalInput) {
				in.Policy.Renewal.StopAfter = ""
				in.Snapshot.StopAfter = ""
			},
			wantAction: RenewalActionRenewAuto,
			wantReason: ReasonRenewalAllowed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := renewalBaseInput(t)
			tc.mutate(&in)
			dec, err := EvaluateRenewal(in)
			if err != nil {
				t.Fatalf("EvaluateRenewal: %v", err)
			}
			if dec.Action != tc.wantAction || dec.ReasonCode != tc.wantReason {
				t.Fatalf("decision = %+v, want action=%s reason=%s", dec, tc.wantAction, tc.wantReason)
			}
		})
	}
}

func TestSubjectMatchingIgnoresMonthToDateAfter(t *testing.T) {
	a := samplePendingSubject()
	b := a
	b.MonthToDateAfter = "999.00"
	if !pendingSubjectsMatch(a, b) {
		t.Fatal("pendingSubjectsMatch rejected MonthToDateAfter drift")
	}
	b.Amount = "70.00"
	if pendingSubjectsMatch(a, b) {
		t.Fatal("pendingSubjectsMatch accepted Amount change")
	}
	b = a
	b.CapReasons = []string{ReasonOverMonthlyCap}
	if pendingSubjectsMatch(a, b) {
		t.Fatal("pendingSubjectsMatch accepted CapReasons change")
	}

	ra := renewalSubject{
		Action: "renew", AgentID: "ag_1", WalletID: "w_1", Region: "cn-gd",
		Currency: "CNY", LeaseID: "ls_1", NodeClass: "dgx-spark-128g",
		Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12", PeriodDays: "1",
		Amount: "69.00", MonthToDateAfter: "207.00", ContractID: "ct_1",
		ContractHash:       "sha256:" + strings.Repeat("ab", 32),
		ContractHashPrefix: "sha256:" + strings.Repeat("ab", 8),
		PolicyID:           "pol_1", PolicyVersion: 1,
		PolicyHash:       "sha256:" + strings.Repeat("cd", 32),
		CurrentPeriodEnd: "2026-12-18T16:00:00Z", PeriodStart: "2026-12-18T16:00:00Z",
		PeriodEnd: "2026-12-19T16:00:00Z",
	}
	rb := ra
	rb.MonthToDateAfter = "217.00"
	if !renewalSubjectsMatch(ra, rb) {
		t.Fatal("renewalSubjectsMatch rejected MonthToDateAfter drift")
	}
	rb.PeriodEnd = "2026-12-20T16:00:00Z"
	if renewalSubjectsMatch(ra, rb) {
		t.Fatal("renewalSubjectsMatch accepted PeriodEnd change")
	}
	rb = ra
	rb.PolicyVersion = 2
	if renewalSubjectsMatch(ra, rb) {
		t.Fatal("renewalSubjectsMatch accepted PolicyVersion change")
	}
}

func TestEvaluateRenewalUsesStricterTermsAndMinimumPeriod(t *testing.T) {
	in := renewalBaseInput(t)
	in.Policy.Renewal.RenewPeriodDays = 2
	in.Snapshot.RenewPeriodDays = 1
	in.Policy.Renewal.MaxCostPerRenewal = "80.00"
	in.Snapshot.MaxCostPerRenewal = contract.MustDecimal("75.00")
	dec, err := EvaluateRenewal(in)
	if err != nil {
		t.Fatalf("EvaluateRenewal: %v", err)
	}
	if dec.Action != RenewalActionRenewAuto || dec.RenewPeriodDays != 1 ||
		dec.Hold.ValueString() != "69.00" || dec.MaxCostPerRenewal.ValueString() != "75.00" {
		t.Fatalf("decision = %+v, want 1 day hold 69.00 max cost 75.00", dec)
	}
}

func TestEvaluateRenewalInputValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*RenewalEvalInput)
	}{
		{"zero now", func(in *RenewalEvalInput) { in.Now = time.Time{} }},
		{"nil location", func(in *RenewalEvalInput) { in.Location = nil }},
		{"zero last period days", func(in *RenewalEvalInput) { in.LastPeriodDays = 0 }},
		{"negative last period charges", func(in *RenewalEvalInput) {
			in.LastPeriodRentalCharges = money.MustParse("-1.00", "CNY")
		}},
		{"currency mismatch list rate", func(in *RenewalEvalInput) {
			in.ListRatePerDay = money.MustParse("69.00", "USD")
		}},
		{"invalid snapshot mode", func(in *RenewalEvalInput) { in.Snapshot.Mode = "sometimes" }},
		{"invalid snapshot renew days", func(in *RenewalEvalInput) { in.Snapshot.RenewPeriodDays = 0 }},
		{"invalid policy currency", func(in *RenewalEvalInput) { in.Policy.Currency = "ZZZ" }},
		{"negative SLA", func(in *RenewalEvalInput) { in.SLA7d = decimal.RequireFromString("-0.1") }},
		{"SLA above one", func(in *RenewalEvalInput) { in.SLA7d = decimal.RequireFromString("1.01") }},
		{"bad stop_after", func(in *RenewalEvalInput) { in.Snapshot.StopAfter = "2027/01/31" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := renewalBaseInput(t)
			tc.mutate(&in)
			if _, err := EvaluateRenewal(in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("EvaluateRenewal error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func randCentsMoney(rng *rand.Rand, minCents, maxCents int) money.Amount {
	cents := minCents + rng.Intn(maxCents-minCents+1)
	return money.MustParse(fmt.Sprintf("%d.%02d", cents/100, cents%100), "CNY")
}

func randCentsString(rng *rand.Rand, minCents, maxCents int) string {
	cents := minCents + rng.Intn(maxCents-minCents+1)
	return fmt.Sprintf("%d.%02d", cents/100, cents%100)
}

// SI-17: a renewal must never be auto-approved if it exceeds any cap,
// max_cost_per_renewal, the cost/SLA/stop_after conditions, or while a
// contract proposal is pending. Property test over random policies/costs.
func TestSec_SI17_RenewalNeverExceedsCapsOrMaxCostWithoutConfirmation(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	modes := []string{"off", "ask", "auto"}
	for iter := 0; iter < 500; iter++ {
		policyMode := modes[rng.Intn(len(modes))]
		snapshotMode := modes[rng.Intn(len(modes))]
		policyDays := 1 + rng.Intn(5)
		snapshotDays := 1 + rng.Intn(5)
		maxCost := randCentsString(rng, 1000, 20000)
		policyMaxCost := randCentsString(rng, 1000, 20000)
		policyIfLast := randCentsString(rng, 1000, 15000)
		snapshotIfLast := randCentsString(rng, 1000, 15000)
		policyIfSLA := fmt.Sprintf("0.%02d", 90+rng.Intn(11))
		snapshotIfSLA := fmt.Sprintf("0.%02d", 90+rng.Intn(11))
		sla := decimal.RequireFromString(fmt.Sprintf("0.%02d", 85+rng.Intn(16)))
		policyStop := "2027-02-15"
		snapshotStop := "2027-02-15"
		if rng.Intn(3) == 0 {
			policyStop = "2027-01-15"
		}
		if rng.Intn(3) == 0 {
			snapshotStop = "2027-01-15"
		}
		listRate := randCentsMoney(rng, 1000, 20000)
		lastDays := 1 + rng.Intn(5)
		lastCharges := randCentsMoney(rng, 0, 100000)
		spendPerLease := randCentsString(rng, 1000, 30000)
		spendPerMonth := randCentsString(rng, 1000, 50000)
		maxConcurrent := rng.Intn(4)
		activeLeases := rng.Intn(4)
		mtd := randCentsMoney(rng, 0, 50000)
		wallet := randCentsMoney(rng, 0, 50000)

		pol := policy.Policy{
			Agent: "ag_1", Version: 1, Currency: "CNY",
			Caps: policy.Caps{
				SpendPerLeaseMax:       spendPerLease,
				SpendPerMonthMax:       spendPerMonth,
				UsagePerLeasePerDayMax: "50.00",
				MaxConcurrentLeases:    maxConcurrent,
			},
			Renewal: policy.Renewal{
				Mode:                           policyMode,
				RenewPeriodDays:                policyDays,
				MaxCostPerRenewal:              policyMaxCost,
				IfLastPeriodActualCostPerDayLe: policyIfLast,
				IfSLARolling7dGe:               policyIfSLA,
				StopAfter:                      policyStop,
			},
		}
		snap := contract.Renewal{
			Mode:                           snapshotMode,
			RenewPeriodDays:                snapshotDays,
			MaxCostPerRenewal:              contract.MustDecimal(maxCost),
			IfLastPeriodActualCostPerDayLe: contractDecPtr(snapshotIfLast),
			IfSLARolling7dGe:               contractDecPtr(snapshotIfSLA),
			StopAfter:                      snapshotStop,
			NoticeHoursBeforeExpiry:        24,
		}
		in := RenewalEvalInput{
			Policy:                  pol,
			Snapshot:                snap,
			AgentActive:             true,
			Now:                     now,
			Location:                loc,
			LastPeriodRentalCharges: lastCharges,
			LastPeriodDays:          lastDays,
			LastPeriodKnown:         rng.Intn(8) != 0,
			SLA7d:                   sla,
			SLAKnown:                rng.Intn(8) != 0,
			PendingContractProposal: rng.Intn(5) == 0,
			CapsState: caps.State{
				MonthToDate:     mtd,
				ActiveLeases:    activeLeases,
				WalletAvailable: wallet,
			},
			ListRatePerDay: listRate,
		}
		dec, err := EvaluateRenewal(in)
		if err != nil {
			t.Fatalf("iter %d: EvaluateRenewal: %v (in=%+v)", iter, err, in)
		}
		effectiveMode, _ := StrictestRenewalMode(policyMode, snapshotMode)
		minDays := policyDays
		if snapshotDays < minDays {
			minDays = snapshotDays
		}
		expectedHold, err := listRate.MulInt(int64(minDays))
		if err != nil {
			t.Fatal(err)
		}
		if dec.Action == RenewalActionRenewAuto {
			if effectiveMode != "auto" || !in.AgentActive || in.PendingContractProposal || !in.LastPeriodKnown || !in.SLAKnown {
				t.Fatalf("iter %d: auto renewal despite mode/agent/proposal/unknown inputs: mode=%s dec=%+v", iter, effectiveMode, dec)
			}
			if dec.RenewPeriodDays != minDays {
				t.Fatalf("iter %d: renew days=%d want %d", iter, dec.RenewPeriodDays, minDays)
			}
			if cmp, err := dec.Hold.Cmp(expectedHold); err != nil || cmp != 0 {
				t.Fatalf("iter %d: hold=%s want %s err=%v", iter, dec.Hold, expectedHold, err)
			}
			// max_cost_per_renewal strictest bound.
			minMaxCost := policyMaxCost
			if maxCost < minMaxCost {
				minMaxCost = maxCost
			}
			maxCostAmt, _ := money.Parse(minMaxCost, "CNY")
			if cmp, err := dec.Hold.Cmp(maxCostAmt); err != nil || cmp > 0 {
				t.Fatalf("iter %d: auto renewal hold %s exceeds min max_cost %s", iter, dec.Hold, maxCostAmt)
			}
			// Caps must accept the hold.
			limits, err := caps.LimitsFromPolicy(pol)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := caps.Evaluate(limits, dec.Hold, in.CapsState); err != nil {
				t.Fatalf("iter %d: auto renewal violates caps: %v hold=%s state=%+v limits=%+v", iter, err, dec.Hold, in.CapsState, limits)
			}
			// Cost condition (exact cross-multiplication).
			minIfLast := policyIfLast
			if snapshotIfLast < minIfLast {
				minIfLast = snapshotIfLast
			}
			ifLastAmt, _ := money.Parse(minIfLast, "CNY")
			bound, _ := ifLastAmt.MulInt(int64(lastDays))
			if cmp, err := lastCharges.Cmp(bound); err != nil || cmp > 0 {
				t.Fatalf("iter %d: auto renewal cost %s exceeds bound %s", iter, lastCharges, bound)
			}
			// SLA condition (stricter max).
			reqSLA := decimal.RequireFromString(policyIfSLA)
			if snapSLA := decimal.RequireFromString(snapshotIfSLA); snapSLA.GreaterThan(reqSLA) {
				reqSLA = snapSLA
			}
			if sla.LessThan(reqSLA) {
				t.Fatalf("iter %d: auto renewal SLA %s below required %s", iter, sla, reqSLA)
			}
		}
		if dec.Action == RenewalActionExpire && effectiveMode != "off" && in.AgentActive {
			// Expire is only valid when stop_after was reached.
			stop := policyStop
			if snapshotStop < stop {
				stop = snapshotStop
			}
			stopAt, _ := time.ParseInLocation("2006-01-02", stop, loc)
			if now.Before(stopAt) {
				t.Fatalf("iter %d: expire without off/inactive/stop_after: dec=%+v", iter, dec)
			}
		}
		if effectiveMode == "off" && dec.Action != RenewalActionExpire {
			t.Fatalf("iter %d: mode off did not expire: %+v", iter, dec)
		}
		if effectiveMode == "ask" && dec.Action == RenewalActionRenewAuto {
			t.Fatalf("iter %d: ask mode auto-renewed: %+v", iter, dec)
		}
	}
}

// B3-04 fix round 1: a calendar block on a renewal decision is a DENIAL, not
// a skip. If ErrRenewalCalendarBlocked ever escapes the evaluator, the
// renewal job must fail loudly instead of leaving the lease active past
// period_end; and a lease with no node is never calendar-gated (the gate
// must not even touch the store).
func TestRenewalCalendarGateSkippableAndNodeless(t *testing.T) {
	if isSkippableLeaseJobError(ErrRenewalCalendarBlocked) {
		t.Fatal("ErrRenewalCalendarBlocked must not be skippable: the evaluator resolves a block by moving the lease to expiring, so the job must fail loudly if it ever escapes")
	}
	// The other job errors stay skippable (the job keeps serving healthy
	// leases).
	for _, err := range []error{
		ErrInvalidStateTransition, ErrLeaseNotFound, ErrContractNotFound,
		ErrAgentNotActive, billing.ErrNoOpenHold,
	} {
		if !isSkippableLeaseJobError(err) {
			t.Errorf("isSkippableLeaseJobError(%v) = false, want true", err)
		}
	}
	// No node -> never gated, no store access at all (q is nil on purpose).
	gated, err := renewalCalendarGate(context.Background(), nil, db.Lease{}, renewalComputation{}, time.Now())
	if err != nil || gated {
		t.Fatalf("renewalCalendarGate(no node) = (%v, %v), want (false, nil)", gated, err)
	}
}
