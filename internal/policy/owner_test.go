package policy

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNormalizeOwnerLimitsRejectsBadAmountsAndModes(t *testing.T) {
	base := OwnerLimitsInput{
		SpendPerMonthMax: "1000", SpendPerLeaseMax: "100.50",
		UsagePerLeasePerDayMax: "20", MaxConcurrentLeases: 2, RenewalMode: "ask",
	}
	got, err := NormalizeOwnerLimits("CNY", base)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if got.SpendPerMonthMax != "1000.00" || got.SpendPerLeaseMax != "100.50" ||
		got.UsagePerLeasePerDayMax != "20.00" || got.MaxConcurrentLeases != 2 || got.RenewalMode != "ask" {
		t.Fatalf("normalized = %+v", got)
	}
	for _, tc := range []struct {
		name string
		in   OwnerLimitsInput
	}{
		{"negative month", func() OwnerLimitsInput { v := base; v.SpendPerMonthMax = "-1"; return v }()},
		{"negative lease", func() OwnerLimitsInput { v := base; v.SpendPerLeaseMax = "-0.01"; return v }()},
		{"negative usage", func() OwnerLimitsInput { v := base; v.UsagePerLeasePerDayMax = "-5"; return v }()},
		{"empty month", func() OwnerLimitsInput { v := base; v.SpendPerMonthMax = " "; return v }()},
		{"empty lease", func() OwnerLimitsInput { v := base; v.SpendPerLeaseMax = ""; return v }()},
		{"empty usage", func() OwnerLimitsInput { v := base; v.UsagePerLeasePerDayMax = ""; return v }()},
		{"other currency syntax", func() OwnerLimitsInput { v := base; v.SpendPerMonthMax = "USD 10.00"; return v }()},
		{"currency suffix", func() OwnerLimitsInput { v := base; v.SpendPerLeaseMax = "10 CNY"; return v }()},
		{"negative concurrency", func() OwnerLimitsInput { v := base; v.MaxConcurrentLeases = -1; return v }()},
		{"bad renewal", func() OwnerLimitsInput { v := base; v.RenewalMode = "sometimes"; return v }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeOwnerLimits("CNY", tc.in); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("error = %v, want ErrInvalidPolicy", err)
			}
		})
	}
	if _, err := NormalizeOwnerLimits("USD", base); err != nil {
		t.Fatalf("USD should accept plain amount: %v", err)
	}
}

func TestApplyOwnerLimitsChangesOnlyFiveFields(t *testing.T) {
	current := validCurrentPolicy()
	current.Topup = &Topup{Enabled: true, IfBalanceBelow: "25.00", MaxTopup: "500.00"}
	current.ConfirmRequired = []string{"create_lease_over_cap", "policy_change"}
	current.Notify = &Notify{ChannelRef: "homebot:feishu-x", Events: []string{"lease.*"}}
	current.Renewal.RenewPeriodDays = 3
	current.Renewal.MaxCostPerRenewal = "80.00"
	current.Renewal.IfSLARolling7dGe = "0.99"
	current.Renewal.StopAfter = "2027-01-31"

	next, err := ApplyOwnerLimits(current, OwnerLimits{
		SpendPerMonthMax: "5000", SpendPerLeaseMax: "250",
		UsagePerLeasePerDayMax: "75", MaxConcurrentLeases: 4, RenewalMode: RenewalAuto,
	})
	if err != nil {
		t.Fatalf("ApplyOwnerLimits: %v", err)
	}
	if next.Version != current.Version+1 || next.Agent != current.Agent || next.Currency != current.Currency {
		t.Fatalf("identity/version = %+v", next)
	}
	if next.Caps.SpendPerMonthMax != "5000.00" || next.Caps.SpendPerLeaseMax != "250.00" ||
		next.Caps.UsagePerLeasePerDayMax != "75.00" || next.Caps.MaxConcurrentLeases != 4 ||
		next.Renewal.Mode != RenewalAuto {
		t.Fatalf("five fields not applied: %+v", next)
	}
	if next.Renewal.RenewPeriodDays != 3 || next.Renewal.MaxCostPerRenewal != "80.00" ||
		next.Renewal.IfSLARolling7dGe != "0.99" || next.Renewal.StopAfter != "2027-01-31" ||
		next.Renewal.IfLastPeriodActualCostPerDayLe != current.Renewal.IfLastPeriodActualCostPerDayLe {
		t.Fatalf("renewal details changed: %+v", next.Renewal)
	}
	if next.Topup == nil || *next.Topup != *current.Topup {
		t.Fatalf("topup changed: %+v", next.Topup)
	}
	if len(next.ConfirmRequired) != len(current.ConfirmRequired) || next.ConfirmRequired[0] != current.ConfirmRequired[0] || next.ConfirmRequired[1] != current.ConfirmRequired[1] {
		t.Fatalf("confirm_required changed: %+v", next.ConfirmRequired)
	}
	if next.Notify == nil || next.Notify.ChannelRef != current.Notify.ChannelRef || len(next.Notify.Events) != 1 || next.Notify.Events[0] != "lease.*" {
		t.Fatalf("notify changed: %+v", next.Notify)
	}
	for _, ch := range Diff(current, next) {
		switch ch.Field {
		case "caps.spend_per_lease_max", "caps.spend_per_month_max", "caps.usage_per_lease_per_day_max",
			"caps.max_concurrent_leases", "renewal.mode":
		default:
			t.Fatalf("unexpected changed field %q", ch.Field)
		}
	}
}

func TestServiceSetPolicyAsOwnerPassesParamsAndParsesRecord(t *testing.T) {
	next := validCurrentPolicy()
	next.Version = 3
	body, hash, err := CanonicalBody(next)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{ownerRec: PolicyRecord{ID: "pol_1", Version: 3, AgentID: "ag_1", Body: body, BodyHash: hash}}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	svc, err := NewService(store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.SetPolicyAsOwner(context.Background(), SetPolicyAsOwnerParams{
		UserID: "u_1", AgentID: "ag_1", ExpectedVersion: 2,
		SpendPerMonthMax: "5000", SpendPerLeaseMax: "250",
		UsagePerLeasePerDayMax: "75", MaxConcurrentLeases: 4, RenewalMode: RenewalAuto,
	})
	if err != nil {
		t.Fatalf("SetPolicyAsOwner: %v", err)
	}
	if got.Version != 3 || store.ownerCall == nil || store.ownerCall.UserID != "u_1" ||
		store.ownerCall.AgentID != "ag_1" || store.ownerCall.ExpectedVersion != 2 ||
		!store.ownerCall.Now.Equal(now) {
		t.Fatalf("owner call = %+v policy = %+v", store.ownerCall, got)
	}
	if _, err := svc.SetPolicyAsOwner(context.Background(), SetPolicyAsOwnerParams{UserID: "", AgentID: "ag_1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("blank user err = %v, want ErrNotFound", err)
	}
}
