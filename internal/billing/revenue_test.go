package billing

// B3-08 unit tests: the owner revenue split (IMPLEMENTATION.md §6.16,
// DESIGN.md §0.3 decision C). Money is exact decimal end to end (SI-1: no
// binary floating point); the owner share is ONE exact rational division
// rounded half-away-from-zero to the currency's minor units, and the
// platform keeps the residual so owner + platform == charged EXACTLY.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ql/compute-lease/internal/money"
)

func TestValidateOwnerRevenueShareBPS(t *testing.T) {
	cases := []struct {
		bps     int
		wantErr bool
	}{
		{0, false}, // legal: the platform keeps 100 %
		{1, false},
		{7000, false},
		{9999, false},
		{10000, false}, // legal: the owner gets everything
		{-1, true},
		{10001, true},
	}
	for _, tc := range cases {
		err := ValidateOwnerRevenueShareBPS(tc.bps)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ValidateOwnerRevenueShareBPS(%d) err = %v, wantErr %v", tc.bps, err, tc.wantErr)
		}
	}
}

func TestSplitOwnerRevenue(t *testing.T) {
	cases := []struct {
		name       string
		amount     string
		cur        string
		bps        int
		wantOwner  string
		wantPlat   string
		wantErrSub string
	}{
		// Default share (70 %) on round and non-round amounts.
		{"cny_100_at_70", "100.00", "CNY", 7000, "70.00", "30.00", ""},
		{"cny_1_at_70", "1.00", "CNY", 7000, "0.70", "0.30", ""},
		{"cny_33_33_at_70", "33.33", "CNY", 7000, "23.33", "10.00", ""},
		{"cny_9_99_at_70", "9.99", "CNY", 7000, "6.99", "3.00", ""},
		// Tiny amounts: the share rounds to the full cent or to nothing.
		{"cny_1_cent_at_70", "0.01", "CNY", 7000, "0.01", "0.00", ""},
		{"cny_2_cents_at_70", "0.02", "CNY", 7000, "0.01", "0.01", ""}, // 0.014 -> 0.01
		{"cny_5_cents_at_70", "0.05", "CNY", 7000, "0.04", "0.01", ""}, // 0.035 -> half away from zero
		// Exact half at the minor unit (half-away-from-zero, not banker's).
		{"cny_1_25_at_70", "1.25", "CNY", 7000, "0.88", "0.37", ""}, // 0.875 -> 0.88
		{"cny_1_05_at_70", "1.05", "CNY", 7000, "0.74", "0.31", ""}, // 0.735 -> 0.74
		// Bound shares: 0 and 10000.
		{"cny_at_0", "100.00", "CNY", 0, "0.00", "100.00", ""},
		{"cny_at_10000", "100.00", "CNY", 10000, "100.00", "0.00", ""},
		{"cny_zero_at_70", "0.00", "CNY", 7000, "0.00", "0.00", ""},
		// Other shares.
		{"cny_at_3333", "1.00", "CNY", 3333, "0.33", "0.67", ""},
		{"cny_at_1", "100.00", "CNY", 1, "0.01", "99.99", ""},
		// Zero-decimal currency (JPY): rounding to whole units.
		{"jpy_10_at_70", "10", "JPY", 7000, "7", "3", ""},
		{"jpy_5_at_70", "5", "JPY", 7000, "4", "1", ""}, // 3.5 -> half away from zero
		{"jpy_1_at_70", "1", "JPY", 7000, "1", "0", ""}, // 0.7 -> 1
		{"jpy_1_at_1", "1", "JPY", 1, "0", "1", ""},     // 0.0001 -> 0
		{"jpy_zero_at_70", "0", "JPY", 7000, "0", "0", ""},
		// Three-decimal currency (KWD).
		{"kwd_1_at_70", "1.000", "KWD", 7000, "0.700", "0.300", ""},
		{"kwd_1_005_at_70", "1.005", "KWD", 7000, "0.704", "0.301", ""}, // 0.7035 -> 0.704 (half away)
		// USD behaves like CNY.
		{"usd_19_99_at_70", "19.99", "USD", 7000, "13.99", "6.00", ""}, // 13.993 -> 13.99
		// Errors.
		{"negative_share", "10.00", "CNY", -1, "", "", "out of range"},
		{"share_too_big", "10.00", "CNY", 10001, "", "", "out of range"},
		{"negative_amount", "-1.00", "CNY", 7000, "", "", "must not be negative"},
		{"invalid_amount", "", "CNY", 7000, "", "", "currency"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			amount, err := money.Parse(tc.amount, tc.cur)
			if tc.wantErrSub == "" && err != nil {
				t.Fatalf("parse %q: %v", tc.amount, err)
			}
			gotOwner, gotPlat, err := SplitOwnerRevenue(amount, tc.bps)
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("SplitOwnerRevenue err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("SplitOwnerRevenue: %v", err)
			}
			if gotOwner.ValueString() != tc.wantOwner {
				t.Fatalf("owner = %s, want %s", gotOwner.ValueString(), tc.wantOwner)
			}
			if gotPlat.ValueString() != tc.wantPlat {
				t.Fatalf("platform = %s, want %s", gotPlat.ValueString(), tc.wantPlat)
			}
			// The residual construction guarantees exact summation: no
			// cent can leak to or from the platform.
			sum, err := gotOwner.Add(gotPlat)
			if err != nil {
				t.Fatalf("sum: %v", err)
			}
			if cmp, err := sum.Cmp(amount); err != nil || cmp != 0 {
				t.Fatalf("owner + platform = %s, want %s", sum.ValueString(), amount.ValueString())
			}
		})
	}
}

// TestOwnerRevenueBodyBareDecimal pins the ledger body shape the B3-03
// owner revenue read depends on: owner_amount is a BARE exact decimal
// string (the read does (body->>'owner_amount')::numeric — a typed object
// would break the cast and every owner revenue read would stay zero).
func TestOwnerRevenueBodyBareDecimal(t *testing.T) {
	owner, err := money.Parse("0.70", "CNY")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	body, err := json.Marshal(ownerRevenueBody{
		OwnerAmount:    owner.ValueString(),
		PlatformAmount: "0.30",
		Currency:       "CNY",
		ShareBPS:       7000,
		OwnerID:        "usr_test",
		NodeID:         "nd_test",
		Source:         "rental_hour",
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if v, ok := decoded["owner_amount"].(string); !ok || v != "0.70" {
		t.Fatalf("body owner_amount = %#v, want bare decimal string %q", decoded["owner_amount"], "0.70")
	}
	if v, ok := decoded["platform_amount"].(string); !ok || v != "0.30" {
		t.Fatalf("body platform_amount = %#v, want bare decimal string %q", decoded["platform_amount"], "0.30")
	}
}
