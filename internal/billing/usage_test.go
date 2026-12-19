package billing_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

func usageTestPrice() pricing.UsagePrice {
	return pricing.UsagePrice{
		ID: "usage-test", Region: "cn-gd", Model: "DeepSeek-V4.1-Flash",
		Per1MIn: money.MustParse("2.00", "CNY"), Per1MOut: money.MustParse("8.00", "CNY"),
		Per1MCache: money.MustParse("0.50", "CNY"),
		ValidFrom:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestComputeUsageCharge(t *testing.T) {
	price := usageTestPrice()
	tests := []struct {
		name           string
		in, out, cache int64
		want           string
		price          *pricing.UsagePrice
		wantErr        bool
	}{
		{name: "input 1M", in: 1_000_000, want: "2.00"},
		{name: "output 1M", out: 1_000_000, want: "8.00"},
		{name: "cache subset of input", in: 1_000_000, cache: 400_000, want: "1.40"},
		{name: "mixed", in: 2_000_000, out: 500_000, cache: 500_000, want: "7.25"}, // 1.5M*2 + .5M*.5 + .5M*8 = 3+0.25+4
		{name: "round half away from zero", in: 1, out: 1, want: "0.00"},
		{name: "small nonzero rounds", in: 25_000, out: 0, want: "0.05"},
		{name: "zero tokens", want: "0.00"},
		{name: "cache clamped to input", in: 1_000_000, cache: 2_000_000, want: "0.50"},
		{name: "negative in", in: -1, wantErr: true},
		{name: "negative out", out: -1, wantErr: true},
		{name: "negative cache", cache: -1, wantErr: true},
		{name: "currency mismatch", in: 1_000_000, wantErr: true, price: func() *pricing.UsagePrice {
			p := price
			p.Per1MOut = money.MustParse("8.00", "USD")
			return &p
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := price
			if tc.price != nil {
				p = *tc.price
			}
			got, err := billing.ComputeUsageCharge(p, tc.in, tc.out, tc.cache)
			if tc.wantErr {
				if !errors.Is(err, billing.ErrInvalidInput) {
					t.Fatalf("error = %v, want ErrInvalidInput", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ComputeUsageCharge: %v", err)
			}
			if got.ValueString() != tc.want || got.Currency() != "CNY" {
				t.Fatalf("charge = %s, want %s CNY", got, tc.want)
			}
		})
	}
}

func TestEvaluateUsageCapThresholds(t *testing.T) {
	cap := money.MustParse("50.00", "CNY")
	tests := []struct {
		used            string
		warned, reached bool
	}{
		{"0.00", false, false},
		{"39.99", false, false},
		{"40.00", true, false},
		{"49.999999", true, false},
		{"50.00", true, true},
		{"50.000001", true, true},
	}
	for _, tc := range tests {
		used := money.MustParse(tc.used, "CNY")
		warned, reached, err := billing.EvaluateUsageCap(cap, used)
		if err != nil {
			t.Fatalf("EvaluateUsageCap(%s): %v", tc.used, err)
		}
		if warned != tc.warned || reached != tc.reached {
			t.Fatalf("used %s => warned=%v reached=%v, want %v/%v", tc.used, warned, reached, tc.warned, tc.reached)
		}
	}
	// Zero cap means no usage is allowed and is immediately reached.
	zero := money.MustParse("0.00", "CNY")
	warned, reached, err := billing.EvaluateUsageCap(zero, money.MustParse("0.00", "CNY"))
	if err != nil || warned || !reached {
		t.Fatalf("zero cap evaluated warned=%v reached=%v err=%v", warned, reached, err)
	}
	// Currency mismatch and negatives fail closed.
	if _, _, err := billing.EvaluateUsageCap(cap, money.MustParse("1.00", "USD")); err == nil {
		t.Fatal("EvaluateUsageCap accepted currency mismatch")
	}
	if _, _, err := billing.EvaluateUsageCap(money.MustParse("-1.00", "CNY"), money.MustParse("0.00", "CNY")); err == nil {
		t.Fatal("EvaluateUsageCap accepted negative cap")
	}
}

func TestDayWindowLocalTimezone(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-18 16:30 UTC is 2026-12-19 00:30 in Asia/Shanghai.
	now := time.Date(2026, 12, 18, 16, 30, 0, 0, time.UTC)
	start, end := billing.DayWindow(now, loc)
	if start != time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC) ||
		end != time.Date(2026, 12, 19, 16, 0, 0, 0, time.UTC) {
		t.Fatalf("DayWindow = %v .. %v", start, end)
	}
	// Just before local midnight belongs to the previous local day.
	before := time.Date(2026, 12, 18, 15, 59, 59, 0, time.UTC)
	start2, end2 := billing.DayWindow(before, loc)
	if start2 != time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC) ||
		end2 != time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC) {
		t.Fatalf("DayWindow before midnight = %v .. %v", start2, end2)
	}
}
