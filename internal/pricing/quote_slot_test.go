package pricing

import (
	"errors"
	"testing"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
)

// TestSlotHoldExactArithmetic pins the B3-05 short-slot prepay hold:
// rate_per_day × hours / 24, exact decimal, rounded half-away-from-zero to
// the currency's minor units (hard rule 1: money is never a float; the
// rounding matches billing.HourlyCharge so hold and settlement agree).
func TestSlotHoldExactArithmetic(t *testing.T) {
	cases := []struct {
		name  string
		rate  string
		cur   string
		hours int
		want  string
	}{
		{"cny 69.00 x 4h", "69.00", "CNY", 4, "11.50"},
		{"cny 69.00 x 5h half away from zero", "69.00", "CNY", 5, "14.38"}, // 14.375
		{"cny 69.00 x 24h full day", "69.00", "CNY", 24, "69.00"},
		{"cny 69.00 x 168h seven days", "69.00", "CNY", 168, "483.00"},
		{"cny 69.00 x 1h", "69.00", "CNY", 1, "2.88"}, // 2.875
		{"usd 8.00 x 1h", "8.00", "USD", 1, "0.33"},   // 0.3333...
		{"zero-decimal jpy 6900 x 4h", "6900", "JPY", 4, "1150"},
		{"zero-decimal jpy 6900 x 5h half away", "6900", "JPY", 5, "1438"}, // 1437.5
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rate := money.MustParse(tc.rate, tc.cur)
			got, err := SlotHold(rate, tc.hours)
			if err != nil {
				t.Fatalf("SlotHold: %v", err)
			}
			if got.Currency() != money.Currency(tc.cur) || got.ValueString() != tc.want {
				t.Fatalf("SlotHold(%s %s, %dh) = %s %s, want %s %s",
					tc.rate, tc.cur, tc.hours, got.ValueString(), got.Currency(), tc.want, tc.cur)
			}
		})
	}
}

func TestSlotHoldValidation(t *testing.T) {
	for _, hours := range []int{0, -1, 169} {
		if _, err := SlotHold(money.MustParse("69.00", "CNY"), hours); !errors.Is(err, ErrInvalidQuote) {
			t.Errorf("SlotHold(hours=%d) err = %v, want ErrInvalidQuote", hours, err)
		}
	}
	if _, err := SlotHold(money.Amount{}, 4); !errors.Is(err, ErrInvalidQuote) {
		t.Errorf("SlotHold(empty amount) err = %v, want ErrInvalidQuote", err)
	}
	if _, err := SlotHold(money.MustParse("0.00", "CNY"), 4); !errors.Is(err, ErrInvalidQuote) {
		t.Errorf("SlotHold(zero rate) err = %v, want ErrInvalidQuote", err)
	}
}

// TestQuoteLeaseShortSlotProration pins the slot quote: the prepay hold is
// the pro-rated list rate and the day figure is ceil(hours/24) so every
// day-based consumer stays valid.
func TestQuoteLeaseShortSlotProration(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	q, err := cat.QuoteLease(QuoteLeaseRequest{
		Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodHours: 4,
	}, quoteNow)
	if err != nil {
		t.Fatalf("QuoteLease slot: %v", err)
	}
	if q.PeriodHours != 4 || q.PeriodDays != 1 {
		t.Fatalf("slot quote period = %dh/%dd, want 4h/1d (ceil)", q.PeriodHours, q.PeriodDays)
	}
	if q.ListRatePerDay.ValueString() != "69.00" || q.PrepayHold.ValueString() != "11.50" {
		t.Fatalf("slot quote rates = %s / %s, want 69.00 / 11.50 CNY", q.ListRatePerDay, q.PrepayHold)
	}
	if q.Currency != "CNY" || q.NodeClass != "dgx-spark-128g" || q.RecipeID != "rc-12" {
		t.Fatalf("slot quote identity = %+v", q)
	}

	// A slot quote keeps the same fit/benchmark surface as a day quote.
	if !q.Fit.Fits || q.Benchmark.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("slot quote fit/benchmark = %+v / %+v", q.Fit, q.Benchmark)
	}
}

// TestQuoteLeaseSlotValidation pins the day/slot request split: exactly one
// of period_days / period_hours, and the fixed 1..168 h slot range (the
// configured minimum is enforced by the caller, not the catalog).
func TestQuoteLeaseSlotValidation(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)
	base := QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12"}
	cases := []struct {
		name string
		req  QuoteLeaseRequest
	}{
		{"both set", QuoteLeaseRequest{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodDays: 1, PeriodHours: 4}},
		{"neither set", QuoteLeaseRequest{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID}},
		{"zero days with hours zero", QuoteLeaseRequest{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodDays: 0}},
		{"slot above max", QuoteLeaseRequest{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodHours: 169}},
		{"slot zero (not a slot, no days)", QuoteLeaseRequest{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodHours: 0, PeriodDays: 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cat.QuoteLease(tc.req, quoteNow); !errors.Is(err, ErrInvalidQuote) {
				t.Fatalf("QuoteLease(%+v) err = %v, want ErrInvalidQuote", tc.req, err)
			}
		})
	}
	// The boundaries are accepted.
	for _, req := range []QuoteLeaseRequest{
		{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodDays: 1},
		{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodHours: 1},
		{Region: base.Region, NodeClass: base.NodeClass, RecipeID: base.RecipeID, PeriodHours: 168},
	} {
		if _, err := cat.QuoteLease(req, quoteNow); err != nil {
			t.Fatalf("QuoteLease(%+v) err = %v, want success", req, err)
		}
	}
}

// TestSlotQuoteProrationMatchesCeilPeriodDays keeps the quote's day figure in
// sync with contract.CeilPeriodDays (the value stored in leases.period_days,
// the contract term and the confirmation subject).
func TestSlotQuoteProrationMatchesCeilPeriodDays(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)
	for _, h := range []int{1, 4, 23, 24, 25, 48, 167, 168} {
		q, err := cat.QuoteLease(QuoteLeaseRequest{
			Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodHours: h,
		}, quoteNow)
		if err != nil {
			t.Fatalf("QuoteLease(%dh): %v", h, err)
		}
		if q.PeriodDays != contract.CeilPeriodDays(h) {
			t.Fatalf("quote period_days for %dh = %d, want contract.CeilPeriodDays = %d",
				h, q.PeriodDays, contract.CeilPeriodDays(h))
		}
		want, err := SlotHold(q.ListRatePerDay, h)
		if err != nil {
			t.Fatal(err)
		}
		if q.PrepayHold.ValueString() != want.ValueString() {
			t.Fatalf("quote prepay for %dh = %s, want SlotHold %s", h, q.PrepayHold, want)
		}
	}
}
