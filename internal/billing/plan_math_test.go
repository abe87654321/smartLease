package billing

// B2-06 unit tests: the plan expiry pro-rata refund math (IMPLEMENTATION.md
// §6.14, DESIGN.md §4.1) and the shared minor-unit rounding helper. Money is
// exact decimal end to end (SI-1: no binary floating point); rounding is
// half-away-from-zero to the currency's minor units.

import (
	"strings"
	"testing"

	"github.com/ql/compute-lease/internal/money"
)

// cn-gd DeepSeek-V4.1-Flash per-1M prices (the same fixture the int tests
// use): in/out/cache = 2.00 / 8.00 / 0.50 CNY.
var (
	testPerIn    = money.MustParse("2.00", "CNY")
	testPerOut   = money.MustParse("8.00", "CNY")
	testPerCache = money.MustParse("0.50", "CNY")
)

func TestRoundToMinorUnits(t *testing.T) {
	cases := []struct {
		name  string
		input string
		cur   string
		want  string
	}{
		{"cny_exact", "1.23", "CNY", "1.23"},
		{"cny_half_up", "1.005", "CNY", "1.01"},
		{"cny_half_down", "1.004999", "CNY", "1.00"},
		{"cny_trailing_zero", "1.5", "CNY", "1.50"},
		{"jpy_zero_places", "0.999", "JPY", "1"},
		{"jpy_half_up", "0.5", "JPY", "1"},
		{"jpy_half_down", "0.4999", "JPY", "0"},
		{"kwd_three_places", "1.0005", "KWD", "1.001"},
		{"usd", "10.999", "USD", "11.00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, err := money.Parse(tc.input, tc.cur)
			if err != nil {
				t.Fatalf("parse input: %v", err)
			}
			got, err := RoundToMinorUnits(in)
			if err != nil {
				t.Fatalf("RoundToMinorUnits: %v", err)
			}
			if got.ValueString() != tc.want || string(got.Currency()) != tc.cur {
				t.Fatalf("RoundToMinorUnits(%s %s) = %s %s, want %s %s",
					tc.input, tc.cur, got.ValueString(), got.Currency(), tc.want, tc.cur)
			}
		})
	}
}

func TestPlanRefundExactProRata(t *testing.T) {
	price := money.MustParse("28.00", "CNY") // 10M in + 1M out at 2.00/8.00 per 1M
	cases := []struct {
		name                          string
		price                         money.Amount
		perIn, perOut, perCache       money.Amount
		remIn, remOut, remCache       int64
		totalIn, totalOut, totalCache int64
		want                          string // canonical ValueString; "" with wantErr set means error
		wantErr                       bool
		errSubstr                     string
	}{
		{
			// Nothing used: the full price is refunded.
			name: "full_refund", price: price,
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 10_000_000, remOut: 1_000_000, remCache: 0,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 0,
			want: "28.00",
		},
		{
			// Fully used: 0.00, still a settlement (handled by the caller).
			name: "fully_used_zero_refund", price: price,
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 0, remOut: 0, remCache: 0,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 0,
			want: "0.00",
		},
		{
			// Half of both buckets remains: 10.00 + 4.00 = 14.00 remaining of
			// 28.00 total -> refund 28.00 x 14.00/28.00 = 14.00.
			name: "half_proportional", price: price,
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 5_000_000, remOut: 500_000, remCache: 0,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 0,
			want: "14.00",
		},
		{
			// The cache bucket carries its own weight: 10M in + 1M out + 2M
			// cache price 20.00 + 8.00 + 1.00 = 29.00; remaining 10M in + 1M
			// cache = 20.00 + 0.50 = 20.50 -> refund 29.00 x 20.50/29.00 =
			// 20.50.
			name: "cache_weighted", price: money.MustParse("29.00", "CNY"),
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 10_000_000, remOut: 0, remCache: 1_000_000,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 2_000_000,
			want: "20.50",
		},
		{
			// Repeating quotient rounded half-away-from-zero: 10.00 x
			// 1.00/3.00 = 3.333... -> 3.33.
			name: "repeating_rounds_down", price: money.MustParse("10.00", "CNY"),
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 500_000, remOut: 0, remCache: 0,
			totalIn: 1_500_000, totalOut: 0, totalCache: 0,
			want: "3.33",
		},
		{
			// Exact half at the third decimal rounds up: 10.00 x 1.00/16.00 =
			// 0.625 -> 0.63.
			name: "exact_half_rounds_up", price: money.MustParse("10.00", "CNY"),
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 500_000, remOut: 0, remCache: 0,
			totalIn: 8_000_000, totalOut: 0, totalCache: 0,
			want: "0.63",
		},
		{
			// 10.00 x 1.00/12.00 = 0.8333... -> 0.83.
			name: "rounds_down", price: money.MustParse("10.00", "CNY"),
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 500_000, remOut: 0, remCache: 0,
			totalIn: 6_000_000, totalOut: 0, totalCache: 0,
			want: "0.83",
		},
		{
			// The refund can never exceed the price (drift guard): remaining
			// above the total is capped at the price.
			name: "capped_at_price", price: price,
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 20_000_000, remOut: 2_000_000, remCache: 0,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 0,
			want: "28.00",
		},
		{
			// Large scale, repeating quotient: 10^12 in tokens at 2.00/1M =
			// 2,000,000.00 price; 333,333,333,333 remaining -> weighted
			// 666,666.666666 -> refund 666,666.67.
			name: "large_scale_exact", price: money.MustParse("2000000.00", "CNY"),
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: 333_333_333_333, remOut: 0, remCache: 0,
			totalIn: 1_000_000_000_000, totalOut: 0, totalCache: 0,
			want: "666666.67",
		},
		{
			// Zero-decimal currency: 3M in at 200 JPY/1M = 600 JPY price; 1M
			// remaining -> 600 x 200/600 = 200 JPY (no fractional places).
			name: "jpy_zero_places", price: money.MustParse("600", "JPY"),
			perIn: money.MustParse("200", "JPY"), perOut: money.MustParse("800", "JPY"), perCache: money.MustParse("50", "JPY"),
			remIn: 1_000_000, remOut: 0, remCache: 0,
			totalIn: 3_000_000, totalOut: 0, totalCache: 0,
			want: "200",
		},
		{
			// Zero-decimal rounding: remaining 123,456 in + 50,000 out =
			// 2.46912 + 4.0 = 6.46912 JPY -> 6 whole JPY.
			name: "jpy_rounds_to_whole_yen", price: money.MustParse("140", "JPY"),
			perIn: money.MustParse("20", "JPY"), perOut: money.MustParse("80", "JPY"), perCache: money.MustParse("5", "JPY"),
			remIn: 123_456, remOut: 50_000, remCache: 0,
			totalIn: 3_000_000, totalOut: 1_000_000, totalCache: 0,
			want: "6",
		},
		{
			// A plan whose full quota prices to zero cannot be settled
			// pro-rata: fail closed (data drift), never a silent 0.00.
			name: "zero_total_weighted_fails", price: money.MustParse("0.00", "CNY"),
			perIn: money.MustParse("0.00", "CNY"), perOut: money.MustParse("0.00", "CNY"), perCache: money.MustParse("0.00", "CNY"),
			remIn: 0, remOut: 0, remCache: 0,
			totalIn: 0, totalOut: 0, totalCache: 0,
			wantErr: true, errSubstr: "total weighted",
		},
		{
			name: "negative_remaining_fails", price: price,
			perIn: testPerIn, perOut: testPerOut, perCache: testPerCache,
			remIn: -1, remOut: 0, remCache: 0,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 0,
			wantErr: true, errSubstr: "negative",
		},
		{
			name: "currency_mismatch_fails", price: price,
			perIn: money.MustParse("2.00", "USD"), perOut: testPerOut, perCache: testPerCache,
			remIn: 5_000_000, remOut: 0, remCache: 0,
			totalIn: 10_000_000, totalOut: 1_000_000, totalCache: 0,
			wantErr: true, errSubstr: "currency",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PlanRefund(tc.price, tc.perIn, tc.perOut, tc.perCache,
				tc.remIn, tc.remOut, tc.remCache,
				tc.totalIn, tc.totalOut, tc.totalCache)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("PlanRefund = %v, want error %q", got, tc.errSubstr)
				}
				if tc.errSubstr != "" && !strings.Contains(err.Error(), tc.errSubstr) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("PlanRefund: %v", err)
			}
			if got.ValueString() != tc.want || got.Currency() != tc.price.Currency() {
				t.Fatalf("PlanRefund = %s %s, want %s %s",
					got.ValueString(), got.Currency(), tc.want, tc.price.Currency())
			}
		})
	}
}
