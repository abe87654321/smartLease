package billing

// Unit tests for the B2-07 throughput-guarantee math (IMPLEMENTATION.md
// §6.14): window alignment, nearest-rank p95, the exact tier thresholds, and
// the pro-rata fee/credit rounding. No database — pure exact-decimal
// arithmetic (SI-1). The database behaviour (claim, locks, wallet, ledger,
// event, dedupe) is pinned by TestInt_PlanGuarantee* (CI) and SI-34 (static).

import (
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

func TestGuaranteeWindowEnd(t *testing.T) {
	d := func(s string) time.Time {
		tm, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	for _, tc := range []struct {
		name string
		now  string
		w    int
		want string
	}{
		{"mid-hour", "2026-12-20T12:37:00Z", 60, "2026-12-20T12:00:00Z"},
		// A window ending exactly at now is completed.
		{"exactly on the grid", "2026-12-20T12:00:00Z", 60, "2026-12-20T12:00:00Z"},
		{"one second before the grid", "2026-12-20T11:59:59Z", 60, "2026-12-20T11:00:00Z"},
		// 45-minute windows align to the epoch, not to the clock hour.
		{"45-minute window", "2026-12-20T12:20:00Z", 45, "2026-12-20T12:00:00Z"},
		{"5-minute window", "2026-12-20T03:14:59Z", 5, "2026-12-20T03:10:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := guaranteeWindowEnd(d(tc.now), tc.w)
			if want := d(tc.want); !got.Equal(want) {
				t.Fatalf("guaranteeWindowEnd(%s, %d) = %s, want %s", tc.now, tc.w, got.Format(time.RFC3339), want.Format(time.RFC3339))
			}
		})
	}
}

func TestP95NearestRank(t *testing.T) {
	seq := func(n int) []decimal.Decimal {
		out := make([]decimal.Decimal, n)
		for i := range out {
			out[i] = decimal.NewFromInt(int64(i + 1))
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		values []decimal.Decimal
		want   int64
	}{
		{"single sample is its own p95", []decimal.Decimal{decimal.NewFromInt(5)}, 5},
		{"twenty samples take the 19th", seq(20), 19},
		{"twenty-one samples take the 20th", seq(21), 20},
		{"one hundred samples take the 95th", seq(100), 95},
		{"two samples take the 2nd (ceil 1.9)", []decimal.Decimal{decimal.NewFromInt(10), decimal.NewFromInt(100)}, 100},
		{"unsorted input", []decimal.Decimal{decimal.NewFromInt(3), decimal.NewFromInt(1), decimal.NewFromInt(2)}, 3},
		{"duplicates", []decimal.Decimal{decimal.NewFromInt(7), decimal.NewFromInt(7), decimal.NewFromInt(7), decimal.NewFromInt(7)}, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p95NearestRank(tc.values); got.IntPart() != tc.want {
				t.Fatalf("p95 = %s, want %d", got.String(), tc.want)
			}
		})
	}
	// The input slice must not be mutated.
	in := []decimal.Decimal{decimal.NewFromInt(3), decimal.NewFromInt(1), decimal.NewFromInt(2)}
	_ = p95NearestRank(in)
	if in[0].IntPart() != 3 || in[1].IntPart() != 1 || in[2].IntPart() != 2 {
		t.Fatalf("p95NearestRank mutated its input: %v", in)
	}
}

func TestGuaranteeDecodeTier(t *testing.T) {
	// min decode floor 52 tok/s (the rc-12 benchmark). obs = tokens*1000/dur.
	minDecode := decimal.NewFromInt(52)
	for _, tc := range []struct {
		name       string
		tokensOut  int64
		durationMS int64
		want       int
	}{
		{"healthy above floor", 260_000, 4_000_000, 0},                 // obs 65
		{"exactly at floor is no shortfall", 260_000, 5_000_000, 0},    // obs 52
		{"any shortfall credits 10", 250_000, 5_000_000, 10},           // obs 50, 3.85%
		{"shortfall exactly 10 credits 25", 234_000, 5_000_000, 25},    // obs 46.8
		{"shortfall just above 10 credits 25", 230_000, 5_000_000, 25}, // obs 46
		{"shortfall just below 20 credits 25", 208_500, 5_000_000, 25}, // obs 41.7
		{"shortfall exactly 20 credits 50", 208_000, 5_000_000, 50},    // obs 41.6
		{"deep shortfall credits 50", 200_000, 5_000_000, 50},          // obs 40
		{"no measured duration earns no decode tier", 200_000, 0, 0},
		{"no tokens earns no decode tier", 0, 5_000_000, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := guaranteeDecodeTier(tc.tokensOut, tc.durationMS, minDecode); got != tc.want {
				t.Fatalf("tier = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestGuaranteeTTFTTier(t *testing.T) {
	// max ttft floor 1500 ms (the rc-12 benchmark); thresholds are STRICT.
	maxTTFT := decimal.NewFromInt(1500)
	for _, tc := range []struct {
		name     string
		observed string
		want     int
	}{
		{"at floor", "1500", 0},
		{"ratio exactly 1.1 is NOT a breach", "1650", 0},
		{"ratio just above 1.1 credits 25", "1651", 25},
		{"ratio exactly 1.25 is NOT 50", "1875", 25},
		{"ratio just above 1.25 credits 50", "1876", 50},
		{"fractional sample", "1650.5", 25},
		{"zero observed", "0", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs, err := decimal.NewFromString(tc.observed)
			if err != nil {
				t.Fatal(err)
			}
			if got := guaranteeTTFTTier(obs, maxTTFT); got != tc.want {
				t.Fatalf("tier = %d, want %d", got, tc.want)
			}
		})
	}
	if got := guaranteeTTFTTier(decimal.NewFromInt(2000), decimal.Zero); got != 0 {
		t.Fatalf("zero floor tier = %d, want 0 (fail closed)", got)
	}
}

func TestGuaranteeWindowFee(t *testing.T) {
	cny := money.MustParse("28.00", "CNY")
	for _, tc := range []struct {
		name      string
		price     money.Amount
		w         int
		validDays int
		want      string
		wantErr   bool
	}{
		{"30-day plan hour", cny, 60, 30, "0.04", false}, // 28/720 = 0.03888...
		{"exact", money.MustParse("720.00", "CNY"), 60, 30, "1.00", false},
		{"half away from zero", money.MustParse("90.00", "CNY"), 60, 30, "0.13", false}, // 0.125
		{"jpy zero decimals", money.MustParse("1000", "JPY"), 60, 30, "1", false},       // 1.3888
		{"jpy rounds to zero", money.MustParse("45", "JPY"), 60, 30, "0", false},
		{"one hour of a 1-day plan", money.MustParse("10.00", "CNY"), 1, 1, "0.01", false},
		{"zero window", cny, 0, 30, "", true},
		{"zero valid days", cny, 60, 0, "", true},
		{"negative price", money.MustParse("-1.00", "CNY"), 60, 30, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := guaranteeWindowFee(tc.price, tc.w, tc.validDays)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("fee = %s, want error", got.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("fee: %v", err)
			}
			if got.ValueString() != tc.want {
				t.Fatalf("fee = %s, want %s %s", got.ValueString(), tc.want, got.Currency())
			}
		})
	}
}

func TestGuaranteeCreditAmount(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fee     money.Amount
		tier    int
		want    string
		wantErr bool
	}{
		{"10 percent of a small fee rounds to zero", money.MustParse("0.04", "CNY"), 10, "0.00", false},
		{"25 percent", money.MustParse("0.04", "CNY"), 25, "0.01", false},
		{"50 percent half away from zero", money.MustParse("0.39", "CNY"), 50, "0.20", false}, // 0.195
		{"50 percent exact", money.MustParse("0.04", "CNY"), 50, "0.02", false},
		{"jpy 50 percent of 1 jpy", money.MustParse("1", "JPY"), 50, "1", false}, // 0.5 -> 1
		{"jpy 10 percent of 1 jpy", money.MustParse("1", "JPY"), 10, "0", false},
		{"zero fee", money.MustParse("0.00", "CNY"), 50, "0.00", false},
		{"negative tier", money.MustParse("1.00", "CNY"), -1, "", true},
		{"tier above cap", money.MustParse("1.00", "CNY"), 51, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := guaranteeCreditAmount(tc.fee, tc.tier)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("credit = %s, want error", got.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("credit: %v", err)
			}
			if got.ValueString() != tc.want {
				t.Fatalf("credit = %s, want %s %s", got.ValueString(), tc.want, got.Currency())
			}
		})
	}
}

func TestGuaranteeWindowEvals(t *testing.T) {
	d := func(s string) time.Time {
		tm, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	purchasedAt := d("2026-12-20T10:00:00Z")
	latestEnd := d("2026-12-20T12:00:00Z")
	minDecode := decimal.NewFromInt(52)
	maxTTFT := decimal.NewFromInt(1500)

	row := func(start, end string, tokensOut, durationMS int64, ttft string) guaranteeRowSample {
		s := decimal.Zero
		if ttft != "" {
			s, _ = decimal.NewFromString(ttft)
		}
		return guaranteeRowSample{
			Start: d(start), End: d(end),
			TokensOut: tokensOut, DurationMS: durationMS, TTFTMs: s,
		}
	}
	wantEval := func(name string, rows []guaranteeRowSample, want []struct {
		ws, we string
		tier   int
	}) {
		t.Helper()
		got, err := guaranteeWindowEvals(rows, purchasedAt, latestEnd, 60, minDecode, maxTTFT)
		if err != nil {
			t.Fatalf("%s: evals: %v", name, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: evals = %+v, want %d", name, got, len(want))
		}
		for i, w := range want {
			if !got[i].WindowStart.Equal(d(w.ws)) || !got[i].WindowEnd.Equal(d(w.we)) {
				t.Fatalf("%s[%d]: window %s..%s, want %s..%s", name, i,
					got[i].WindowStart.Format(time.RFC3339), got[i].WindowEnd.Format(time.RFC3339), w.ws, w.we)
			}
			if got[i].TierPercent != w.tier {
				t.Fatalf("%s[%d]: tier = %d, want %d", name, i, got[i].TierPercent, w.tier)
			}
		}
	}

	// B2-08 (B2-07 review): a row that violates the measurement invariants
	// (end before start, negative tokens_out or duration_ms) fails the
	// evaluation CLOSED — it is never dropped, because a dropped row could
	// change the tier (and a downward drift would suppress credits).
	for _, bad := range []guaranteeRowSample{
		row("2026-12-20T11:00:00Z", "2026-12-20T10:59:00Z", 100_000, 1_000_000, ""), // end before start
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", -1, 1_000_000, ""),      // negative tokens
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 100_000, -5, ""),        // negative duration
	} {
		if _, err := guaranteeWindowEvals([]guaranteeRowSample{bad}, purchasedAt, latestEnd, 60, minDecode, maxTTFT); err == nil {
			t.Fatalf("invalid row %+v did not fail the evaluation closed", bad)
		}
	}

	// Window A [10:00,11:00): two measured batches aggregate — 300k tokens,
	// 7000 s total -> obs 42.857 -> shortfall 17.6% -> tier 25; the ttft
	// p95 of {1000,1500} is 1500 (healthy). Window B [11:00,12:00) is low
	// traffic at the WINDOW level (30k + 60k = 90k < 100k) -> no eval.
	// The straddling batch counts in NEITHER window; the pre-purchase and
	// not-yet-completed windows are outside the range.
	wantEval("aggregate + threshold + straddle + range", []guaranteeRowSample{
		row("2026-12-20T10:00:00Z", "2026-12-20T10:00:01Z", 200_000, 5_000_000, "1000"),
		row("2026-12-20T10:05:00Z", "2026-12-20T10:05:01Z", 100_000, 2_000_000, "1500"),
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 30_000, 1_000_000, ""),
		row("2026-12-20T11:30:00Z", "2026-12-20T11:30:01Z", 60_000, 1_300_000, "1400"),
		row("2026-12-20T10:59:59Z", "2026-12-20T11:00:01Z", 999_999, 1, "1"),
		row("2026-12-20T09:00:00Z", "2026-12-20T09:00:01Z", 999_999, 1, "1"),
		row("2026-12-20T12:30:00Z", "2026-12-20T12:30:01Z", 999_999, 1, "1"),
	}, []struct {
		ws, we string
		tier   int
	}{
		{"2026-12-20T10:00:00Z", "2026-12-20T11:00:00Z", 25},
	})

	// Active traffic (>= 100k) that is healthy on BOTH metrics -> no eval.
	wantEval("healthy window with traffic", []guaranteeRowSample{
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 150_000, 1_300_000, "1400"), // obs 115.4, ttft 0.933
	}, nil)

	// Exactly 100k tokens_out is ACTIVE traffic (>=); 99,999 is not.
	wantEval("threshold boundary included", []guaranteeRowSample{
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 100_000, 5_000_000, "2000"),
	}, []struct {
		ws, we string
		tier   int
	}{
		{"2026-12-20T11:00:00Z", "2026-12-20T12:00:00Z", 50}, // obs 20 -> 61.5% shortfall
	})
	wantEval("threshold boundary excluded", []guaranteeRowSample{
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 99_999, 5_000_000, "2000"),
	}, nil)

	// A zero-token batch still contributes a ttft sample (the doc's ttft
	// sample rule is unconditional on tokens_out), but never a duration
	// sample. Decode stays healthy (obs 52.002 >= 52); the zero-token row's
	// 1700 ms ttft alone breaches at ratio 1.133 -> 25 (not 50: <= 1.25).
	wantEval("ttft sample independent of tokens; zero-token duration ignored", []guaranteeRowSample{
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 100_000, 1_923_000, ""),
		row("2026-12-20T11:01:00Z", "2026-12-20T11:01:01Z", 0, 999_999_999, "1700"),
	}, []struct {
		ws, we string
		tier   int
	}{
		{"2026-12-20T11:00:00Z", "2026-12-20T12:00:00Z", 25},
	})

	// Unmeasured decode (no measured durations) earns no decode tier, but a
	// ttft breach still credits.
	wantEval("unmeasured decode, ttft breach only", []guaranteeRowSample{
		row("2026-12-20T11:00:00Z", "2026-12-20T11:00:01Z", 100_000, 0, "1700"),
	}, []struct {
		ws, we string
		tier   int
	}{
		{"2026-12-20T11:00:00Z", "2026-12-20T12:00:00Z", 25},
	})
}

func TestGuaranteeEvalObservedStrings(t *testing.T) {
	d := func(s string) time.Time {
		tm, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	ev := guaranteeWindowEval{
		WindowStart: d("2026-12-20T10:00:00Z"), WindowEnd: d("2026-12-20T11:00:00Z"),
		TokensOut: 234_000, TierPercent: 25, durationMS: 5_000_000,
		ttftP95: decimal.NewFromInt(1500), hasTTFT: true,
	}
	// 234_000 / 5000 s = 46.8 tok/s exactly.
	if got := ev.observedDecodeTokS(); got != "46.8" {
		t.Fatalf("observed decode = %q, want \"46.8\"", got)
	}
	if got := ev.observedTTFTMs(); got != "1500" {
		t.Fatalf("observed ttft = %q, want \"1500\"", got)
	}
	unmeasured := guaranteeWindowEval{TokensOut: 200_000, TierPercent: 25}
	if got := unmeasured.observedDecodeTokS(); got != "" {
		t.Fatalf("unmeasured decode = %q, want empty", got)
	}
	if got := unmeasured.observedTTFTMs(); got != "" {
		t.Fatalf("unmeasured ttft = %q, want empty", got)
	}
}
