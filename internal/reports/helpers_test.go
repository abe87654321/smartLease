package reports

import (
	"errors"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

func TestResolveWindowDefaultsAndParsing(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 18:00 local

	t.Run("month-to-date default", func(t *testing.T) {
		w, err := resolveWindow(TypeSummary, now, loc, "", "")
		if err != nil {
			t.Fatalf("resolveWindow: %v", err)
		}
		wantFrom := time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC)
		if !w.From.Equal(wantFrom) || !w.To.Equal(now) {
			t.Fatalf("window = [%s, %s], want [%s, %s]", w.From, w.To, wantFrom, now)
		}
	})

	t.Run("trailing 7d default for performance/sla/anomalies", func(t *testing.T) {
		for _, typ := range []Type{TypePerformance, TypeSLA, TypeAnomalies} {
			w, err := resolveWindow(typ, now, loc, "", "")
			if err != nil {
				t.Fatalf("%s: %v", typ, err)
			}
			if !w.To.Equal(now) || !w.From.Equal(now.Add(-7*24*time.Hour)) {
				t.Fatalf("%s window = [%s, %s]", typ, w.From, w.To)
			}
		}
	})

	t.Run("relative from anchored at to", func(t *testing.T) {
		w, err := resolveWindow(TypeUsage, now, loc, "24h", "2026-12-18T00:00:00Z")
		if err != nil {
			t.Fatalf("%v", err)
		}
		if !w.To.Equal(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)) ||
			!w.From.Equal(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("window = [%s, %s]", w.From, w.To)
		}
	})

	t.Run("from only uses month start to now", func(t *testing.T) {
		from := "2026-12-10T00:00:00Z"
		w, err := resolveWindow(TypeCost, now, loc, from, "")
		if err != nil {
			t.Fatalf("%v", err)
		}
		if !w.From.Equal(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)) || !w.To.Equal(now) {
			t.Fatalf("window = [%s, %s]", w.From, w.To)
		}
	})

	t.Run("to only uses type default start", func(t *testing.T) {
		w, err := resolveWindow(TypePerformance, now, loc, "", "2026-12-18T00:00:00Z")
		if err != nil {
			t.Fatalf("%v", err)
		}
		if !w.To.Equal(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)) ||
			!w.From.Equal(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("window = [%s, %s]", w.From, w.To)
		}
	})

	bad := []struct {
		name     string
		from, to string
	}{
		{"bad from", "not-a-date", ""},
		{"bad to", "", "not-a-date"},
		{"zero relative", "0d", ""},
		{"negative relative", "-1d", ""},
		{"unknown unit", "5x", ""},
		{"from equals to", "2026-12-18T00:00:00Z", "2026-12-18T00:00:00Z"},
		{"from after to", "2026-12-19T00:00:00Z", "2026-12-18T00:00:00Z"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resolveWindow(TypeUsage, now, loc, tt.from, tt.to)
			if !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("resolveWindow(%q, %q) err = %v, want ErrInvalidWindow", tt.from, tt.to, err)
			}
		})
	}
}

func TestReportETag(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	base := Report{
		Type: TypeSummary, Region: "cn-gd", Currency: "CNY",
		GeneratedAt: now,
		Data: map[string]any{
			"active_leases": int64(2),
			"total":         money.MustParse("12.34", "CNY"),
		},
		SourceRefs: map[string]string{
			"active_leases": "metric:summary:2026-12-01T00:00:00Z:2026-12-18T10:00:00Z",
			"total":         "ledger:cn-gd:1..3",
		},
	}
	etag := base.ETag("json")
	if etag == "" || etag[0] != '"' || etag[len(etag)-1] != '"' {
		t.Fatalf("ETag = %q, want quoted strong tag", etag)
	}
	later := base
	later.GeneratedAt = now.Add(time.Hour)
	if got := later.ETag("json"); got != etag {
		t.Errorf("ETag changed with generated_at: %q != %q", got, etag)
	}
	if md := base.ETag("md"); md == etag {
		t.Error("md and json ETags must differ (different representations)")
	}
	changed := base
	changed.Data = map[string]any{"active_leases": int64(3)}
	if got := changed.ETag("json"); got == etag {
		t.Error("ETag did not change when data changed")
	}
	refChanged := base
	refChanged.SourceRefs = map[string]string{"active_leases": "metric:other"}
	if got := refChanged.ETag("json"); got == etag {
		t.Error("ETag did not change when source_refs changed")
	}
}

func TestReportETagIgnoresClockBounds(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	etagAt := func(typ Type, at time.Time, from, to string) string {
		t.Helper()
		w, err := resolveWindow(typ, at, loc, from, to)
		if err != nil {
			t.Fatalf("resolveWindow: %v", err)
		}
		return Report{
			Type: typ, Region: "cn-gd", Currency: "CNY", GeneratedAt: at,
			Data:        map[string]any{"active_leases": int64(2), "window": windowMap(w)},
			SourceRefs:  map[string]string{"active_leases": metricRef("leases", w.From, w.To)},
			clockBounds: clockBoundsFor(typ, w, from, to),
		}.ETag("json")
	}
	tests := []struct {
		name       string
		typ        Type
		from, to   string
		elapsed    time.Duration
		wantStable bool
	}{
		{"month to date", TypeSummary, "", "", time.Hour, true},
		{"trailing default", TypeSLA, "", "", time.Hour, true},
		{"relative from", TypeUsage, "24h", "", time.Hour, true},
		{"explicit from", TypeUsage, "2026-12-05T00:00:00Z", "", time.Hour, true},
		{"explicit window", TypeUsage, "2026-12-05T00:00:00Z", "2026-12-06T00:00:00Z", time.Hour, true},
		{"new local month", TypeSummary, "", "", 20 * 24 * time.Hour, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, after := etagAt(tt.typ, now, tt.from, tt.to), etagAt(tt.typ, now.Add(tt.elapsed), tt.from, tt.to)
			if (before == after) != tt.wantStable {
				t.Errorf("ETag stable = %t, want %t", before == after, tt.wantStable)
			}
		})
	}
	if etagAt(TypeUsage, now, "2026-12-05T00:00:00Z", "2026-12-06T00:00:00Z") == etagAt(TypeUsage, now, "2026-12-05T00:00:00Z", "2026-12-07T00:00:00Z") {
		t.Error("ETag must differ between explicit windows")
	}
}

func TestPercentile95(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"empty", nil, ""},
		{"single", []string{"11"}, "11"},
		{"sorted small", []string{"1", "2", "3", "4", "5"}, "5"},
		{"unsorted 20", []string{
			"20", "1", "19", "2", "18", "3", "17", "4", "16", "5",
			"15", "6", "14", "7", "13", "8", "12", "9", "11", "10",
		}, "19"},
		{"decimals", []string{"10.5", "11.25", "9.75"}, "11.25"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var vals []decimal.Decimal
			for _, s := range tt.in {
				vals = append(vals, decimal.RequireFromString(s))
			}
			got := percentile95(vals)
			if tt.want == "" {
				if got != "" {
					t.Fatalf("percentile95 = %q, want empty", got)
				}
				return
			}
			if got != tt.want {
				t.Fatalf("percentile95 = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseReportType(t *testing.T) {
	for _, s := range []string{"summary", "usage", "cost", "performance", "sla", "anomalies"} {
		typ, err := ParseType(s)
		if err != nil || string(typ) != s {
			t.Errorf("ParseType(%q) = %q, %v", s, typ, err)
		}
	}
	if _, err := ParseType("bogus"); !errors.Is(err, ErrUnsupportedType) {
		t.Errorf("ParseType(bogus) err = %v", err)
	}
}
