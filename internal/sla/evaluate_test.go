package sla

import (
	"errors"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

func d(s string) decimal.Decimal { return decimal.RequireFromString(s) }

func TestEffectiveUptimeDisputeRule(t *testing.T) {
	cases := []struct {
		name             string
		pUp, pN, cUp, cN int64
		want             string
		ok               bool
	}{
		{"none", 0, 0, 0, 0, "", false},
		{"platform only", 3, 4, 0, 0, "0.750000000000", true},
		{"client only", 0, 0, 1, 2, "0.500000000000", true},
		{"agree uses platform", 9, 10, 90, 100, "0.900000000000", true},
		{"disagree exactly 1pp uses platform", 99, 100, 98, 100, "0.990000000000", true},
		{"disagree >1pp choose higher client", 90, 100, 95, 100, "0.950000000000", true},
		{"disagree >1pp choose higher platform", 98, 100, 90, 100, "0.980000000000", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := EffectiveUptime(tc.pUp, tc.pN, tc.cUp, tc.cN)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if tc.ok && got.StringFixed(12) != tc.want {
				t.Fatalf("uptime = %s, want %s", got.StringFixed(12), tc.want)
			}
		})
	}
}

func TestEvaluateStatus(t *testing.T) {
	target := d("0.99")
	lat20 := d("20")
	rtts := func(vals ...string) []decimal.Decimal {
		out := make([]decimal.Decimal, 0, len(vals))
		for _, v := range vals {
			out = append(out, d(v))
		}
		return out
	}
	t.Run("no samples is ok without uptime", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{UptimeTarget: target, LatencyTarget: &lat20})
		if res.Status != "ok" || res.HasUptime || res.HasLatency {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("healthy", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{
			PlatformUp: 100, PlatformSamples: 100,
			PlatformRTTs: rtts("10", "11", "12", "20"),
			UptimeTarget: target, LatencyTarget: &lat20,
		})
		if res.Status != "ok" || !res.HasUptime || res.UptimeBelowTarget || res.LatencyAboveTarget {
			t.Fatalf("result = %+v", res)
		}
		if !res.HasLatency || !res.LatencyP95.Equal(d("20")) {
			t.Fatalf("latency p95 = %v (has=%v), want 20", res.LatencyP95, res.HasLatency)
		}
	})
	t.Run("uptime below target is breached", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{
			PlatformUp: 98, PlatformSamples: 100,
			PlatformRTTs: rtts("30"),
			UptimeTarget: target, LatencyTarget: &lat20,
		})
		if res.Status != "breached" || !res.UptimeBelowTarget {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("uptime ok but latency above target is degraded", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{
			PlatformUp: 100, PlatformSamples: 100,
			PlatformRTTs: rtts("10", "25"),
			UptimeTarget: target, LatencyTarget: &lat20,
		})
		if res.Status != "degraded" || !res.LatencyAboveTarget || res.UptimeBelowTarget {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("remote has no latency target", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{
			PlatformUp: 100, PlatformSamples: 100,
			PlatformRTTs: rtts("500"),
			UptimeTarget: target,
		})
		if res.Status != "ok" || res.HasLatency {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("client probes can surface a breach when favourable rule applies", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{
			PlatformUp: 80, PlatformSamples: 100,
			ClientUp: 100, ClientSamples: 100,
			UptimeTarget: target,
		})
		if res.Status != "ok" || !res.HasUptime || res.Uptime.StringFixed(2) != "1.00" {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("asymmetric latency p95 uses platform probes", func(t *testing.T) {
		res := EvaluateStatus(StatusInput{
			PlatformUp: 2, PlatformSamples: 2,
			PlatformRTTs: rtts("10", "11"),
			ClientRTTs:   rtts("500"),
			UptimeTarget: target, LatencyTarget: &lat20,
		})
		if res.Status != "ok" || !res.LatencyP95.Equal(d("11")) {
			t.Fatalf("result = %+v", res)
		}
	})
}

func TestCreditTier(t *testing.T) {
	tiers := []contract.CreditTier{
		{Below: contract.MustDecimal("0.99"), Credit: contract.MustDecimal("0.10")},
		{Below: contract.MustDecimal("0.98"), Credit: contract.MustDecimal("0.25")},
		{Below: contract.MustDecimal("0.95"), Credit: contract.MustDecimal("0.50")},
	}
	cases := []struct {
		uptime string
		pct    string
		ok     bool
	}{
		{"1.00", "0", false},
		{"0.99", "0", false},
		{"0.989999", "0.10", true},
		{"0.98", "0.10", true},
		{"0.979999", "0.25", true},
		{"0.95", "0.25", true},
		{"0.949999", "0.50", true},
		{"0.50", "0.50", true},
	}
	for _, tc := range cases {
		pct, _, ok := CreditTier(d(tc.uptime), tiers)
		if ok != tc.ok || (ok && !pct.Equal(d(tc.pct))) {
			t.Errorf("CreditTier(%s) = %s ok=%v, want %s ok=%v", tc.uptime, pct, ok, tc.pct, tc.ok)
		}
	}
}

func TestCreditAmount(t *testing.T) {
	cases := []struct {
		rental, pct, want string
	}{
		{"69.00", "0.10", "6.90"},
		{"66.40", "0.25", "16.60"},
		{"1.01", "0.50", "0.51"}, // 0.505 rounds half away from zero
		{"100.00", "0.00", "0.00"},
	}
	for _, tc := range cases {
		got, err := CreditAmount(money.MustParse(tc.rental, "CNY"), d(tc.pct))
		if err != nil {
			t.Fatalf("CreditAmount(%s, %s): %v", tc.rental, tc.pct, err)
		}
		if got.ValueString() != tc.want || got.Currency() != "CNY" {
			t.Errorf("CreditAmount(%s, %s) = %s %s, want %s CNY", tc.rental, tc.pct, got.ValueString(), got.Currency(), tc.want)
		}
	}
	if _, err := CreditAmount(money.MustParse("10.00", "CNY"), d("-0.1")); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("negative percent err = %v", err)
	}
	if _, err := CreditAmount(money.MustParse("10.00", "CNY"), d("1.1")); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("over-1 percent err = %v", err)
	}
}

func TestComputePeriodStatsExcludesOnlyQualifyingMaintenance(t *testing.T) {
	start := time.Date(2026, 12, 20, 2, 0, 0, 0, time.FixedZone("CST", 8*3600))
	end := start.Add(3 * time.Hour)
	announced := start.Add(-72 * time.Hour)
	late := start.Add(-24 * time.Hour)
	inWindow := start.Add(30 * time.Minute)
	afterWindow := end.Add(time.Minute)
	samples := []Sample{
		{At: start.Add(-time.Hour), Source: "platform", Up: true, RTT: d("10"), HasRTT: true},
		{At: inWindow, Source: "platform", Up: false},
		{At: inWindow.Add(time.Minute), Source: "client", Up: false},
		{At: afterWindow, Source: "platform", Up: true, RTT: d("30"), HasRTT: true},
	}
	// Announced 72h ahead: samples in the window are excluded from uptime.
	stats := ComputePeriodStats(samples, []MaintenanceWindow{{Start: start, End: end, AnnouncedAt: announced}}, 72)
	if stats.PlatformSamples != 2 || stats.PlatformUp != 2 || stats.ClientSamples != 0 {
		t.Fatalf("excluded stats = %+v", stats)
	}
	if !stats.HasUptime || !stats.Uptime.Equal(d("1")) {
		t.Errorf("uptime = %s (has=%v)", stats.Uptime, stats.HasUptime)
	}
	// Late announcement counts as unannounced maintenance = downtime.
	stats = ComputePeriodStats(samples, []MaintenanceWindow{{Start: start, End: end, AnnouncedAt: late}}, 72)
	if stats.PlatformSamples != 3 || stats.PlatformUp != 2 || stats.ClientSamples != 1 {
		t.Fatalf("late-announced stats = %+v", stats)
	}
	// Uptime = platform 2/3 (client 0/1 differs by >1pp and is lower, so
	// platform applies), not 1.0.
	if stats.Uptime.Equal(d("1")) || !stats.Uptime.LessThan(d("0.99")) {
		t.Errorf("uptime = %s, want < 0.99", stats.Uptime)
	}
}

func TestValidateProbe(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	rtt := d("12.5")
	if err := ValidateProbe(time.Time{}, now, true, &rtt); err != nil {
		t.Errorf("zero-at up probe rejected: %v", err)
	}
	if err := ValidateProbe(time.Time{}, now, false, nil); err != nil {
		t.Errorf("down probe rejected: %v", err)
	}
	if err := ValidateProbe(time.Time{}, now, true, nil); !errors.Is(err, ErrInvalidRTT) {
		t.Errorf("up probe without rtt err = %v", err)
	}
	neg := d("-1")
	if err := ValidateProbe(time.Time{}, now, true, &neg); !errors.Is(err, ErrInvalidRTT) {
		t.Errorf("negative rtt err = %v", err)
	}
	huge := d("3600001")
	if err := ValidateProbe(time.Time{}, now, true, &huge); !errors.Is(err, ErrInvalidRTT) {
		t.Errorf("huge rtt err = %v", err)
	}
	skewed := now.Add(-6 * time.Minute)
	if err := ValidateProbe(skewed, now, false, nil); !errors.Is(err, ErrProbeClockSkew) {
		t.Errorf("old probe err = %v", err)
	}
	future := now.Add(6 * time.Minute)
	if err := ValidateProbe(future, now, false, nil); !errors.Is(err, ErrProbeClockSkew) {
		t.Errorf("future probe err = %v, want ErrProbeClockSkew", err)
	}
	okAt := now.Add(-4 * time.Minute)
	if err := ValidateProbe(okAt, now, false, nil); err != nil {
		t.Errorf("skew within 5m rejected: %v", err)
	}
	okFuture := now.Add(4 * time.Minute)
	if err := ValidateProbe(okFuture, now, false, nil); err != nil {
		t.Errorf("future skew within 5m rejected: %v", err)
	}
}

func TestValidateMaintenanceWindow(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	reg := region.Region{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN", Enabled: true}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	validStart := time.Date(2026, 12, 10, 2, 0, 0, 0, loc)
	validEnd := validStart.Add(2 * time.Hour)
	check := func(name string, starts, ends, at time.Time, existing []MaintenanceWindow, blackouts map[string]bool, notice, maxHours int, want error) {
		t.Helper()
		err := ValidateMaintenanceWindow(reg, starts, ends, at, existing, blackouts, notice, maxHours)
		if want == nil {
			if err != nil {
				t.Errorf("%s: unexpected err %v", name, err)
			}
			return
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
	}
	check("valid", validStart, validEnd, now, nil, nil, 72, 4, nil)
	check("short notice", validStart, validEnd, validStart.Add(-71*time.Hour), nil, nil, 72, 4, ErrMaintenanceNoticeTooShort)
	check("before valley", validStart.Add(-time.Hour), validEnd.Add(-time.Hour), now, nil, nil, 72, 4, ErrMaintenanceConstraint)
	check("after valley", validStart.Add(3*time.Hour), validStart.Add(5*time.Hour), now, nil, nil, 72, 4, ErrMaintenanceConstraint)
	check("ends after valley", validStart.Add(time.Hour), validStart.Add(4*time.Hour), now, nil, nil, 72, 4, ErrMaintenanceConstraint)
	check("crosses local day", validStart.Add(2*time.Hour), validStart.Add(4*time.Hour), now, nil, nil, 72, 4, ErrMaintenanceConstraint)
	check("blackout date", validStart, validEnd, now, nil, map[string]bool{"2026-12-10": true}, 72, 4, ErrMaintenanceConstraint)
	existing := []MaintenanceWindow{{Start: validStart.AddDate(0, 0, 1), End: validStart.AddDate(0, 0, 1).Add(2 * time.Hour), AnnouncedAt: now}}
	check("monthly budget exactly reached", validStart.AddDate(0, 0, 2), validStart.AddDate(0, 0, 2).Add(2*time.Hour), now, existing, nil, 72, 4, nil)
	check("monthly budget exceeded", validStart.AddDate(0, 0, 2), validStart.AddDate(0, 0, 2).Add(2*time.Hour+time.Minute), now, existing, nil, 72, 4, ErrMaintenanceConstraint)
	otherMonth := []MaintenanceWindow{{Start: validStart.AddDate(0, 1, 0), End: validStart.AddDate(0, 1, 0).Add(3 * time.Hour), AnnouncedAt: now}}
	check("other month not counted", validStart, validStart.Add(3*time.Hour), now, otherMonth, nil, 72, 4, nil)
	check("ends before starts", validEnd, validStart, now, nil, nil, 72, 4, ErrInvalidInput)
}
