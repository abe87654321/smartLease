package perf

import (
	"testing"
	"time"
)

func TestDefaultSettings(t *testing.T) {
	s := DefaultSettings
	if s.Version != "2026-12-1" {
		t.Fatalf("Version = %q, want 2026-12-1", s.Version)
	}
	if s.MinGap != 0.05 || s.MinRounds != 72 || s.MaxFailureRate != 0.01 ||
		s.LeaderHold != 15*time.Minute || s.SlowCaseMargin != 1.10 ||
		s.ModelCheckMaxAge != 48*time.Hour || s.RequireModelCheck {
		t.Fatalf("DefaultSettings = %+v", s)
	}
}

func TestDefaultSettingsView(t *testing.T) {
	v := DefaultSettings.View()
	if v.Version != "2026-12-1" || v.MinGapPct != "5" || v.MinRounds != 72 ||
		v.MaxFailureRatePct != "1" || v.LeaderHoldMinutes != 15 ||
		v.SlowCaseMarginPct != "10" || v.ModelCheckMaxAgeHours != 48 || v.RequireModelCheck {
		t.Fatalf("DefaultSettings.View() = %+v", v)
	}
}

func TestWithModelCheckRequired(t *testing.T) {
	if DefaultSettings.RequireModelCheck {
		t.Fatal("DefaultSettings must keep RequireModelCheck false until owner approves step 6")
	}
	s := WithModelCheckRequired(DefaultSettings)
	if !s.RequireModelCheck || s.Version != VersionModelCheckRequired || s.Version == DefaultSettings.Version {
		t.Fatalf("WithModelCheckRequired = %+v, want new version %q and gate on", s, VersionModelCheckRequired)
	}
	if s.MinGap != DefaultSettings.MinGap || s.MinRounds != DefaultSettings.MinRounds || s.ModelCheckMaxAge != DefaultSettings.ModelCheckMaxAge {
		t.Fatalf("WithModelCheckRequired changed another setting: %+v", s)
	}
	// The original value is not mutated.
	if DefaultSettings.RequireModelCheck || DefaultSettings.Version != "2026-12-1" {
		t.Fatalf("DefaultSettings mutated: %+v", DefaultSettings)
	}
}

func TestRequestTypes(t *testing.T) {
	cases := map[string]RequestSpec{
		"chat": {
			Name: "chat", TokensIn: 1000, TokensOut: 300,
			Interval: 5 * time.Minute, Window: 24 * time.Hour, Rounds: 288,
			Block: time.Hour, Timeout: 60 * time.Second,
		},
		"coding": {
			Name: "coding", TokensIn: 10000, TokensOut: 1000,
			Interval: time.Hour, Window: 7 * 24 * time.Hour, Rounds: 168,
			Block: 6 * time.Hour, Timeout: 180 * time.Second,
		},
		"long_doc": {
			Name: "long_doc", TokensIn: 30000, TokensOut: 500,
			Interval: time.Hour, Window: 7 * 24 * time.Hour, Rounds: 168,
			Block: 6 * time.Hour, Timeout: 180 * time.Second,
		},
	}
	for name, want := range cases {
		got, ok := RequestType(name)
		if !ok || got != want {
			t.Fatalf("RequestType(%q) = %+v, %v; want %+v", name, got, ok, want)
		}
	}
	if _, ok := RequestType("bogus"); ok {
		t.Fatal("RequestType accepted an unknown type")
	}
}
