package policy

import (
	"reflect"
	"strings"
	"testing"
)

func validPolicy() Policy {
	return Policy{
		Agent:    "ag_test123",
		Version:  1,
		Currency: "CNY",
		Caps: Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    2,
		},
		Renewal: Renewal{
			Mode:              "ask",
			RenewPeriodDays:   1,
			MaxCostPerRenewal: "80.00",
		},
	}
}

func TestPolicyValidate(t *testing.T) {
	if err := validPolicy().Validate(); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}

	badCases := []struct {
		name   string
		mutate func(*Policy)
	}{
		{"empty agent", func(p *Policy) { p.Agent = "" }},
		{"bad version", func(p *Policy) { p.Version = 0 }},
		{"bad currency", func(p *Policy) { p.Currency = "XXX" }},
		{"bad spend per lease", func(p *Policy) { p.Caps.SpendPerLeaseMax = "abc" }},
		{"negative cap", func(p *Policy) { p.Caps.SpendPerMonthMax = "-1" }},
		{"usage cap wrong precision", func(p *Policy) { p.Caps.UsagePerLeasePerDayMax = "1.1234567" }},
		{"negative concurrent", func(p *Policy) { p.Caps.MaxConcurrentLeases = -1 }},
		{"bad renewal mode", func(p *Policy) { p.Renewal.Mode = "always" }},
		{"bad renew period", func(p *Policy) { p.Renewal.RenewPeriodDays = 0 }},
		{"bad max cost", func(p *Policy) { p.Renewal.MaxCostPerRenewal = "free" }},
		{"negative max cost", func(p *Policy) { p.Renewal.MaxCostPerRenewal = "-5" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPolicy()
			tc.mutate(&p)
			if err := p.Validate(); err == nil {
				t.Fatal("Validate() = nil, want error")
			}
		})
	}
}

func TestCanonicalBodyIsStableAndHashed(t *testing.T) {
	p := validPolicy()
	body, hash, err := CanonicalBody(p)
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	if len(body) == 0 || len(hash) != 32 {
		t.Fatalf("body len=%d hash len=%d", len(body), len(hash))
	}
	body2, hash2, err := CanonicalBody(p)
	if err != nil {
		t.Fatalf("CanonicalBody second: %v", err)
	}
	if string(body) != string(body2) || hash != hash2 {
		t.Fatal("CanonicalBody is not deterministic")
	}

	q := p
	q.Caps.SpendPerLeaseMax = "201.00"
	_, hash3, err := CanonicalBody(q)
	if err != nil {
		t.Fatalf("CanonicalBody changed: %v", err)
	}
	if hash3 == hash {
		t.Fatal("hash did not change when policy changed")
	}

	parsed, err := Parse(body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !reflect.DeepEqual(parsed, p) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", parsed, p)
	}
}

func TestNormalizeScopes(t *testing.T) {
	scopes, err := NormalizeScopes([]string{"lease", "read", "read"})
	if err != nil {
		t.Fatalf("NormalizeScopes: %v", err)
	}
	if !reflect.DeepEqual(scopes, []string{"read", "lease"}) {
		t.Errorf("scopes = %v, want [read lease]", scopes)
	}
	for _, bad := range [][]string{nil, {}, {"admin"}, {"read", "admin"}} {
		if _, err := NormalizeScopes(bad); err == nil {
			t.Errorf("NormalizeScopes(%v) = nil error, want rejection", bad)
		}
	}
	if _, err := NormalizeScopes([]string{" read "}); err == nil {
		t.Error("NormalizeScopes accepted whitespace-altered scope")
	}
	if !strings.Contains(validPolicy().Caps.SpendPerLeaseMax, "200") {
		t.Fatal("sanity")
	}
}
