package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSec_B5LeaseExpire_DaySignedExpiryRule pins the owner-directed money
// rule (B5-LEASE-EXPIRE, DECISIONS 2026-12-22): a signed DAY-BASED lease
// that never started (node_id IS NULL) whose period has ended
// (period_end <= now) is failed (signed -> failed scheduling_fail) by the
// lease timer with the prepay hold released in full, and the heartbeat
// pickup refuses it at the same period_end boundary (a late pickup BEFORE
// period_end stays valid). Slots keep their period_start boundary.
func TestSec_B5LeaseExpire_DaySignedExpiryRule(t *testing.T) {
	leaseSQL, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "lease.sql"))
	if err != nil {
		t.Fatalf("read db/queries/lease.sql: %v", err)
	}
	dayQuery := sqlcQueryBlock(string(leaseSQL), "ListSignedDayLeasesForTimers")
	if dayQuery == "" {
		t.Fatal("lease.sql: ListSignedDayLeasesForTimers missing")
	}
	for _, want := range []string{
		"state = 'signed'",
		"period_hours IS NULL", // day-based only — slots use their own sweep
		"node_id IS NULL",      // never started
		"period_end IS NOT NULL",
		"period_end <= sqlc.arg(now)",
	} {
		if !strings.Contains(dayQuery, want) {
			t.Fatalf("ListSignedDayLeasesForTimers missing %q", want)
		}
	}
	if strings.Contains(dayQuery, "period_start <=") {
		t.Fatal("ListSignedDayLeasesForTimers must use the period_end boundary, not period_start")
	}
	slotQuery := sqlcQueryBlock(string(leaseSQL), "ListSignedSlotLeasesForTimers")
	if slotQuery == "" {
		t.Fatal("lease.sql: ListSignedSlotLeasesForTimers missing (slot sweep must stay)")
	}
	for _, want := range []string{"period_hours IS NOT NULL", "period_start <= sqlc.arg(now)"} {
		if !strings.Contains(slotQuery, want) {
			t.Fatalf("ListSignedSlotLeasesForTimers missing %q", want)
		}
	}

	nodesSQL, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "nodes.sql"))
	if err != nil {
		t.Fatalf("read db/queries/nodes.sql: %v", err)
	}
	pickup := sqlcQueryBlock(string(nodesSQL), "FindSignedLeaseExcludingForUpdate")
	if pickup == "" {
		t.Fatal("nodes.sql: FindSignedLeaseExcludingForUpdate missing")
	}
	if !strings.Contains(pickup, "(l.period_hours IS NOT NULL OR l.period_end > sqlc.arg(now)::timestamptz)") {
		t.Fatal("FindSignedLeaseExcludingForUpdate must refuse expired day-based leases at period_end (slots keep their own gate)")
	}

	renewalSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "lease", "renewal.go"))
	if err != nil {
		t.Fatalf("read internal/lease/renewal.go: %v", err)
	}
	renewalText := string(renewalSrc)
	timers := si35FuncBody(renewalText, "func (s *Service) RunLeaseTimers(ctx context.Context)")
	if timers == "" {
		t.Fatal("renewal.go: RunLeaseTimers missing")
	}
	for _, want := range []string{"ListSignedDayLeasesForTimers", "failSignedExpiredSlot"} {
		if !strings.Contains(timers, want) {
			t.Fatalf("RunLeaseTimers missing %q", want)
		}
	}
	pred := si35FuncBody(renewalText, "func signedLeaseExpiredForTimers(")
	if pred == "" {
		t.Fatal("renewal.go: signedLeaseExpiredForTimers predicate missing")
	}
	for _, want := range []string{"periodHours > 0", "now.Before(periodStart)", "periodEnd.IsZero()", "now.Before(periodEnd)"} {
		if !strings.Contains(pred, want) {
			t.Fatalf("signedLeaseExpiredForTimers missing %q", want)
		}
	}
	failBody := si35FuncBody(renewalText, "func (s *Service) failSignedExpiredSlot(ctx context.Context")
	if failBody == "" {
		t.Fatal("renewal.go: failSignedExpiredSlot missing")
	}
	for _, want := range []string{
		"signedLeaseExpiredForTimers(", // in-tx boundary guard before the transition
		"billing.SettleSchedulingFailInTx",
		"!= StateSigned",
		"TriggerSchedulingFail",
		`"SCHEDULING_FAILED"`,
	} {
		if !strings.Contains(failBody, want) {
			t.Fatalf("failSignedExpiredSlot missing %q", want)
		}
	}

	registrySrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "nodes", "registry.go"))
	if err != nil {
		t.Fatalf("read internal/nodes/registry.go: %v", err)
	}
	heartbeat := si35FuncBody(string(registrySrc), "func (s *Service) heartbeatOnce(")
	if heartbeat == "" {
		t.Fatal("registry.go: heartbeatOnce missing")
	}
	if !strings.Contains(heartbeat, "Now:           ts(now)") ||
		!strings.Contains(heartbeat, "FindSignedLeaseExcludingForUpdate(") {
		t.Fatal("heartbeat pickup must pass the request clock (Now) to FindSignedLeaseExcludingForUpdate")
	}
}
