package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ql/compute-lease/api"
)

// SI-37 (a): the B3-05 short-slot admission split. A slot that no owned node
// admits is a HARD 409 NO_CAPACITY at create AND sign (never
// pending_confirmation, never a 500, nothing written), while the boundary
// failures (below the configured minimum, not hour-aligned, not in the
// future) are 400 INVALID_INPUT at the service boundary — the calendar is
// never used as an oracle. The authoritative gate stays the heartbeat pickup
// under the node row lock.
func TestSec_SI37_SlotAdmissionHard409(t *testing.T) {
	leaseSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "lease", "lease.go"))
	if err != nil {
		t.Fatalf("read internal/lease/lease.go: %v", err)
	}
	leaseText := string(leaseSrc)

	// The sentinel exists.
	if !strings.Contains(leaseText, "ErrSlotNoCapacity = errors.New(") {
		t.Fatal("lease.ErrSlotNoCapacity sentinel missing")
	}

	// CREATE: the slot pre-check runs inside the transaction (lock-free
	// reads), guarded by period_hours, and BEFORE the caps check — a
	// no-capacity slot never reaches the confirmation/caps machinery.
	createBody := si35FuncBody(leaseText, "func (s *Service) Create(ctx context.Context, in CreateInput)")
	if createBody == "" {
		t.Fatal("lease.go: Service.Create missing")
	}
	iSlot := strings.Index(createBody, "slotFits(ctx, q, in.Region")
	if iSlot < 0 {
		t.Fatal("Create: the slot pre-check (slotFits) is missing")
	}
	if guard := tail(createBody[:iSlot], 400); !strings.Contains(guard, "if in.PeriodHours > 0") {
		t.Fatal("Create: the slot pre-check must run only for period_hours > 0 (day-based path unchanged)")
	}
	if iCaps := strings.Index(createBody, "caps.Check("); iCaps < 0 || iSlot > iCaps {
		t.Fatal("Create: the slot pre-check must run before the caps check (nothing is written for a no-capacity slot)")
	}

	// SIGN: the same pre-check re-runs for the exact stored window before the
	// hold is reserved (a calendar change since create is a hard 409 and the
	// draft survives for a retry).
	signBody := si35FuncBody(leaseText, "func (s *Service) Sign(ctx context.Context, in SignInput)")
	if signBody == "" {
		t.Fatal("lease.go: Service.Sign missing")
	}
	iSignSlot := strings.Index(signBody, "slotFits(ctx, q, leaseRow.RegionID")
	if iSignSlot < 0 {
		t.Fatal("Sign: the slot pre-check (slotFits) is missing")
	}
	if guard := tail(signBody[:iSignSlot], 600); !strings.Contains(guard, "c.Term.PeriodHours > 0") {
		t.Fatal("Sign: the slot pre-check must guard the signed contract's period_hours (day-based path unchanged)")
	}
	if iReserve := strings.Index(signBody, "billing.Reserve(ctx, tx, billing.ReserveInput"); iReserve < 0 || iSignSlot > iReserve {
		t.Fatal("Sign: the slot pre-check must run before the hold reservation (a refusal writes nothing)")
	}

	// API mapping: ErrSlotNoCapacity is a 409 NO_CAPACITY (Q2).
	apiSrc, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lease.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lease.go: %v", err)
	}
	mapBody := si35FuncBody(string(apiSrc), "func writeLeaseError(")
	if mapBody == "" {
		t.Fatal("cmd/api/lease.go: writeLeaseError missing")
	}
	block := si36SameCaseBlock(mapBody, "lease.ErrSlotNoCapacity")
	if block == "" {
		t.Fatal("writeLeaseError does not map lease.ErrSlotNoCapacity")
	}
	for _, want := range []string{"apierr.CodeNoCapacity", "http.StatusConflict"} {
		if !strings.Contains(block, want) {
			t.Fatalf("ErrSlotNoCapacity case missing %q (must be a HARD 409 NO_CAPACITY, never pending_confirmation)", want)
		}
	}

	// The boundary taxonomy: below-threshold / mis-shaped slots are 400 at
	// the service (ErrInvalidInput), never ErrSlotNoCapacity.
	if !strings.Contains(leaseText, "start must be hour-aligned (UTC)") ||
		!strings.Contains(leaseText, "start must be in the future") ||
		!strings.Contains(leaseText, "period_hours must be in %d..%d") {
		t.Fatal("lease.go: the 400 boundary checks (hour-aligned, future, min..max hours) are missing")
	}
}

// tail returns the last n bytes of s (or s itself when shorter).
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// sqlcQueryBlock returns one sqlc query (its -- name: header through the
// next -- name: header or end of file) for precise SQL pins.
func sqlcQueryBlock(src, name string) string {
	marker := "-- name: " + name + " "
	i := strings.Index(src, marker)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	if j := strings.Index(rest[len(marker):], "-- name: "); j >= 0 {
		return rest[:len(marker)+j]
	}
	return rest
}

// SI-37 (b): no partial booking, no double-booking. The pickup (the
// authority) runs under the node row lock and, for an OWNED node's short
// slot, skips the candidate when the window has already partly elapsed OR
// the node holds any lease overlapping the exact window. Platform nodes and
// day-based leases keep the byte-identical path.
func TestSec_SI37_PickupOverlapGate(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "nodes", "registry.go"))
	if err != nil {
		t.Fatalf("read internal/nodes/registry.go: %v", err)
	}
	text := string(src)
	body := si35FuncBody(text, "func (s *Service) heartbeatOnce(")
	if body == "" {
		t.Fatal("registry.go: Service.heartbeatOnce missing")
	}
	// The slot gate lives inside the OWNED-node branch only.
	ownedIdx := strings.Index(body, "nodeRow.OwnerID.Valid")
	if ownedIdx < 0 {
		t.Fatal("heartbeatOnce: the owned-node branch (nodeRow.OwnerID.Valid) is missing")
	}
	rest := body[ownedIdx:]
	iSlotGate := strings.Index(rest, "leaseRow.PeriodHours.Valid")
	if iSlotGate < 0 {
		t.Fatal("heartbeatOnce: the slot gate must inspect leaseRow.PeriodHours (owned nodes only)")
	}
	gate := rest[iSlotGate:]
	for _, want := range []string{
		"!now.Before(periodStart)", // (a) the window has partly elapsed
		"NodeHasOverlappingLease",  // (b) an overlapping occupying lease
	} {
		if !strings.Contains(gate, want) {
			t.Fatalf("slot pickup gate missing %q", want)
		}
	}
	// A skipped slot stays signed (deterministic skip, B3-04 semantics).
	if !strings.Contains(gate, "excluded") {
		t.Fatal("slot pickup gate must exclude (skip) the candidate, not fail the tick")
	}
}

// SI-37 (c)+(d): the pre-check candidate query is region-scoped, owned-only
// and excludes pool nodes; the overlap predicate uses the occupying state
// set and a strict interval over the exact slot window.
func TestSec_SI37_PrecheckAndOverlapSQL(t *testing.T) {
	lessorSrc, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "lessor.sql"))
	if err != nil {
		t.Fatalf("read db/queries/lessor.sql: %v", err)
	}
	q := sqlcQueryBlock(string(lessorSrc), "ListOwnedSlotCandidateNodes")
	if q == "" {
		t.Fatal("lessor.sql: ListOwnedSlotCandidateNodes missing")
	}
	for _, want := range []string{
		"n.region_id = sqlc.arg(region_id)",               // hard rule 10: region isolation
		"n.owner_id IS NOT NULL",                          // owned nodes only (platform = no calendar = not sellable)
		"n.status IN ('available', 'assigned', 'active')", // sellable statuses
		"NOT EXISTS", // retirement + pool deployment exclusions
		"pool_deployments",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("ListOwnedSlotCandidateNodes missing %q", want)
		}
	}

	nodesSrc, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "nodes.sql"))
	if err != nil {
		t.Fatalf("read db/queries/nodes.sql: %v", err)
	}
	overlap := sqlcQueryBlock(string(nodesSrc), "NodeHasOverlappingLease")
	if overlap == "" {
		t.Fatal("nodes.sql: NodeHasOverlappingLease missing")
	}
	for _, want := range []string{
		"'provisioning', 'active', 'expiring', 'terminating', 'suspended'", // occupying states
		"period_start < sqlc.arg(window_end)",
		"period_end > sqlc.arg(window_start)", // strict interval overlap
	} {
		if !strings.Contains(overlap, want) {
			t.Fatalf("NodeHasOverlappingLease missing %q", want)
		}
	}
}

// SI-37 (e): only lease-contract/1.3 may carry the slot term; the validator
// enforces the exact window (hour-aligned UTC start, period_days = ceil).
func TestSec_SI37_SpecVersionTripleAcceptance(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "contract", "contract.go"))
	if err != nil {
		t.Fatalf("read internal/contract/contract.go: %v", err)
	}
	text := string(src)
	if !strings.Contains(text, `SpecVersion = "lease-contract/1.3"`) {
		t.Fatal("contract.SpecVersion must be lease-contract/1.3")
	}
	v11 := si36SameCaseBlock(text, "case SpecVersionV11:")
	v12 := si36SameCaseBlock(text, "case SpecVersionV12:")
	if !strings.Contains(v11, "must not set term.period_hours") {
		t.Fatal("the 1.1 case must reject term.period_hours")
	}
	if !strings.Contains(v12, "must not set term.period_hours") {
		t.Fatal("the 1.2 case must reject term.period_hours")
	}
	if !strings.Contains(text, "short-slot term.start must be hour-aligned (UTC)") ||
		!strings.Contains(text, "term.period_days must be %d for a %d-hour slot") {
		t.Fatal("the 1.3 slot window validation (hour-aligned start, ceil period_days) is missing")
	}
}

// SI-37 (f): the OpenAPI change is additive only (A0 freeze): the requests
// gain optional start + period_hours and period_days drops out of required;
// the responses gain an optional period_hours and keep period_days required.
func TestSec_SI37_OpenAPIAdditiveOnly(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	reqSchemas := []string{"QuoteLeaseRequest", "CreateLeaseRequest"}
	for _, name := range reqSchemas {
		ref, ok := swagger.Components.Schemas[name]
		if !ok || ref.Value == nil {
			t.Fatalf("OpenAPI missing %s", name)
		}
		s := ref.Value
		if _, ok := s.Properties["start"]; !ok {
			t.Fatalf("%s must gain the optional start property", name)
		}
		if _, ok := s.Properties["period_hours"]; !ok {
			t.Fatalf("%s must gain the optional period_hours property", name)
		}
		if ph := s.Properties["period_hours"].Value; ph == nil || ph.Min == nil || *ph.Min != 1 {
			t.Fatalf("%s.period_hours must be >= 1", name)
		}
		for _, r := range s.Required {
			if r == "period_days" {
				t.Fatalf("%s must not require period_days (exactly one of period_days/period_hours)", name)
			}
		}
	}
	respSchemas := []string{"LeaseQuote", "LeaseSummary", "LeaseDetailResponse"}
	for _, name := range respSchemas {
		ref, ok := swagger.Components.Schemas[name]
		if !ok || ref.Value == nil {
			t.Fatalf("OpenAPI missing %s", name)
		}
		s := ref.Value
		if _, ok := s.Properties["period_hours"]; !ok {
			t.Fatalf("%s must gain the optional period_hours property (additive)", name)
		}
		if _, ok := s.Properties["period_days"]; !ok {
			t.Fatalf("%s must keep period_days", name)
		}
		for _, r := range s.Required {
			if r == "period_days" {
				// period_days stays required in responses (slot rows store ceil >= 1).
				continue
			}
			if r == "period_hours" {
				t.Fatalf("%s must not require period_hours (optional, 0 = day-based)", name)
			}
		}
	}
}

// SI-37 (g): migration 0026 adds the nullable leases.period_hours column
// with a CHECK that accepts NULL (day-based) or >= 1 — never 0.
func TestSec_SI37_Migration0026(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "db", "migrations", "0026_short_slots.sql"))
	if err != nil {
		t.Fatalf("read db/migrations/0026_short_slots.sql: %v", err)
	}
	text := string(src)
	if !strings.Contains(text, "ALTER TABLE leases ADD COLUMN period_hours int") {
		t.Fatal("0026 must add leases.period_hours")
	}
	if !strings.Contains(text, "CHECK (period_hours IS NULL OR period_hours >= 1)") {
		t.Fatal("0026 must pin period_hours NULL or >= 1 (0 is not a slot length)")
	}
	if !strings.Contains(text, "ALTER TABLE leases DROP COLUMN period_hours") {
		t.Fatal("0026 down must drop leases.period_hours")
	}
}

// SI-37 (h): the quote handler enforces the configured minimum slot length
// as a 400 boundary error (never a calendar oracle), and the API config
// wires LEASE_MIN_SLOT_HOURS.
func TestSec_SI37_MinSlotBoundary(t *testing.T) {
	quoteSrc, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "quote.go"))
	if err != nil {
		t.Fatalf("read cmd/api/quote.go: %v", err)
	}
	text := string(quoteSrc)
	body := si35FuncBody(text, "func (s *apiServer) QuoteLease(")
	if body == "" {
		t.Fatal("cmd/api/quote.go: apiServer.QuoteLease missing")
	}
	if !strings.Contains(body, "s.minSlotHours") ||
		!strings.Contains(body, "period_hours must be at least") {
		t.Fatal("QuoteLease must 400 a slot below the configured minimum (boundary, not calendar)")
	}
	if !strings.Contains(body, "start is required with period_hours") {
		t.Fatal("QuoteLease must 400 a slot request without start")
	}

	mainSrc, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "main.go"))
	if err != nil {
		t.Fatalf("read cmd/api/main.go: %v", err)
	}
	if !strings.Contains(string(mainSrc), "LEASE_MIN_SLOT_HOURS") {
		t.Fatal("cmd/api/main.go must read LEASE_MIN_SLOT_HOURS")
	}
}
