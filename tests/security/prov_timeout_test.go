package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The provisioning-timeout sweep is a worker money path: it may only fail a
// lease that is still in provisioning past the timeout anchor (the
// lease.provisioning ledger entry) and release the full prepay hold with NO
// charge. Pins the SQL/sweep/fail/settle guards statically (the behavioural
// int tests run in CI).
func TestSec_ProvisioningTimeoutFailOnlyReleases(t *testing.T) {
	sqlRaw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "lease.sql"))
	if err != nil {
		t.Fatalf("read db/queries/lease.sql: %v", err)
	}
	text := string(sqlRaw)
	start := strings.Index(text, "-- name: ListProvisioningLeasesForTimers")
	if start < 0 {
		t.Fatal("ListProvisioningLeasesForTimers query not found")
	}
	block := text[start:]
	if next := strings.Index(block[len("-- name: ListProvisioningLeasesForTimers"):], "-- name:"); next >= 0 {
		block = block[:len("-- name: ListProvisioningLeasesForTimers")+next]
	}
	var b strings.Builder
	for _, line := range strings.Split(block, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(strings.TrimSpace(line))
		b.WriteByte(' ')
	}
	stmt := strings.ToLower(strings.Join(strings.Fields(b.String()), " "))
	for _, required := range []string{
		"from leases l",
		"l.state = 'provisioning'",
		"from ledger_entries le",
		"le.region_id = l.region_id",
		"le.kind = 'lease.provisioning'",
		"le.ref_id = l.id",
		"le.created_at <= sqlc.arg(cutoff)::timestamptz",
	} {
		if !strings.Contains(stmt, required) {
			t.Errorf("ListProvisioningLeasesForTimers lost guard fragment %q", required)
		}
	}

	goRaw, err := os.ReadFile(filepath.Join("..", "..", "internal", "lease", "renewal.go"))
	if err != nil {
		t.Fatalf("read internal/lease/renewal.go: %v", err)
	}
	goText := string(goRaw)
	start = strings.Index(goText, "func (s *Service) failProvisioningTimeout")
	if start < 0 {
		t.Fatal("failProvisioningTimeout not found")
	}
	fn := goText[start:]
	if end := strings.Index(fn[len("func (s *Service) failProvisioningTimeout"):], "\nfunc "); end >= 0 {
		fn = fn[:len("func (s *Service) failProvisioningTimeout")+end]
	}
	for _, required := range []string{
		"billing.SettleProvisioningFailInTx",
		`"PROVISIONING_TIMEOUT"`,
		"TriggerWeightsPullFail",
		"StateProvisioning",
		"GetNodeByIDForUpdate",
		"err := tx.Commit(ctx)",
	} {
		if !strings.Contains(fn, required) {
			t.Errorf("failProvisioningTimeout lost required fragment %q", required)
		}
	}
	for _, forbidden := range []string{
		"SettleCancel", "SettleLease", "SettleRelease", "Capture",
	} {
		if strings.Contains(fn, forbidden) {
			t.Errorf("failProvisioningTimeout contains forbidden money call %q", forbidden)
		}
	}

	billRaw, err := os.ReadFile(filepath.Join("..", "..", "internal", "billing", "service.go"))
	if err != nil {
		t.Fatalf("read internal/billing/service.go: %v", err)
	}
	bill := string(billRaw)
	start = strings.Index(bill, "func SettleProvisioningFailInTx")
	if start < 0 {
		t.Fatal("SettleProvisioningFailInTx not found")
	}
	fn = bill[start:]
	if end := strings.Index(fn[len("func SettleProvisioningFailInTx"):], "\nfunc "); end >= 0 {
		fn = fn[:len("func SettleProvisioningFailInTx")+end]
	}
	for _, required := range []string{
		"settleLeaseInTx",
		"settleProvisioningFail",
	} {
		if !strings.Contains(fn, required) {
			t.Errorf("SettleProvisioningFailInTx lost required fragment %q", required)
		}
	}
	for _, forbidden := range []string{
		"ComputeHourlyCharges", "AddHoldCaptured", "CaptureWalletHeld", "AppendOwnerRevenue",
	} {
		if strings.Contains(fn, forbidden) {
			t.Errorf("SettleProvisioningFailInTx contains forbidden charge/capture call %q", forbidden)
		}
	}
	// The fail-release modes must skip hourly charge computation and use the
	// failure close path (full hold released with reason provisioning_failed).
	if !strings.Contains(bill, `return mode == settleSchedulingFail || mode == settleProvisioningFail`) {
		t.Error("isFailReleaseMode no longer covers settleProvisioningFail")
	}
	if !strings.Contains(bill, `reason = "provisioning_failed"`) {
		t.Error("closeHold no longer records reason provisioning_failed for settleProvisioningFail")
	}
	if !strings.Contains(bill, `if !isFailReleaseMode(mode) {`) {
		t.Error("settleLeaseInTx no longer skips hourly charge computation in fail-release modes")
	}
}
