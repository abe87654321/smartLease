package security

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// SI-43: the perf board trail is append-only (no UPDATE/DELETE in queries;
// database triggers/permissions refuse both), and internal/perf never reads
// usage_batches, gateway_outcomes or benchmarks.
func TestSec_SI43_PerfBoardTrailAppendOnlyAndNoBillingReads(t *testing.T) {
	// No query file may UPDATE/DELETE/TRUNCATE either trail table.
	dir := filepath.Join("..", "..", "db", "queries")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := regexp.MustCompile(`(?is)\b(?:UPDATE\s+(?:route_changes|board_changes)\b|DELETE\s+FROM\s+(?:route_changes|board_changes)\b|TRUNCATE\s+(?:route_changes|board_changes)\b)`)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		// Strip SQL line comments so prose in headers cannot trigger.
		var lines []string
		for _, line := range strings.Split(string(raw), "\n") {
			if idx := strings.Index(line, "--"); idx >= 0 {
				line = line[:idx]
			}
			lines = append(lines, line)
		}
		if loc := forbidden.FindString(strings.Join(lines, "\n")); loc != "" {
			t.Errorf("%s contains forbidden trail mutation %q", e.Name(), loc)
		}
	}

	// Migrations must install rejecting triggers/permissions on the board
	// trail tables (route_changes is added by the B5-11 migration; enforce
	// it whenever its table definition is present).
	migDir := filepath.Join("..", "..", "db", "migrations")
	migEntries, err := os.ReadDir(migDir)
	if err != nil {
		t.Fatal(err)
	}
	var upSQL strings.Builder
	for _, e := range migEntries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(migDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		upSQL.WriteString(gooseUpSection(string(raw)))
		upSQL.WriteString("\n")
	}
	up := upSQL.String()
	for _, table := range []string{"board_changes"} {
		checkTrailTableGuards(t, up, table)
	}
	if strings.Contains(up, "CREATE TABLE route_changes") {
		checkTrailTableGuards(t, up, "route_changes")
	}

	// internal/perf must never read the billing/gateway/benchmark inputs.
	perfDir := filepath.Join("..", "..", "internal", "perf")
	perfEntries, err := os.ReadDir(perfDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range perfEntries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(perfDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, forbiddenName := range []string{"usage_batches", "gateway_outcomes", "benchmarks"} {
			if strings.Contains(src, forbiddenName) {
				t.Errorf("internal/perf/%s references forbidden input %q", e.Name(), forbiddenName)
			}
		}
	}
}

func checkTrailTableGuards(t *testing.T, up, table string) {
	t.Helper()
	lower := strings.ToLower(up)
	required := []string{
		"before update or delete on " + table,
		"before truncate on " + table,
		"revoke update, delete, truncate on " + table + " from lease_app",
		"raise exception",
	}
	for _, frag := range required {
		if !strings.Contains(lower, frag) {
			t.Errorf("migration Up does not protect %s: missing %q", table, frag)
		}
	}
}
