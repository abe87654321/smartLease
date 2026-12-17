package security

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	si11LedgerTableRe = regexp.MustCompile(`(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?ledger_entries\b`)
	si11TriggerRe     = regexp.MustCompile(`(?is)CREATE\s+TRIGGER\s+[a-z0-9_]+\s+BEFORE\s+([^;]+?)\s+ON\s+ledger_entries\s+FOR\s+EACH\s+ROW\s+EXECUTE\s+(?:FUNCTION|PROCEDURE)\s+([a-z0-9_]+)\s*\(\s*\)`)
)

// SI-11: ledger_entries is append-only. The schema must install a trigger
// that raises an exception before any UPDATE or DELETE; the behavioral
// Postgres check lives in tests/migrations_si11_test.go.
func TestSec_SI11_LedgerEntriesHaveImmutabilityTrigger(t *testing.T) {
	dir := filepath.Join("..", "..", "db", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var sqlText strings.Builder
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("read migration %s: %v", entry.Name(), err)
		}
		sqlText.Write(data)
		sqlText.WriteByte('\n')
	}
	if !hasSI11LedgerImmutability(sqlText.String()) {
		t.Fatal("SI-11 violation: migrations do not define a BEFORE UPDATE/DELETE row trigger on ledger_entries that raises an exception")
	}
}

// Meta-test: prove the guard detects missing or incomplete triggers and
// accepts a valid trigger/function pair, so the SI-11 check cannot pass
// vacuously.
func TestSec_SI11_GuardDetectsMissingTrigger(t *testing.T) {
	bad := []string{
		`CREATE TABLE ledger_entries (region_id text, seq bigint);`,
		`CREATE TABLE ledger_entries (region_id text, seq bigint);
		 CREATE TRIGGER ledger_entries_immutable BEFORE UPDATE ON ledger_entries
		 FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();
		 CREATE FUNCTION ledger_entries_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RAISE EXCEPTION 'immutable'; END; $$;`,
		`CREATE TABLE ledger_entries (region_id text, seq bigint);
		 CREATE TRIGGER ledger_entries_immutable BEFORE UPDATE OR DELETE ON ledger_entries
		 FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();
		 CREATE FUNCTION ledger_entries_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RETURN NEW; END; $$;`,
		`CREATE TABLE ledger_entries (region_id text, seq bigint);
		 CREATE TRIGGER ledger_entries_immutable AFTER UPDATE OR DELETE ON ledger_entries
		 FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();
		 CREATE FUNCTION ledger_entries_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RAISE EXCEPTION 'immutable'; END; $$;`,
	}
	for i, fixture := range bad {
		if hasSI11LedgerImmutability(fixture) {
			t.Errorf("guard accepted invalid fixture %d:\n%s", i, fixture)
		}
	}

	good := `
		CREATE TABLE ledger_entries (region_id text NOT NULL, seq bigint NOT NULL, PRIMARY KEY (region_id, seq));
		CREATE FUNCTION ledger_entries_immutable() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'ledger_entries is append-only';
		END;
		$$;
		CREATE TRIGGER ledger_entries_immutable_trigger
		BEFORE UPDATE OR DELETE ON ledger_entries
		FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();`
	if !hasSI11LedgerImmutability(good) {
		t.Fatal("guard rejected valid immutability trigger fixture")
	}
}

func hasSI11LedgerImmutability(sqlText string) bool {
	if !si11LedgerTableRe.MatchString(sqlText) {
		return false
	}
	for _, match := range si11TriggerRe.FindAllStringSubmatch(sqlText, -1) {
		events := strings.ToUpper(match[1])
		if !strings.Contains(events, "UPDATE") || !strings.Contains(events, "DELETE") {
			continue
		}
		fn := regexp.QuoteMeta(match[2])
		fnRe := regexp.MustCompile(`(?is)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+` + fn + `\s*\(\s*\)\s+RETURNS\s+trigger\b.*?RAISE\s+EXCEPTION`)
		if fnRe.MatchString(sqlText) {
			return true
		}
	}
	return false
}
