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
	si11TruncateRe    = regexp.MustCompile(`(?is)CREATE\s+TRIGGER\s+[a-z0-9_]+\s+BEFORE\s+TRUNCATE\s+ON\s+ledger_entries\s+FOR\s+EACH\s+STATEMENT\s+EXECUTE\s+(?:FUNCTION|PROCEDURE)\s+([a-z0-9_]+)\s*\(\s*\)`)
	si11UpDropRe      = regexp.MustCompile(`(?is)(?:DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?ledger_entries\b|DROP\s+TRIGGER\s+(?:IF\s+EXISTS\s+)?[a-z0-9_]+\s+ON\s+ledger_entries\b|DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?ledger_entries_immutable\b)`)
)

// SI-11: ledger_entries is append-only. The schema must install triggers
// that raise an exception before any UPDATE, DELETE or TRUNCATE; the
// behavioral Postgres check lives in tests/migrations_si11_test.go.
func TestSec_SI11_LedgerEntriesHaveImmutabilityTrigger(t *testing.T) {
	dir := filepath.Join("..", "..", "db", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var upMigrations []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("read migration %s: %v", entry.Name(), err)
		}
		up := gooseUpSection(string(data))
		if si11UpDropRe.MatchString(up) {
			t.Fatalf("SI-11 violation: migration %s drops ledger_entries or its immutability trigger/function in its Up section", entry.Name())
		}
		upMigrations = append(upMigrations, up)
	}
	if !hasSI11LedgerImmutability(strings.Join(upMigrations, "\n")) {
		t.Fatal("SI-11 violation: migrations do not define BEFORE UPDATE/DELETE row and BEFORE TRUNCATE statement triggers on ledger_entries that raise an exception")
	}
}

func gooseUpSection(sqlText string) string {
	if idx := strings.Index(strings.ToLower(sqlText), "-- +goose down"); idx >= 0 {
		sqlText = sqlText[:idx]
	}
	return sqlText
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
		// Missing TRUNCATE protection.
		`CREATE TABLE ledger_entries (region_id text, seq bigint);
		 CREATE FUNCTION ledger_entries_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RAISE EXCEPTION 'append-only'; END; $$;
		 CREATE TRIGGER ledger_entries_immutable_trigger BEFORE UPDATE OR DELETE ON ledger_entries
		 FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();`,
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
			RAISE EXCEPTION 'ledger_entries is append-only; % is not allowed', TG_OP;
		END;
		$$;
		CREATE TRIGGER ledger_entries_immutable_trigger
		BEFORE UPDATE OR DELETE ON ledger_entries
		FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();
		CREATE TRIGGER ledger_entries_no_truncate
		BEFORE TRUNCATE ON ledger_entries
		FOR EACH STATEMENT EXECUTE FUNCTION ledger_entries_immutable();`
	if !hasSI11LedgerImmutability(good) {
		t.Fatal("guard rejected valid immutability trigger fixture")
	}

	// A later migration dropping the trigger must not pass the static guard,
	// and Down sections must be ignored.
	if si11HasActiveMigration([]string{good, `DROP TRIGGER ledger_entries_immutable_trigger ON ledger_entries;`}) {
		t.Fatal("guard accepted a later Up migration that drops the ledger trigger")
	}
	if !si11HasActiveMigration([]string{good + "\n-- +goose Down\nDROP TRIGGER ledger_entries_immutable_trigger ON ledger_entries;"}) {
		t.Fatal("guard rejected a valid migration because its Down section drops the trigger")
	}
}

func si11HasActiveMigration(migrations []string) bool {
	for _, sqlText := range migrations {
		up := gooseUpSection(sqlText)
		if si11UpDropRe.MatchString(up) {
			return false
		}
	}
	joined := strings.Join(migrations, "\n")
	return hasSI11LedgerImmutability(joined)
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
		if !si11FunctionRaises(sqlText, match[2]) {
			continue
		}
		for _, trunc := range si11TruncateRe.FindAllStringSubmatch(sqlText, -1) {
			if si11FunctionRaises(sqlText, trunc[1]) {
				return true
			}
		}
	}
	return false
}

func si11FunctionRaises(sqlText, fnName string) bool {
	fn := regexp.QuoteMeta(fnName)
	fnRe := regexp.MustCompile(`(?is)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+` + fn + `\s*\(\s*\)\s+RETURNS\s+trigger\b.*?RAISE\s+EXCEPTION`)
	return fnRe.MatchString(sqlText)
}
