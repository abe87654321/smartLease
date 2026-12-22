package security

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// SI-44: the contract route trail is append-only, only the owner web page
// can lock/unlock a saved choice (no agent route or request field can), and
// caller notes are always untrusted.
func TestSec_SI44_RouteTrailAppendOnlyNoAgentLockUntrustedNotes(t *testing.T) {
	// Append-only at the query layer: no UPDATE/DELETE/TRUNCATE of
	// route_changes in any db/queries file.
	dir := filepath.Join("..", "..", "db", "queries")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := regexp.MustCompile(`(?is)\b(?:UPDATE\s+route_changes\b|DELETE\s+FROM\s+route_changes\b|TRUNCATE\s+route_changes\b)`)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, line := range strings.Split(string(raw), "\n") {
			if idx := strings.Index(line, "--"); idx >= 0 {
				line = line[:idx]
			}
			lines = append(lines, line)
		}
		if loc := forbidden.FindString(strings.Join(lines, "\n")); loc != "" {
			t.Errorf("%s contains forbidden route_changes mutation %q", e.Name(), loc)
		}
	}
	// Append-only at the database layer: migration 0034 has row + truncate
	// triggers, revokes UPDATE/DELETE/TRUNCATE from lease_app, and the
	// route_changes table is created there.
	mig, err := os.ReadFile(filepath.Join("..", "..", "db", "migrations", "0034_route_choice.sql"))
	if err != nil {
		t.Fatal(err)
	}
	up := strings.ToLower(gooseUpSection(string(mig)))
	for _, frag := range []string{
		"create table route_changes",
		"before update or delete on route_changes",
		"before truncate on route_changes",
		"revoke update, delete, truncate on route_changes from lease_app",
		"create table route_preferences",
	} {
		if !strings.Contains(up, frag) {
			t.Errorf("migration 0034 Up missing %q", frag)
		}
	}

	// No agent route can lock or unlock: the request schema has no lock
	// field, the service input has no lock field, and the SQL writes
	// owner_locked=false on insert and never updates owner_locked.
	openapi, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	reqSchema := strings.Index(string(openapi), "RoutePreferenceUpdateRequest:")
	if reqSchema < 0 {
		t.Fatal("openapi: RoutePreferenceUpdateRequest missing")
	}
	next := strings.Index(string(openapi)[reqSchema+10:], "\n    Route")
	if next < 0 {
		t.Fatal("openapi: next schema after RoutePreferenceUpdateRequest not found")
	}
	reqBlock := string(openapi)[reqSchema : reqSchema+10+next]
	for _, forbiddenField := range []string{"owner_locked", "locked:"} {
		if strings.Contains(reqBlock, forbiddenField) {
			t.Errorf("RoutePreferenceUpdateRequest exposes a lock field %q (agents must never lock)", forbiddenField)
		}
	}
	// The route-preference and route-changes operations must stay behind the
	// global bearer+signature security (no public security: [] block).
	for _, op := range []string{"/v1/token-contracts/{id}/route-preference:", "/v1/token-contracts/{id}/route-changes:"} {
		idx := strings.Index(string(openapi), "  "+op)
		if idx < 0 {
			t.Fatalf("openapi: path %s missing", op)
		}
		tail := string(openapi)[idx:]
		if end := strings.Index(tail[1:], "\n  /v1/"); end > 0 {
			tail = tail[:end+1]
		}
		if strings.Contains(tail, "security: []") {
			t.Errorf("path %s must not be public (no security: [])", op)
		}
	}
	svc := si42Read(t, "internal/tokenflow/preferences.go")
	if strings.Contains(svc, "OwnerLocked:") || strings.Contains(strings.ToLower(svc), "owner_locked") {
		// SetPreferenceInput must not carry a lock field. The row reader
		// mentions the DB column through db.RoutePreference, not the input;
		// guard specifically the input struct.
		inIdx := strings.Index(svc, "type SetPreferenceInput struct")
		if inIdx >= 0 {
			inEnd := strings.Index(svc[inIdx:], "\n}")
			if inEnd > 0 && strings.Contains(strings.ToLower(svc[inIdx:inIdx+inEnd]), "locked") {
				t.Error("SetPreferenceInput exposes a lock field; agents must not lock or unlock")
			}
		}
	}
	// InsertRoutePreference hardcodes owner_locked=false and
	// UpdateRoutePreference never sets owner_locked.
	q := si42Read(t, "db/queries/tokenflow.sql")
	insertPref := sqlcQueryBlock(q, "InsertRoutePreference")
	if insertPref == "" || !strings.Contains(insertPref, "false, 1") {
		t.Fatal("InsertRoutePreference must hardcode owner_locked=false and version 1")
	}
	updatePref := sqlcQueryBlock(q, "UpdateRoutePreference")
	if updatePref == "" {
		t.Fatal("UpdateRoutePreference missing")
	}
	var sqlLines []string
	for _, line := range strings.Split(updatePref, "\n") {
		if idx := strings.Index(line, "--"); idx >= 0 {
			line = line[:idx]
		}
		sqlLines = append(sqlLines, line)
	}
	setClause := strings.Join(sqlLines, "\n")
	if i := strings.Index(setClause, "WHERE"); i > 0 {
		setClause = setClause[:i]
	}
	if regexp.MustCompile(`(?i)owner_locked\s*=`).MatchString(setClause) {
		t.Fatal("UpdateRoutePreference must never update owner_locked (only the owner web page can lock)")
	}

	// Caller notes are always untrusted in responses; reasons carrying
	// provider names are untrusted; the trail writes an audit_log row with
	// action route.<kind> and result rc_<id> in the same transaction.
	handler := si42Read(t, "cmd/api/routechoice.go")
	if !strings.Contains(handler, "api.Note{Untrusted: true, Text: c.Note}") {
		t.Error("route changes handler must return the caller note as Note{Untrusted: true}")
	}
	if !strings.Contains(svc, `return "switch_refused"`) && !strings.Contains(svc, "routeReasonUntrusted") {
		t.Error("route reason untrusted marking missing")
	}
	if !strings.Contains(svc, `return code == "pinned_by_request"`) || !strings.Contains(svc, `case "provider_selected", "provider_changed", "switch_refused":`) {
		t.Error("routeReasonUntrusted must mark provider-name reasons untrusted")
	}
	record := si42Read(t, "internal/routelog/record.go")
	for _, want := range []string{`Action:    "route." + e.Kind`, `"rc_" + strconv.FormatInt(id, 10)`, "q.InsertAuditLog("} {
		if !strings.Contains(record, want) {
			t.Errorf("routelog.Record missing %q", want)
		}
	}
	// Wallet scoping on the trail read: SQL filters wallet_id and contract_id;
	// the service requires the owned contract before reading.
	sqlText := si42Read(t, "db/queries/routelog.sql")
	list := sqlcQueryBlock(sqlText, "ListRouteChanges")
	if list == "" || !strings.Contains(list, "WHERE wallet_id = sqlc.arg(wallet_id)") || !strings.Contains(list, "AND contract_id = sqlc.arg(contract_id)") {
		t.Error("ListRouteChanges must filter by wallet_id AND contract_id")
	}
	if !strings.Contains(svc, "loadOwnedTokenContract(") {
		t.Error("route preference service must verify contract ownership via loadOwnedTokenContract")
	}
}
