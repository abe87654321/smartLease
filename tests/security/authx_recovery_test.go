package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSec_AUTHX_RecoveryCodesHashedSingleUseNoBypass pins the AUTH-X
// lost-passkey recovery design: recovery codes are generated/carried only as
// SHA-256 hashes at rest (plaintext exists only in the one creation response
// or the JSON register-finished response), the recovery routes are the normal
// approval-web surface (CSRF + rate-limited begin; no TOTP/password/email
// fallback), a code is consumed in the same transaction that inserts the
// replacement passkey, and the session cookie never carries code material.
func TestSec_AUTHX_RecoveryCodesHashedSingleUseNoBypass(t *testing.T) {
	mig := si42Read(t, "db/migrations/0035_recovery_codes.sql")
	up := strings.ToLower(gooseUpSection(mig))
	for _, want := range []string{
		"create table recovery_codes",
		"code_hash  bytea not null unique",
		"used_at    timestamptz",
		"references users",
	} {
		if !strings.Contains(up, want) {
			t.Errorf("migration 0035 missing %q", want)
		}
	}
	// No plaintext column: strip SQL comments, then require the hash column
	// and no text code column.
	var sqlLines []string
	for _, line := range strings.Split(up, "\n") {
		if idx := strings.Index(line, "--"); idx >= 0 {
			line = line[:idx]
		}
		sqlLines = append(sqlLines, line)
	}
	ddl := strings.Join(sqlLines, "\n")
	if strings.Contains(ddl, "code text") || strings.Contains(ddl, "plaintext") {
		t.Error("migration 0035 must not store a plaintext recovery code column")
	}
	svc := si42Read(t, "internal/approval/service.go")
	for _, want := range []string{
		"ErrRecoveryCodeInvalid",
		"sha256.Sum256([]byte(canonical))",
		"LookupActiveRecoveryCodeByHash",
		"ConsumeRecoveryCodeAndAddPasskey",
		"webauthn.WithExclusions",
		"RecoveryCodeCount",
	} {
		if !strings.Contains(svc, want) {
			t.Errorf("approval service missing %q", want)
		}
	}
	// No TOTP/password/email fallback anywhere in the recovery path.
	handler := si42Read(t, "internal/approval/handler.go")
	templates := si42Read(t, "internal/approval/templates/link_recover.html") + si42Read(t, "internal/approval/templates/link_auth.html")
	for _, forbidden := range []string{"totp", "password", "email", "sms"} {
		if strings.Contains(strings.ToLower(templates), forbidden) {
			t.Errorf("recovery page contains forbidden non-passkey fallback keyword %q", forbidden)
		}
	}
	for _, want := range []string{
		"requireHeaderCSRF",
		"codeLimiter.Allow(ratelimit.KeyByRemoteAddr(r))",
		"s.Ceremony.RecoveryID",
		"s.UserID = userID",
	} {
		if !strings.Contains(handler, want) {
			t.Errorf("recovery handler missing %q", want)
		}
	}
	// Recovery code material is never placed in the signed session cookie:
	// the session only binds RecoveryID (the DB row id).
	session := si42Read(t, "internal/approval/session.go")
	if strings.Contains(session, "RecoveryCode string") {
		t.Error("session must not carry recovery code plaintext")
	}
	if !strings.Contains(session, "RecoveryID int64") {
		t.Error("session Ceremony must bind RecoveryID")
	}
	// The code consumption and passkey insert share one transaction.
	store := si42Read(t, "internal/db/store.go")
	idx := strings.Index(store, "func (s *Store) ConsumeRecoveryCodeAndAddPasskey(")
	if idx < 0 {
		t.Fatal("db.Store.ConsumeRecoveryCodeAndAddPasskey missing")
	}
	body := store[idx:]
	if end := strings.Index(body[1:], "\nfunc "); end > 0 {
		body = body[:end+1]
	}
	for _, want := range []string{"s.pool.Begin(ctx)", "ConsumeRecoveryCode(", "InsertPasskey(", "tx.Commit(ctx)"} {
		if !strings.Contains(body, want) {
			t.Errorf("ConsumeRecoveryCodeAndAddPasskey missing %q (single-use + passkey insert must be one tx)", want)
		}
	}
	if strings.Contains(body, "plaintext") {
		t.Error("consume path stores plaintext code")
	}
	// The recovery page uses textContent (never innerHTML) for codes and is
	// registered with strict security headers via Handler.wrap.
	js, err := os.ReadFile(filepath.Join("..", "..", "internal", "approval", "static", "link.js"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), "pre.textContent = codes.join") || strings.Contains(string(js), "innerHTML") {
		t.Error("link.js must render recovery codes with textContent only")
	}
}
