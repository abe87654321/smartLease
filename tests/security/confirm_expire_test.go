package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// confirmations.expire must only expire pending past-deadline confirmations:
// it can never approve, consume, mint a human_token or change policy (hard
// rule 3: agent credentials can never approve; only a human_token bound to the
// confirmation can). Pins the worker SQL/Go path so a future edit to the
// shared confirmation store cannot turn the sweep into an approval oracle.
func TestSec_ConfirmationExpirePathOnlyExpires(t *testing.T) {
	sqlRaw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "confirmation.sql"))
	if err != nil {
		t.Fatalf("read db/queries/confirmation.sql: %v", err)
	}
	text := string(sqlRaw)
	start := strings.Index(text, "-- name: ExpireDueConfirmation")
	if start < 0 {
		t.Fatal("ExpireDueConfirmation query not found")
	}
	block := text[start:]
	if next := strings.Index(block[len("-- name: ExpireDueConfirmation"):], "-- name:"); next >= 0 {
		block = block[:len("-- name: ExpireDueConfirmation")+next]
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
		"update confirmations",
		"set status = 'expired'",
		"where id = $1",
		"status = 'pending'",
		"deadline <= sqlc.arg(now)::timestamptz",
	} {
		if !strings.Contains(stmt, required) {
			t.Errorf("ExpireDueConfirmation lost guard fragment %q", required)
		}
	}
	for _, forbidden := range []string{
		"approved", "consumed", "denied", "human_tokens", "policies", "insert", "delete",
	} {
		if strings.Contains(stmt, forbidden) {
			t.Errorf("ExpireDueConfirmation contains forbidden fragment %q", forbidden)
		}
	}
	goRaw, err := os.ReadFile(filepath.Join("..", "..", "internal", "db", "confirmation.go"))
	if err != nil {
		t.Fatalf("read internal/db/confirmation.go: %v", err)
	}
	goText := string(goRaw)
	start = strings.Index(goText, "func (s *Store) expireOneConfirmation")
	if start < 0 {
		t.Fatal("expireOneConfirmation not found")
	}
	block = goText[start:]
	if end := strings.Index(block, "func (s *Store) ConsumeHumanToken"); end >= 0 {
		block = block[:end]
	}
	for _, forbidden := range []string{
		"InsertHumanToken", "MarkConfirmationApproved", "MarkHumanTokenUsed",
		"ConsumeConfirmation", "InsertPolicy", "ApproveConfirmation",
	} {
		if strings.Contains(block, forbidden) {
			t.Errorf("expireOneConfirmation contains approval-path call %q", forbidden)
		}
	}
	workerRaw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "worker", "main.go"))
	if err != nil {
		t.Fatalf("read cmd/worker/main.go: %v", err)
	}
	worker := string(workerRaw)
	for _, fragment := range []string{
		`confirmExpireJobLockKey        = "worker:confirmations.expire"`,
		"runConfirmationsExpireTick",
		"store.ExpireDueConfirmations",
		"CONFIRMATIONS_EXPIRE_INTERVAL",
	} {
		if !strings.Contains(worker, fragment) {
			t.Errorf("cmd/worker/main.go lost confirmations.expire wiring %s", fragment)
		}
	}
}
