package security

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/audit"
)

// Audit reads must stay wallet- and region-isolated (AGENTS.md hard rule 10):
// audit_log has no wallet_id/region_id, so the query must scope rows strictly
// through the acting agent's wallet (agents.wallet_id), which pins the wallet
// region. Any owner/user_id fallback or cross-wallet join would leak rows
// across wallets or across regions of the same user.
func TestSec_AuditQueryWalletAndRegionScoped(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "audit.sql"))
	if err != nil {
		t.Fatalf("read db/queries/audit.sql: %v", err)
	}
	sqlText := string(raw)
	// Strip -- line comments and collapse whitespace for stable matching.
	var b strings.Builder
	for _, line := range strings.Split(sqlText, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(strings.TrimSpace(line))
		b.WriteByte(' ')
	}
	query := strings.Join(strings.Fields(b.String()), " ")
	lower := strings.ToLower(query)

	agentScopeRe := regexp.MustCompile(`(?i)exists\s*\(\s*select\s+1\s+from\s+agents\s+ag\s+where\s+ag\.id\s*=\s*a\.agent_id\s+and\s+ag\.wallet_id\s*=\s*\$1\s*\)`)
	if !agentScopeRe.MatchString(query) {
		t.Fatal("audit query must scope every row through EXISTS (agents ag WHERE ag.id = a.agent_id AND ag.wallet_id = $1)")
	}
	for _, forbidden := range []string{
		"a.user_id",
		"user_id =",
		"from wallets",
		"a.wallet_id",
	} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("audit query contains forbidden cross-wallet/ambiguous scope fragment %q: %s", forbidden, query)
		}
	}
	if !strings.Contains(lower, "a.created_at >= ") {
		t.Error("audit query must apply the since lower bound")
	}
	if !strings.Contains(lower, "a.id > ") {
		t.Error("audit query must apply the after cursor")
	}
	if !strings.Contains(lower, "order by a.id asc") || !strings.Contains(lower, "limit ") {
		t.Error("audit query must be deterministically ordered and limited")
	}
	if !strings.Contains(lower, "a.agent_id = ") || !strings.Contains(lower, "is null or") {
		t.Error("audit query must AND the optional agent filter inside the wallet scope")
	}

	// Filter validation rejects injection-shaped values before any query runs.
	for _, bad := range []string{"ag_1 OR 1=1", "ag/1", "' OR '1'='1", strings.Repeat("a", 129)} {
		if err := audit.ValidateAgentFilter(bad); !errors.Is(err, audit.ErrInvalidAgent) {
			t.Errorf("ValidateAgentFilter(%q) = %v, want ErrInvalidAgent", bad, err)
		}
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, bad := range []string{"7d; drop table audit_log", "-7d", "7y", "2026-12-18T00:00:00Z' OR '1'='1"} {
		if _, err := audit.ParseSince(bad, now); !errors.Is(err, audit.ErrInvalidSince) {
			t.Errorf("ParseSince(%q) = %v, want ErrInvalidSince", bad, err)
		}
	}
}
