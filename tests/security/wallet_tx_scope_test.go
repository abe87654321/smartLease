package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wallet transaction history must stay wallet- and region-isolated (AGENTS.md
// hard rule 10): the ledger sequence is per-region, so the ledger join must
// match the wallet's region, amount rows must match the wallet currency, and
// rows may only come from leases/contracts owned by the requested wallet. Hold
// and release rows are never returned (C2-05). Pins the SQL scope fragments
// so a future query edit cannot silently widen cross-wallet/region reads.
func TestSec_WalletTransactionQueryWalletRegionCurrencyScoped(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "wallet.sql"))
	if err != nil {
		t.Fatalf("read db/queries/wallet.sql: %v", err)
	}
	// Extract the ListWalletTransactions block only and strip its line comments.
	text := string(raw)
	blockStart := strings.Index(text, "-- name: ListWalletTransactions")
	if blockStart < 0 {
		t.Fatal("ListWalletTransactions not found in db/queries/wallet.sql")
	}
	block := text[blockStart+len("-- name: ListWalletTransactions"):]
	if next := strings.Index(block, "-- name:"); next >= 0 {
		block = block[:next]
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
		"join wallets w on w.id = sqlc.arg(wallet_id)",
		"join ledger_entries le on le.region_id = w.region_id and le.seq = c.ledger_seq",
		"c.currency = w.currency",
		"((l.wallet_id = w.id) or (ct.wallet_id = w.id))",
		"c.kind in ('rental_hour','usage','credit','refund','plan_purchase')",
		"from wallet_topups t",
		"t.wallet_id = w.id",
		"t.region_id = w.region_id",
		"t.currency = w.currency",
		"t.kind = 'topup'",
		"order by entries.ledger_seq desc, entries.id desc",
		"limit sqlc.arg(fetch_limit)",
	} {
		if !strings.Contains(stmt, required) {
			t.Errorf("ListWalletTransactions lost scope/order fragment %q", required)
		}
	}
	for _, forbidden := range []string{
		"'hold'",
		"'release'",
		"update ",
		"delete ",
	} {
		if strings.Contains(stmt, forbidden) {
			t.Errorf("ListWalletTransactions contains forbidden fragment %q", forbidden)
		}
	}
	// The wallet parameter is the only wallet selector in each UNION branch:
	// no caller-supplied agent/lease/contract scope bypasses the wallet join.
	if got := strings.Count(stmt, "sqlc.arg(wallet_id)"); got != 2 {
		t.Errorf("ListWalletTransactions must reference sqlc.arg(wallet_id) exactly once per branch (got %d, want 2)", got)
	}
	if got := strings.Count(stmt, "join wallets w on w.id = sqlc.arg(wallet_id)"); got != 2 {
		t.Errorf("ListWalletTransactions must join wallets scoped to the requested wallet in both branches (got %d, want 2)", got)
	}
}
