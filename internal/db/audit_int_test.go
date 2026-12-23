package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/audit"
)

// TestInt_AuditListWalletScoped verifies the SQL wallet/region filter behind
// the audit endpoint: only rows whose acting agent belongs to the querying
// wallet appear. Rows from another wallet, agent-less owner rows (which cannot
// be region-attributed and could belong to another region of the same user),
// and global admin rows never appear. Agent filters stay inside the wallet,
// and since/after/limit pagination work against Postgres timestamps.
func TestInt_AuditWalletIdRowsAndRetentionPrune(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := fmt.Sprintf("audw_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	uA, uB := "u_"+suffix, "ub_"+suffix
	wA, wB := "w_"+suffix, "wb_"+suffix
	agA := "ag_" + suffix
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, created_at) VALUES ($1, $2), ($3, $2)`, uA, now, uB)
	exec(`INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES
		($1, $2, 'cn-gd', 'CNY', 100, 0), ($3, $4, 'cn-gd', 'CNY', 100, 0)`, wA, uA, wB, uB)
	exec(`INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'a', '\x01', $3, 'active', $4)`, agA, wA, "fp_"+suffix, now)

	insert := func(agentID, walletID *string, action string, createdAt time.Time) int64 {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO audit_log
			(agent_id, action, result, wallet_id, created_at)
			VALUES ($1, $2, 'ok', $3, $4) RETURNING id`,
			agentID, action, walletID, createdAt).Scan(&id); err != nil {
			t.Fatalf("insert audit %s: %v", action, err)
		}
		return id
	}
	idAgent := insert(&agA, nil, "lease.signed", now.Add(-time.Hour))
	idWalletOnly := insert(nil, &wA, "wallet.system_adjustment", now.Add(-2*time.Hour))
	idOtherWallet := insert(nil, &wB, "wallet.system_adjustment", now.Add(-90*time.Minute))
	idOld := insert(nil, &wA, "audit.old", now.Add(-400*24*time.Hour))
	idGlobal := insert(nil, nil, "node.offline", now.Add(-30*time.Minute))

	svc, err := audit.NewService(NewStore(pool), audit.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	page, err := svc.List(ctx, audit.Query{WalletID: wA, Since: "30d"})
	if err != nil {
		t.Fatalf("List wallet A: %v", err)
	}
	var got []int64
	for _, e := range page.Entries {
		got = append(got, e.ID)
	}
	if len(got) != 2 || got[0] != idAgent || got[1] != idWalletOnly {
		t.Fatalf("wallet A wallet_id-scoped rows = %v, want [%d %d] (agent + wallet_id row only)", got, idAgent, idWalletOnly)
	}
	for _, e := range page.Entries {
		if e.ID == idOtherWallet || e.ID == idGlobal || e.ID == idOld {
			t.Fatalf("unexpected audit row leaked: %+v", e)
		}
	}

	store := NewStore(pool)
	deleted, err := store.DeleteAuditLogBefore(ctx, now.AddDate(0, 0, -365))
	if err != nil {
		t.Fatalf("DeleteAuditLogBefore: %v", err)
	}
	if deleted < 1 {
		t.Fatalf("deleted audit rows = %d, want >= 1 (the 400-day-old row)", deleted)
	}
	var oldLeft, newLeft int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE id = $1`, idOld).Scan(&oldLeft); err != nil || oldLeft != 0 {
		t.Fatalf("old audit row after prune = %d err=%v, want 0", oldLeft, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE id IN ($1, $2, $3, $4)`, idAgent, idWalletOnly, idOtherWallet, idGlobal).Scan(&newLeft); err != nil || newLeft != 4 {
		t.Fatalf("new audit rows after prune = %d err=%v, want 4", newLeft, err)
	}
}

func TestInt_AuditListWalletScoped(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := fmt.Sprintf("aud_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("seed cn-gd region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("seed us-east region: %v", err)
	}
	uA, uB := "u_a_"+suffix, "u_b_"+suffix
	wA, wAOtherRegion, wB := "w_a_"+suffix, "w_a_other_"+suffix, "w_b_"+suffix
	agA, agA2, agB := "ag_a1_"+suffix, "ag_a2_"+suffix, "ag_b_"+suffix
	exec := func(sqlText string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sqlText, args...); err != nil {
			t.Fatalf("exec %q: %v", sqlText, err)
		}
	}
	exec(`INSERT INTO users (id, created_at) VALUES ($1, $2), ($3, $2)`, uA, now, uB)
	exec(`INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES
		($1, $2, 'cn-gd', 'CNY', 100, 0),
		($3, $4, 'cn-gd', 'CNY', 100, 0),
		($5, $2, 'us-east', 'USD', 100, 0)`, wA, uA, wB, uB, wAOtherRegion)
	exec(`INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES
		($1, $2, 'a1', '\x01', $3, 'active', $4),
		($5, $2, 'a2', '\x02', $6, 'active', $4),
		($7, $8, 'b1', '\x03', $9, 'active', $4)`,
		agA, wA, "fp_a1_"+suffix, now, agA2, "fp_a2_"+suffix, agB, wB, "fp_b_"+suffix)

	digestA := []byte{0xde, 0xad, 0xbe, 0xef}
	var idSigned, idOld, idOwnerA, idA2, idB, idOwnerB, idGlobal int64
	insert := func(agentID, userID *string, action string, digest []byte, result string, ledgerSeq *int64, createdAt time.Time) int64 {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO audit_log
			(agent_id, user_id, action, params_digest, result, ledger_seq, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
			agentID, userID, action, digest, result, ledgerSeq, createdAt).Scan(&id); err != nil {
			t.Fatalf("insert audit %s: %v", action, err)
		}
		return id
	}
	seq := int64(42)
	idOld = insert(&agA, &uA, "lease.created", nil, "draft", nil, now.Add(-10*24*time.Hour))
	idSigned = insert(&agA, &uA, "lease.signed", digestA, "signed", &seq, now.Add(-2*time.Hour))
	// Owner-only row for the same user: could belong to either of the user's
	// region wallets, so it must not appear in the cn-gd wallet feed.
	idOwnerA = insert(nil, &uA, "confirmation.approved", nil, "approved", nil, now.Add(-time.Hour))
	idA2 = insert(&agA2, &uA, "endpoint.issued", nil, "ek_1", nil, now.Add(-30*time.Minute))
	idB = insert(&agB, &uB, "wallet.topup", nil, "topup B", nil, now.Add(-20*time.Minute))
	idOwnerB = insert(nil, &uB, "confirmation.approved", nil, "approved", nil, now.Add(-15*time.Minute))
	idGlobal = insert(nil, nil, "node.offline", nil, "nd_1", nil, now.Add(-10*time.Minute))
	_ = idOld
	if idSigned == 0 || idOwnerA == 0 || idA2 == 0 || idB == 0 || idOwnerB == 0 || idGlobal == 0 {
		t.Fatal("audit ids must be positive")
	}

	svc, err := audit.NewService(NewStore(pool), audit.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	page, err := svc.List(ctx, audit.Query{WalletID: wA}) // default 7d
	if err != nil {
		t.Fatalf("List wallet A: %v", err)
	}
	var gotIDs []int64
	for _, e := range page.Entries {
		gotIDs = append(gotIDs, e.ID)
	}
	want := []int64{idSigned, idA2}
	if len(gotIDs) != len(want) || gotIDs[0] != want[0] || gotIDs[1] != want[1] {
		t.Fatalf("wallet A ids = %v, want %v", gotIDs, want)
	}
	signed := page.Entries[0]
	if signed.Action != "lease.signed" || signed.AgentID != agA || signed.Result != "signed" ||
		signed.LedgerSeq == nil || *signed.LedgerSeq != 42 ||
		len(signed.ParamsDigest) != len(digestA) || string(signed.ParamsDigest) != string(digestA) ||
		!signed.CreatedAt.Equal(now.Add(-2*time.Hour)) {
		t.Fatalf("signed entry = %+v", signed)
	}

	// Agent filter: only agA; another wallet's agent returns nothing.
	page, err = svc.List(ctx, audit.Query{WalletID: wA, AgentID: agA})
	if err != nil {
		t.Fatalf("List agent filter: %v", err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ID != idSigned {
		t.Fatalf("agent filter entries = %+v", page.Entries)
	}
	page, err = svc.List(ctx, audit.Query{WalletID: wA, AgentID: agB})
	if err != nil {
		t.Fatalf("List foreign agent filter: %v", err)
	}
	if len(page.Entries) != 0 {
		t.Fatalf("foreign agent filter leaked rows: %+v", page.Entries)
	}

	// Since filter: 45m keeps only entries within the last 45 minutes for A.
	page, err = svc.List(ctx, audit.Query{WalletID: wA, Since: "45m"})
	if err != nil {
		t.Fatalf("List since: %v", err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ID != idA2 {
		t.Fatalf("since entries = %+v", page.Entries)
	}

	// since + after combinations: an old cursor does not exclude newer rows in
	// the since window; a cursor on the newest row yields an empty page.
	page, err = svc.List(ctx, audit.Query{WalletID: wA, Since: "45m", AfterID: idSigned})
	if err != nil {
		t.Fatalf("List since+after old cursor: %v", err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ID != idA2 || page.NextCursor != idA2 || page.HasMore {
		t.Fatalf("since+after old cursor = %+v", page)
	}
	page, err = svc.List(ctx, audit.Query{WalletID: wA, Since: "45m", AfterID: idA2})
	if err != nil {
		t.Fatalf("List since+after window boundary: %v", err)
	}
	if len(page.Entries) != 0 || page.NextCursor != idA2 || page.HasMore {
		t.Fatalf("since+after boundary = %+v", page)
	}

	// Cursor pagination: limit 1 yields signed, has_more, next cursor idSigned.
	page, err = svc.List(ctx, audit.Query{WalletID: wA, Limit: 1})
	if err != nil {
		t.Fatalf("List page 1: %v", err)
	}
	if len(page.Entries) != 1 || !page.HasMore || page.NextCursor != idSigned || page.Entries[0].ID != idSigned {
		t.Fatalf("page 1 = %+v", page)
	}
	page, err = svc.List(ctx, audit.Query{WalletID: wA, AfterID: page.NextCursor, Limit: 1})
	if err != nil {
		t.Fatalf("List page 2: %v", err)
	}
	if len(page.Entries) != 1 || page.HasMore || page.Entries[0].ID != idA2 || page.NextCursor != idA2 {
		t.Fatalf("page 2 = %+v", page)
	}

	// Wallet B sees only its own agent's rows (never A's, owner rows or global).
	page, err = svc.List(ctx, audit.Query{WalletID: wB})
	if err != nil {
		t.Fatalf("List wallet B: %v", err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ID != idB {
		t.Fatalf("wallet B entries = %+v", page.Entries)
	}

	// The same user's other-region wallet sees no cn-gd rows (and no agent-less
	// rows that cannot be attributed to its region).
	page, err = svc.List(ctx, audit.Query{WalletID: wAOtherRegion})
	if err != nil {
		t.Fatalf("List wallet A other region: %v", err)
	}
	if len(page.Entries) != 0 {
		t.Fatalf("other-region wallet leaked rows: %+v", page.Entries)
	}
}
