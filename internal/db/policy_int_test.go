package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/policy"
)

func TestInt_PolicyProposalLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := time.Now().UnixNano()
	regionID := "cn-gd"
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`, regionID); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_pol_%d", suffix)
	walletID := fmt.Sprintf("w_pol_%d", suffix)
	agentID := fmt.Sprintf("ag_pol_%d", suffix)
	policyID := fmt.Sprintf("pol_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, 'CNY', 100, 0)`, walletID, userID, regionID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'policy agent', $3, 'ed25519:00000001', 'active', $4)`, agentID, walletID, []byte{1}, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	current := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	body, hash, err := policy.CanonicalBody(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, policyID, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}

	store := NewStore(pool)
	svc, err := policy.NewService(store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Get(ctx, agentID)
	if err != nil || got.Version != 1 || got.Caps.SpendPerMonthMax != "3000.00" {
		t.Fatalf("Get = %+v err=%v", got, err)
	}

	proposed := current
	proposed.Version = 1
	proposed.Caps.SpendPerMonthMax = "3500.00"
	proposed.Topup = &policy.Topup{Enabled: true, IfBalanceBelow: "100.00", MaxTopup: "500.00"}
	res, err := svc.Propose(ctx, agentID, proposed)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if res.Policy.Version != 2 || res.Policy.Caps.SpendPerMonthMax != "3500.00" || res.Policy.Topup == nil {
		t.Fatalf("proposed policy = %+v", res.Policy)
	}
	if len(res.Changes) == 0 {
		t.Fatal("proposal changes empty")
	}
	var propStatus string
	var propBody []byte
	if err := pool.QueryRow(ctx, `SELECT status, body FROM policy_proposals WHERE id = $1 AND agent_id = $2`,
		res.ProposalID, agentID).Scan(&propStatus, &propBody); err != nil {
		t.Fatalf("query proposal: %v", err)
	}
	if propStatus != policy.ProposalPending {
		t.Fatalf("proposal status = %q, want pending", propStatus)
	}
	parsedProposal, err := policy.Parse(propBody)
	if err != nil || parsedProposal.Version != 2 {
		t.Fatalf("stored proposal body = %+v err=%v", parsedProposal, err)
	}
	var confStatus, confKind, confAgent string
	var confSubjectHash []byte
	if err := pool.QueryRow(ctx, `SELECT status, kind, agent_id, subject_hash FROM confirmations WHERE id = $1`,
		res.ConfirmationID).Scan(&confStatus, &confKind, &confAgent, &confSubjectHash); err != nil {
		t.Fatalf("query confirmation: %v", err)
	}
	if confStatus != "pending" || confKind != "policy_change" || confAgent != agentID || len(confSubjectHash) != 32 {
		t.Fatalf("confirmation = status %q kind %q agent %q hashlen %d", confStatus, confKind, confAgent, len(confSubjectHash))
	}
	var proposedEvents, proposedAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'policy.proposed'`,
		walletID, agentID).Scan(&proposedEvents); err != nil || proposedEvents != 1 {
		t.Fatalf("policy.proposed events = %d err=%v", proposedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'policy.proposed'`,
		agentID).Scan(&proposedAudit); err != nil || proposedAudit != 1 {
		t.Fatalf("policy.proposed audit = %d err=%v", proposedAudit, err)
	}
	var confirmationCreated int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events
		WHERE wallet_id = $1 AND agent_id = $2 AND type = 'confirmation.created'
		  AND payload->>'confirmation_id' = $3`, walletID, agentID, res.ConfirmationID).Scan(&confirmationCreated); err != nil || confirmationCreated != 1 {
		t.Fatalf("confirmation.created events for policy proposal = %d err=%v, want 1", confirmationCreated, err)
	}

	// Agent credentials cannot approve without a human token.
	if _, err := svc.Approve(ctx, res.ProposalID, agentID, ""); !errors.Is(err, policy.ErrHumanApprovalRequired) {
		t.Fatalf("Approve without human token err = %v, want ErrHumanApprovalRequired", err)
	}

	// Create a second proposal from the same current version before approving
	// the first; approving it later must fail as stale (version moved on).
	staleProposed := current
	staleProposed.Caps.SpendPerMonthMax = "3100.00"
	staleRes, err := svc.Propose(ctx, agentID, staleProposed)
	if err != nil {
		t.Fatalf("stale Propose: %v", err)
	}

	// Simulate the passkey /confirm step (A1-04): confirmation approved and a
	// single-use human_token bound to that confirmation is minted.
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, res.ConfirmationID, now); err != nil {
		t.Fatalf("mark confirmation approved: %v", err)
	}
	tokenPlain := fmt.Sprintf("hut_policy_human_token_%d", suffix)
	tokenHash := sha256.Sum256([]byte(tokenPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, tokenHash[:], res.ConfirmationID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert human token: %v", err)
	}

	// Another agent cannot approve this proposal even with a valid token.
	if _, err := svc.Approve(ctx, res.ProposalID, "ag_other", tokenPlain); !errors.Is(err, policy.ErrProposalNotFound) {
		t.Fatalf("cross-agent approve err = %v, want ErrProposalNotFound", err)
	}

	approved, err := svc.Approve(ctx, res.ProposalID, agentID, tokenPlain)
	if err != nil {
		t.Fatalf("Approve with human token: %v", err)
	}
	if approved.Version != 2 || approved.Caps.SpendPerMonthMax != "3500.00" || approved.Topup == nil {
		t.Fatalf("approved policy = %+v", approved)
	}
	var policyCount int
	var latestBody, latestHash []byte
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM policies WHERE agent_id = $1`, agentID).Scan(&policyCount); err != nil || policyCount != 2 {
		t.Fatalf("policy row count = %d err=%v, want 2", policyCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT body, body_hash FROM policies WHERE id = $1 AND version = 2`, policyID).Scan(&latestBody, &latestHash); err != nil {
		t.Fatalf("query policy v2: %v", err)
	}
	parsed, err := policy.Parse(latestBody)
	if err != nil || parsed.Version != 2 || parsed.Caps.SpendPerMonthMax != "3500.00" {
		t.Fatalf("stored policy v2 = %+v err=%v", parsed, err)
	}
	_, wantHash, err := policy.CanonicalBody(parsed)
	if err != nil || string(wantHash[:]) != string(latestHash) {
		t.Fatalf("stored policy v2 hash mismatch err=%v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM policy_proposals WHERE id = $1`, res.ProposalID).Scan(&propStatus); err != nil || propStatus != policy.ProposalApproved {
		t.Fatalf("proposal status after approve = %q err=%v", propStatus, err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res.ConfirmationID).Scan(&confStatus); err != nil || confStatus != "consumed" {
		t.Fatalf("confirmation status after approve = %q err=%v", confStatus, err)
	}
	var usedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT used_at FROM human_tokens WHERE token_hash = $1`, tokenHash[:]).Scan(&usedAt); err != nil || !usedAt.Valid {
		t.Fatalf("human token used_at = %v err=%v, want set", usedAt, err)
	}
	var changedEvents, changedAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'policy.changed'`,
		walletID, agentID).Scan(&changedEvents); err != nil || changedEvents != 1 {
		t.Fatalf("policy.changed events = %d err=%v", changedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'policy.changed'`,
		agentID).Scan(&changedAudit); err != nil || changedAudit != 1 {
		t.Fatalf("policy.changed audit = %d err=%v", changedAudit, err)
	}

	// Reusing the consumed proposal/token must fail (single-use).
	if _, err := svc.Approve(ctx, res.ProposalID, agentID, tokenPlain); err == nil {
		t.Fatal("second approve with used token succeeded")
	}

	// A human token bound to another confirmation cannot approve a new
	// proposal (SI-16 binding).
	proposed2 := approved
	proposed2.Caps.SpendPerMonthMax = "4000.00"
	res2, err := svc.Propose(ctx, agentID, proposed2)
	if err != nil {
		t.Fatalf("second Propose: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, res2.ConfirmationID, now); err != nil {
		t.Fatalf("mark second confirmation approved: %v", err)
	}
	wrongBoundPlain := fmt.Sprintf("hut_wrong_binding_%d", suffix)
	wrongBoundHash := sha256.Sum256([]byte(wrongBoundPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, wrongBoundHash[:], res.ConfirmationID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert wrong-bound human token: %v", err)
	}
	if _, err := svc.Approve(ctx, res2.ProposalID, agentID, wrongBoundPlain); !errors.Is(err, policy.ErrConfirmationMismatch) {
		t.Fatalf("cross-proposal human token err = %v, want ErrConfirmationMismatch", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM policies WHERE agent_id = $1`, agentID).Scan(&policyCount); err != nil || policyCount != 2 {
		t.Fatalf("policy count after rejected cross-binding = %d err=%v, want 2", policyCount, err)
	}

	// Approving the stale proposal must fail after version 2 was activated.
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, staleRes.ConfirmationID, now); err != nil {
		t.Fatalf("mark stale confirmation approved: %v", err)
	}
	staleTokenPlain := fmt.Sprintf("hut_stale_token_%d", suffix)
	staleTokenHash := sha256.Sum256([]byte(staleTokenPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, staleTokenHash[:], staleRes.ConfirmationID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert stale token: %v", err)
	}
	if _, err := svc.Approve(ctx, staleRes.ProposalID, agentID, staleTokenPlain); !errors.Is(err, policy.ErrProposalStale) {
		t.Fatalf("stale approval err = %v, want ErrProposalStale", err)
	}

	// Expired human token must fail with ErrHumanTokenExpired.
	expRes, err := svc.Propose(ctx, agentID, func() policy.Policy {
		p := approved
		p.Caps.SpendPerMonthMax = "3600.00"
		return p
	}())
	if err != nil {
		t.Fatalf("expiry Propose: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, expRes.ConfirmationID, now); err != nil {
		t.Fatalf("mark expiry confirmation approved: %v", err)
	}
	expTokenPlain := fmt.Sprintf("hut_expired_token_%d", suffix)
	expTokenHash := sha256.Sum256([]byte(expTokenPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, expTokenHash[:], expRes.ConfirmationID, userID, now.Add(-time.Minute)); err != nil {
		t.Fatalf("insert expired token: %v", err)
	}
	if _, err := svc.Approve(ctx, expRes.ProposalID, agentID, expTokenPlain); !errors.Is(err, policy.ErrHumanTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrHumanTokenExpired", err)
	}

	// Tampering with the confirmation subject after minting must fail
	// re-verification inside the approval transaction.
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET subject = jsonb_set(subject, '{changes,0,proposed}', '"9999.00"') WHERE id = $1`, res2.ConfirmationID); err != nil {
		t.Fatalf("tamper confirmation subject: %v", err)
	}
	tamperTokenPlain := fmt.Sprintf("hut_tamper_token_%d", suffix)
	tamperTokenHash := sha256.Sum256([]byte(tamperTokenPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, tamperTokenHash[:], res2.ConfirmationID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert tamper token: %v", err)
	}
	if _, err := svc.Approve(ctx, res2.ProposalID, agentID, tamperTokenPlain); !errors.Is(err, policy.ErrConfirmationMismatch) {
		t.Fatalf("tampered subject err = %v, want ErrConfirmationMismatch", err)
	}

	// Concurrent double-approval of one proposal with the same token: exactly
	// one succeeds; the token is consumed once and one policy version is added.
	concRes, err := svc.Propose(ctx, agentID, func() policy.Policy {
		p := approved
		p.Caps.SpendPerMonthMax = "3700.00"
		return p
	}())
	if err != nil {
		t.Fatalf("concurrent Propose: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, concRes.ConfirmationID, now); err != nil {
		t.Fatalf("mark concurrent confirmation approved: %v", err)
	}
	concTokenPlain := fmt.Sprintf("hut_concurrent_token_%d", suffix)
	concTokenHash := sha256.Sum256([]byte(concTokenPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, concTokenHash[:], concRes.ConfirmationID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert concurrent token: %v", err)
	}
	type approveOutcome struct{ err error }
	outcomes := make(chan approveOutcome, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, err := svc.Approve(ctx, concRes.ProposalID, agentID, concTokenPlain)
			outcomes <- approveOutcome{err: err}
		}()
	}
	close(start)
	okCount, errCount := 0, 0
	for i := 0; i < 2; i++ {
		out := <-outcomes
		if out.err == nil {
			okCount++
		} else {
			errCount++
		}
	}
	if okCount != 1 || errCount != 1 {
		t.Fatalf("concurrent approvals ok=%d err=%d, want 1/1", okCount, errCount)
	}
	var concUsed sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT used_at FROM human_tokens WHERE token_hash = $1`, concTokenHash[:]).Scan(&concUsed); err != nil || !concUsed.Valid {
		t.Fatalf("concurrent token used_at = %v err=%v", concUsed, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM policies WHERE agent_id = $1`, agentID).Scan(&policyCount); err != nil || policyCount != 3 {
		t.Fatalf("policy count after concurrent approval = %d err=%v, want 3", policyCount, err)
	}

	// Event payloads are valid JSON.
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT payload FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'policy.changed'`, walletID, agentID).Scan(&payload); err != nil {
		t.Fatalf("query policy.changed payload: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil || decoded["proposal_id"] == "" {
		t.Fatalf("policy.changed payload = %s err=%v", payload, err)
	}
}

func openPolicyTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
