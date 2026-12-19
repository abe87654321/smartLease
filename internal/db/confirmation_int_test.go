package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/canonjson"
)

func TestInt_SI16_HumanTokenBoundToConfirmation(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_cf_%d", suffix)
	walletID := fmt.Sprintf("w_cf_%d", suffix)
	agentID := fmt.Sprintf("ag_cf_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'confirmation agent', $3, 'ed25519:00000002', 'active', $4)`, agentID, walletID, []byte{2}, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	subjectRaw := []byte(`{"action":"cap_raise","currency":"CNY","amount":"50.00"}`)
	subject, err := canonjson.Canonicalize(subjectRaw)
	if err != nil {
		t.Fatal(err)
	}
	subjectHash := sha256.Sum256(subject)
	insertConfirmation := func(id string, deadline time.Time, subj []byte, hash [32]byte) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO confirmations
			(id, agent_id, kind, subject, subject_hash, status, deadline, created_at)
			VALUES ($1, $2, 'cap_raise', $3::jsonb, $4, 'pending', $5, $6)`,
			id, agentID, string(subj), hash[:], deadline, now); err != nil {
			t.Fatalf("insert confirmation %s: %v", id, err)
		}
	}
	cfA := fmt.Sprintf("cf_a_%d", suffix)
	cfB := fmt.Sprintf("cf_b_%d", suffix)
	cfC := fmt.Sprintf("cf_c_%d", suffix)
	cfD := fmt.Sprintf("cf_d_%d", suffix)
	cfE := fmt.Sprintf("cf_e_%d", suffix)
	cfF := fmt.Sprintf("cf_f_%d", suffix)
	insertConfirmation(cfA, now.Add(time.Hour), subject, subjectHash)
	insertConfirmation(cfB, now.Add(time.Hour), subject, subjectHash)
	insertConfirmation(cfC, now.Add(time.Hour), subject, subjectHash)
	insertConfirmation(cfD, now.Add(time.Hour), subject, subjectHash)
	insertConfirmation(cfE, now.Add(-time.Minute), subject, subjectHash)
	tamperedSubject := []byte(`{"action":"cap_raise","currency":"CNY","amount":"5000.00"}`)
	insertConfirmation(cfF, now.Add(time.Hour), tamperedSubject, subjectHash) // hash does not match subject

	store := NewStore(pool)
	nowVar := now
	svc, err := approval.NewService(store, approval.Config{
		RPID: "app.ql.example", RPOrigins: []string{"https://app.ql.example"},
		Now: func() time.Time { return nowVar },
	})
	if err != nil {
		t.Fatal(err)
	}

	confA, tokenA, err := svc.ApproveConfirmation(ctx, userID, cfA)
	if err != nil {
		t.Fatalf("ApproveConfirmation A: %v", err)
	}
	if confA.Status != approval.ConfirmationApproved || confA.ApprovedAt != now {
		t.Fatalf("approved confirmation A = %+v", confA)
	}
	if len(tokenA) < 40 {
		t.Fatalf("token A length = %d", len(tokenA))
	}
	tokenHash := sha256.Sum256([]byte(tokenA))
	var storedConfirmation, storedUser string
	var storedUsed sql.NullTime
	var storedExpires time.Time
	if err := pool.QueryRow(ctx, `SELECT confirmation_id, user_id, used_at, expires_at FROM human_tokens WHERE token_hash = $1`,
		tokenHash[:]).Scan(&storedConfirmation, &storedUser, &storedUsed, &storedExpires); err != nil {
		t.Fatalf("query human token: %v", err)
	}
	if storedConfirmation != cfA || storedUser != userID || storedUsed.Valid || !storedExpires.Equal(now.Add(approval.HumanTokenTTL)) {
		t.Fatalf("stored human token binding = %q %q used=%v expires=%v", storedConfirmation, storedUser, storedUsed, storedExpires)
	}
	var storedStatus string
	var storedApproved sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT status, approved_at FROM confirmations WHERE id = $1`, cfA).Scan(&storedStatus, &storedApproved); err != nil {
		t.Fatalf("query confirmation A: %v", err)
	}
	if storedStatus != approval.ConfirmationApproved || !storedApproved.Valid || !storedApproved.Time.Equal(now) {
		t.Fatalf("stored confirmation A status=%q approved=%v", storedStatus, storedApproved)
	}
	// Passkey approval writes the outbox event and audit row in the same tx.
	var approvedEventPayload []byte
	if err := pool.QueryRow(ctx, `SELECT payload FROM events
		WHERE wallet_id = $1 AND agent_id = $2 AND type = 'confirmation.approved'
		  AND payload->>'confirmation_id' = $3`,
		walletID, agentID, cfA).Scan(&approvedEventPayload); err != nil {
		t.Fatalf("query confirmation.approved event: %v", err)
	}
	var approvedAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE agent_id = $1 AND user_id = $2 AND action = 'confirmation.approved'`, agentID, userID).Scan(&approvedAudit); err != nil || approvedAudit < 1 {
		t.Fatalf("confirmation.approved audit rows = %d err=%v, want >=1", approvedAudit, err)
	}

	// Token bound to confirmation A must not redeem confirmation B.
	if _, err := svc.ConsumeHumanToken(ctx, cfB, agentID, tokenA); !errors.Is(err, approval.ErrConfirmationMismatch) {
		t.Fatalf("cross-confirmation token err = %v, want ErrConfirmationMismatch", err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, cfB).Scan(&storedStatus); err != nil || storedStatus != approval.ConfirmationPending {
		t.Fatalf("confirmation B status after rejected token = %q err=%v", storedStatus, err)
	}

	// Valid token redeems confirmation A once and consumes both.
	consumed, err := svc.ConsumeHumanToken(ctx, cfA, agentID, tokenA)
	if err != nil || consumed.Status != approval.ConfirmationConsumed {
		t.Fatalf("ConsumeHumanToken A = %+v err=%v", consumed, err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, cfA).Scan(&storedStatus); err != nil || storedStatus != approval.ConfirmationConsumed {
		t.Fatalf("confirmation A status after consume = %q err=%v", storedStatus, err)
	}
	if err := pool.QueryRow(ctx, `SELECT used_at FROM human_tokens WHERE token_hash = $1`, tokenHash[:]).Scan(&storedUsed); err != nil || !storedUsed.Valid {
		t.Fatalf("token A used_at = %v err=%v", storedUsed, err)
	}

	// Reusing the token -> 403-worthy ErrHumanTokenUsed.
	if _, err := svc.ConsumeHumanToken(ctx, cfA, agentID, tokenA); !errors.Is(err, approval.ErrHumanTokenUsed) {
		t.Fatalf("token reuse err = %v, want ErrHumanTokenUsed", err)
	}

	// Expired human token.
	_, tokenC, err := svc.ApproveConfirmation(ctx, userID, cfC)
	if err != nil {
		t.Fatalf("ApproveConfirmation C: %v", err)
	}
	nowVar = now.Add(approval.HumanTokenTTL + time.Minute)
	if _, err := svc.ConsumeHumanToken(ctx, cfC, agentID, tokenC); !errors.Is(err, approval.ErrHumanTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrHumanTokenExpired", err)
	}
	nowVar = now

	// Wrong user cannot approve someone else's confirmation.
	if _, _, err := svc.ApproveConfirmation(ctx, "u_other", cfD); !errors.Is(err, approval.ErrConfirmationForbidden) {
		t.Fatalf("wrong user approve err = %v, want ErrConfirmationForbidden", err)
	}

	// Expired confirmation cannot be approved.
	if _, _, err := svc.ApproveConfirmation(ctx, userID, cfE); !errors.Is(err, approval.ErrConfirmationExpired) {
		t.Fatalf("expired confirmation approve err = %v, want ErrConfirmationExpired", err)
	}

	// Tampered subject_hash mismatch is rejected atomically.
	if _, _, err := svc.ApproveConfirmation(ctx, userID, cfF); !errors.Is(err, approval.ErrConfirmationMismatch) {
		t.Fatalf("tampered subject approve err = %v, want ErrConfirmationMismatch", err)
	}

	// Valid token for a different agent is rejected.
	_, tokenB, err := svc.ApproveConfirmation(ctx, userID, cfB)
	if err != nil {
		t.Fatalf("ApproveConfirmation B: %v", err)
	}
	if _, err := svc.ConsumeHumanToken(ctx, cfB, "ag_other", tokenB); !errors.Is(err, approval.ErrConfirmationNotFound) {
		t.Fatalf("wrong-agent token consume err = %v, want ErrConfirmationNotFound", err)
	}

	// Concurrent double-approval of one pending confirmation yields exactly one
	// approved confirmation and exactly one minted human token.
	cfConc := fmt.Sprintf("cf_conc_%d", suffix)
	insertConfirmation(cfConc, now.Add(time.Hour), subject, subjectHash)
	type mintOutcome struct {
		conf  approval.Confirmation
		token string
		err   error
	}
	outcomes := make(chan mintOutcome, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			conf, token, err := svc.ApproveConfirmation(ctx, userID, cfConc)
			outcomes <- mintOutcome{conf: conf, token: token, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(outcomes)
	okCount, errCount := 0, 0
	var winnerToken string
	for out := range outcomes {
		if out.err == nil {
			okCount++
			winnerToken = out.token
		} else {
			errCount++
			if !errors.Is(out.err, approval.ErrConfirmationNotPending) {
				t.Fatalf("concurrent approve loser err = %v, want ErrConfirmationNotPending", out.err)
			}
		}
	}
	if okCount != 1 || errCount != 1 {
		t.Fatalf("concurrent approve ok=%d err=%d, want 1/1", okCount, errCount)
	}
	var tokenCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM human_tokens WHERE confirmation_id = $1`, cfConc).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Fatalf("concurrent confirmation token rows = %d err=%v, want 1", tokenCount, err)
	}
	var concApprovedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events
		WHERE wallet_id = $1 AND agent_id = $2 AND type = 'confirmation.approved'
		  AND payload->>'confirmation_id' = $3`, walletID, agentID, cfConc).Scan(&concApprovedEvents); err != nil || concApprovedEvents != 1 {
		t.Fatalf("concurrent confirmation.approved events = %d err=%v, want 1", concApprovedEvents, err)
	}
	winnerHash := sha256.Sum256([]byte(winnerToken))
	var storedWinnerHash []byte
	if err := pool.QueryRow(ctx, `SELECT token_hash FROM human_tokens WHERE confirmation_id = $1`, cfConc).Scan(&storedWinnerHash); err != nil || string(storedWinnerHash) != string(winnerHash[:]) {
		t.Fatalf("winner token hash mismatch err=%v", err)
	}
}
