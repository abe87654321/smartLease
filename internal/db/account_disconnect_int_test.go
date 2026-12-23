package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/auth"
)

func TestInt_RevokeAgentAsOwnerAuditsUserKeepsRunningRentalIdempotent(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_disc_%d", suffix)
	otherUser := fmt.Sprintf("u_disc_other_%d", suffix)
	walletID := fmt.Sprintf("w_disc_%d", suffix)
	agentID := fmt.Sprintf("ag_disc_%d", suffix)
	leaseID := fmt.Sprintf("ls_disc_%d", suffix)
	contractID := fmt.Sprintf("ct_disc_%d", suffix)
	for _, u := range []string{userID, otherUser} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, u, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'Disconnect agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte{9}, fmt.Sprintf("ed25519:disc%d", suffix), now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', 'active', $4, $5)`,
		leaseID, walletID, agentID, now.Add(-time.Hour), now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', '{"workload":{"model":"Test-Model"}}'::jsonb, $5)`,
		contractID, leaseID, walletID, agentID, []byte{0}); err != nil {
		t.Fatal(err)
	}
	tokenHash := sha256.Sum256([]byte(fmt.Sprintf("refresh-%d", suffix)))
	if _, err := pool.Exec(ctx, `INSERT INTO refresh_tokens (token_hash, agent_id, family_id, scopes, expires_at)
		VALUES ($1, $2, $3, ARRAY['read','lease'], $4)`,
		tokenHash[:], agentID, fmt.Sprintf("fam_disc_%d", suffix), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	store := NewStore(pool)

	// Another user's agent is indistinguishable from unknown.
	if err := store.RevokeAgentAsOwner(ctx, otherUser, agentID, now); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("cross-user revoke err = %v, want auth.ErrNotFound", err)
	}
	if err := store.RevokeAgentAsOwner(ctx, userID, agentID, now); err != nil {
		t.Fatalf("RevokeAgentAsOwner: %v", err)
	}
	var status string
	var revokedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT status, revoked_at FROM agents WHERE id = $1`, agentID).Scan(&status, &revokedAt); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || !revokedAt.Equal(now) {
		t.Fatalf("agent = status %q revoked_at %v, want revoked/%v", status, revokedAt, now)
	}
	// Tokens stop working: refresh tokens are consumed.
	var usedAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT used_at FROM refresh_tokens WHERE token_hash = $1`, tokenHash[:]).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt == nil || !usedAt.Equal(now) {
		t.Fatalf("refresh token used_at = %v, want %v", usedAt, now)
	}
	// Audit line carries the owner user id.
	var auditUser, auditAgent, auditResult string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(user_id, ''), COALESCE(agent_id, ''), COALESCE(result, '')
		FROM audit_log WHERE action = 'agent.revoked' AND agent_id = $1 ORDER BY id DESC LIMIT 1`, agentID).
		Scan(&auditUser, &auditAgent, &auditResult); err != nil {
		t.Fatal(err)
	}
	if auditUser != userID || auditAgent != agentID || auditResult != "revoked" {
		t.Fatalf("audit row = user %q agent %q result %q", auditUser, auditAgent, auditResult)
	}
	// The running rental is not ended and is still listed for the owner.
	var leaseState string
	if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, leaseID).Scan(&leaseState); err != nil {
		t.Fatal(err)
	}
	if leaseState != "active" {
		t.Fatalf("lease state after disconnect = %q, want active", leaseState)
	}
	running, err := store.q.ListRunningLeasesForOwnerAgent(ctx, ListRunningLeasesForOwnerAgentParams{
		AgentID: agentID, UserID: userID,
	})
	if err != nil || len(running) != 1 || running[0].ID != leaseID || running[0].Model != "Test-Model" || running[0].State != "active" {
		t.Fatalf("running leases = %+v err=%v, want lease %s", running, err, leaseID)
	}
	agents, err := store.ListAccountAgents(ctx, userID, now)
	if err != nil || len(agents) != 1 || agents[0].Status != "revoked" || len(agents[0].RunningLeases) != 1 ||
		agents[0].RunningLeases[0].ID != leaseID {
		t.Fatalf("ListAccountAgents = %+v err=%v, want revoked agent with running lease", agents, err)
	}
	// A second disconnect changes nothing (same revoked_at, no new audit row).
	later := now.Add(time.Minute)
	if err := store.RevokeAgentAsOwner(ctx, userID, agentID, later); err != nil {
		t.Fatalf("second RevokeAgentAsOwner: %v", err)
	}
	var revokedAt2 time.Time
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM agents WHERE id = $1`, agentID).Scan(&revokedAt2); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'agent.revoked' AND agent_id = $1`, agentID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if !revokedAt2.Equal(now) || auditCount != 1 {
		t.Fatalf("second disconnect changed revoked_at=%v auditCount=%d, want %v/1", revokedAt2, auditCount, now)
	}
}
