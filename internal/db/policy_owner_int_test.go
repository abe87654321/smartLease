package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/policy"
)

func TestInt_PolicySetAsOwnerAtomicAndStaleProposal(t *testing.T) {
	ctx := context.Background()
	pool := openPolicyTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_polown_%d", suffix)
	otherUser := fmt.Sprintf("u_polown_other_%d", suffix)
	walletID := fmt.Sprintf("w_polown_%d", suffix)
	agentID := fmt.Sprintf("ag_polown_%d", suffix)
	frozenAgent := fmt.Sprintf("ag_polfrozen_%d", suffix)
	policyID := fmt.Sprintf("pol_polown_%d", suffix)
	for _, u := range []string{userID, otherUser} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, u, now); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'Owner limits agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte{1}, fmt.Sprintf("ed25519:own%d", suffix), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'Frozen agent', $3, $4, 'frozen', $5)`,
		frozenAgent, walletID, []byte{2}, fmt.Sprintf("ed25519:frz%d", suffix), now); err != nil {
		t.Fatalf("seed frozen agent: %v", err)
	}
	current := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{
			Mode: "ask", RenewPeriodDays: 3, MaxCostPerRenewal: "80.00",
			IfLastPeriodActualCostPerDayLe: "69.00", IfSLARolling7dGe: "0.99",
			StopAfter: "2027-01-31",
		},
		Topup:           &policy.Topup{Enabled: true, IfBalanceBelow: "100.00", MaxTopup: "500.00"},
		ConfirmRequired: []string{"create_lease_over_cap", "policy_change"},
		Notify:          &policy.Notify{ChannelRef: "homebot:feishu-x", Events: []string{"lease.*", "sla_breach"}},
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
	// An open agent proposal is created against version 1 before the owner
	// changes limits directly.
	proposed := current
	proposed.Caps.SpendPerMonthMax = "3500.00"
	prop, err := svc.Propose(ctx, agentID, proposed)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}

	params := policy.SetPolicyAsOwnerParams{
		UserID: userID, AgentID: agentID, ExpectedVersion: 1,
		SpendPerMonthMax: "5000", SpendPerLeaseMax: "250",
		UsagePerLeasePerDayMax: "75", MaxConcurrentLeases: 4,
		RenewalMode: policy.RenewalAuto, Now: now,
	}
	// Another user's agent is not found; frozen agent is refused; stale
	// expected version is a conflict; invalid amounts are rejected.
	otherParams := params
	otherParams.UserID = otherUser
	if _, err := store.SetPolicyAsOwner(ctx, otherParams); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("cross-user SetPolicyAsOwner err = %v, want ErrNotFound", err)
	}
	frozenParams := params
	frozenParams.AgentID = frozenAgent
	if _, err := store.SetPolicyAsOwner(ctx, frozenParams); !errors.Is(err, policy.ErrAgentNotActive) {
		t.Fatalf("frozen agent err = %v, want ErrAgentNotActive", err)
	}
	staleParams := params
	staleParams.ExpectedVersion = 0
	if _, err := store.SetPolicyAsOwner(ctx, staleParams); !errors.Is(err, policy.ErrVersionConflict) {
		t.Fatalf("stale version err = %v, want ErrVersionConflict", err)
	}
	badParams := params
	badParams.SpendPerMonthMax = "-1"
	if _, err := store.SetPolicyAsOwner(ctx, badParams); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("negative amount err = %v, want ErrInvalidPolicy", err)
	}
	badParams = params
	badParams.SpendPerMonthMax = "USD 10.00"
	if _, err := store.SetPolicyAsOwner(ctx, badParams); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("other-currency amount err = %v, want ErrInvalidPolicy", err)
	}

	rec, err := store.SetPolicyAsOwner(ctx, params)
	if err != nil {
		t.Fatalf("SetPolicyAsOwner: %v", err)
	}
	if rec.ID != policyID || rec.Version != 2 || rec.AgentID != agentID {
		t.Fatalf("record = %+v", rec)
	}
	// Same policy id, version 2 row; only the five fields changed.
	var rowCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM policies WHERE id = $1 AND agent_id = $2`, policyID, agentID).Scan(&rowCount); err != nil || rowCount != 2 {
		t.Fatalf("policy rows = %d err=%v, want 2", rowCount, err)
	}
	var latestBody []byte
	var latestVersion int
	if err := pool.QueryRow(ctx, `SELECT version, body FROM policies WHERE id = $1 ORDER BY version DESC LIMIT 1`, policyID).
		Scan(&latestVersion, &latestBody); err != nil {
		t.Fatalf("query latest policy: %v", err)
	}
	got, err := policy.Parse(latestBody)
	if err != nil || latestVersion != 2 {
		t.Fatalf("latest policy = %+v version %d err=%v", got, latestVersion, err)
	}
	if got.Caps.SpendPerMonthMax != "5000.00" || got.Caps.SpendPerLeaseMax != "250.00" ||
		got.Caps.UsagePerLeasePerDayMax != "75.00" || got.Caps.MaxConcurrentLeases != 4 ||
		got.Renewal.Mode != policy.RenewalAuto || got.Renewal.MaxCostPerRenewal != "80.00" {
		t.Fatalf("five fields not updated: %+v", got)
	}
	if got.Renewal.RenewPeriodDays != 3 || got.Renewal.IfLastPeriodActualCostPerDayLe != "69.00" ||
		got.Renewal.IfSLARolling7dGe != "0.99" || got.Renewal.StopAfter != "2027-01-31" {
		t.Fatalf("renewal details changed: %+v", got.Renewal)
	}
	if got.Topup == nil || *got.Topup != *current.Topup {
		t.Fatalf("topup changed: %+v", got.Topup)
	}
	if len(got.ConfirmRequired) != len(current.ConfirmRequired) ||
		got.ConfirmRequired[0] != current.ConfirmRequired[0] || got.ConfirmRequired[1] != current.ConfirmRequired[1] {
		t.Fatalf("confirm_required changed: %+v", got.ConfirmRequired)
	}
	if got.Notify == nil || got.Notify.ChannelRef != current.Notify.ChannelRef ||
		len(got.Notify.Events) != 2 || got.Notify.Events[0] != "lease.*" || got.Notify.Events[1] != "sla_breach" {
		t.Fatalf("notify changed: %+v", got.Notify)
	}
	// Event and audit row with the owner user id, in the same transaction.
	var payloadText string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events
		WHERE agent_id = $1 AND type = 'policy.changed' ORDER BY id DESC LIMIT 1`, agentID).Scan(&payloadText); err != nil {
		t.Fatalf("query policy.changed event: %v", err)
	}
	var payload struct {
		PolicyID   string `json:"policy_id"`
		Version    int    `json:"version"`
		PolicyHash string `json:"policy_hash"`
		ChangedBy  string `json:"changed_by"`
	}
	if err := json.Unmarshal([]byte(payloadText), &payload); err != nil {
		t.Fatalf("decode event payload: %v (%s)", err, payloadText)
	}
	if payload.PolicyID != policyID || payload.Version != 2 || payload.ChangedBy != "owner" ||
		payload.PolicyHash != "sha256:"+hex.EncodeToString(rec.BodyHash[:]) {
		t.Fatalf("policy.changed payload = %+v", payload)
	}
	var auditUser, auditAgent, auditResult string
	var auditDigest []byte
	if err := pool.QueryRow(ctx, `SELECT COALESCE(user_id, ''), COALESCE(agent_id, ''), COALESCE(result, ''), params_digest
		FROM audit_log WHERE action = 'policy.changed' AND agent_id = $1 ORDER BY id DESC LIMIT 1`, agentID).
		Scan(&auditUser, &auditAgent, &auditResult, &auditDigest); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if auditUser != userID || auditAgent != agentID || auditResult != "owner_updated" ||
		len(auditDigest) != 32 || string(auditDigest) != string(rec.BodyHash[:]) {
		t.Fatalf("audit row user=%q agent=%q result=%q digestlen=%d", auditUser, auditAgent, auditResult, len(auditDigest))
	}
	// Replaying the old expected version is a conflict and writes nothing.
	if _, err := store.SetPolicyAsOwner(ctx, params); !errors.Is(err, policy.ErrVersionConflict) {
		t.Fatalf("replayed version err = %v, want ErrVersionConflict", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM policies WHERE id = $1`, policyID).Scan(&rowCount); err != nil || rowCount != 2 {
		t.Fatalf("policy rows after replay = %d err=%v, want 2", rowCount, err)
	}

	// The proposal created against version 1 is now stale: approval refuses it.
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, prop.ConfirmationID, now); err != nil {
		t.Fatalf("approve confirmation: %v", err)
	}
	tokenPlain := fmt.Sprintf("hut_owner_stale_%d", suffix)
	tokenHash := sha256.Sum256([]byte(tokenPlain))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, tokenHash[:], prop.ConfirmationID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert human token: %v", err)
	}
	if _, err := svc.Approve(ctx, prop.ProposalID, agentID, tokenPlain); !errors.Is(err, policy.ErrProposalStale) {
		t.Fatalf("stale proposal approval err = %v, want ErrProposalStale", err)
	}

	// Settings listing returns the agent with the new limits and cap-rule spend.
	agents, err := store.ListAccountAgents(ctx, userID, now)
	if err != nil {
		t.Fatalf("ListAccountAgents: %v", err)
	}
	if len(agents) != 2 {
		t.Fatalf("agents = %+v, want 2", agents)
	}
	found := false
	for _, a := range agents {
		if a.ID == agentID {
			found = true
			if !a.HasPolicy || a.Policy.Version != 2 || a.Policy.Caps.SpendPerMonthMax != "5000.00" ||
				a.DisplayName != "Owner limits agent" || a.MonthlySpent == "" || a.Currency != "CNY" {
				t.Fatalf("listed agent = %+v", a)
			}
		}
	}
	if !found {
		t.Fatalf("agent %s missing from listing: %+v", agentID, agents)
	}
}
