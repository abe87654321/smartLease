package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
)

type agentFakeStore struct {
	Store
	agents   []AgentSummary
	revoked  []string
	listErr  error
	revokeEr error
}

func (s *agentFakeStore) ListAgentsByWallet(_ context.Context, walletID string) ([]AgentSummary, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]AgentSummary, 0, len(s.agents))
	for _, ag := range s.agents {
		if ag.WalletID == walletID {
			out = append(out, ag)
		}
	}
	return out, nil
}

func (s *agentFakeStore) RevokeAgent(_ context.Context, walletID, agentID string, _ time.Time) error {
	if s.revokeEr != nil {
		return s.revokeEr
	}
	for _, ag := range s.agents {
		if ag.ID == agentID && ag.WalletID == walletID {
			s.revoked = append(s.revoked, agentID)
			return nil
		}
	}
	return ErrNotFound
}

func TestServiceListAndRevokeAgents(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	created := now.Add(-time.Hour)
	store := &agentFakeStore{agents: []AgentSummary{
		{ID: "ag_1", WalletID: "w_1", DisplayName: "one", KeyFP: "ed25519:11111111", Status: "active", Scopes: []string{"read"}, CreatedAt: created},
		{ID: "ag_2", WalletID: "w_1", DisplayName: "two", KeyFP: "ed25519:22222222", Status: "active", Scopes: []string{"read", "lease"}, CreatedAt: created},
		{ID: "ag_other", WalletID: "w_2", DisplayName: "other", KeyFP: "ed25519:33333333", Status: "active", CreatedAt: created},
	}}
	svc, err := NewService(store, Config{AppBaseURL: "https://app.ql.example", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	agents, err := svc.ListAgents(ctx, "w_1")
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents) != 2 || agents[0].ID != "ag_1" || agents[1].ID != "ag_2" {
		t.Fatalf("agents = %+v", agents)
	}
	if _, err := svc.ListAgents(ctx, "  "); err == nil {
		t.Fatal("blank wallet accepted")
	} else {
		wantCode(t, err, apierr.CodeUnauthenticated, 401)
	}

	if err := svc.RevokeAgent(ctx, "w_1", "ag_2"); err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	if len(store.revoked) != 1 || store.revoked[0] != "ag_2" {
		t.Errorf("revoked = %v", store.revoked)
	}
	if err := svc.RevokeAgent(ctx, "w_1", "ag_other"); err == nil {
		t.Fatal("revoked agent from another wallet")
	} else {
		wantCode(t, err, apierr.CodeInternal, 404)
	}
	if err := svc.RevokeAgent(ctx, "w_1", ""); err == nil {
		t.Fatal("blank agent id accepted")
	} else {
		wantCode(t, err, apierr.CodeInternal, 400)
	}
	if err := svc.RevokeAgent(ctx, "w_1", strings.Repeat("a", 129)); err == nil {
		t.Fatal("overlong agent id accepted")
	} else {
		wantCode(t, err, apierr.CodeInternal, 400)
	}

	store.revoked = nil
	store.listErr = errors.New("db down")
	if _, err := svc.ListAgents(ctx, "w_1"); err == nil {
		t.Fatal("store list error swallowed")
	} else {
		wantCode(t, err, apierr.CodeInternal, 500)
	}
	store.revokeEr = errors.New("db down")
	if err := svc.RevokeAgent(ctx, "w_1", "ag_1"); err == nil {
		t.Fatal("store revoke error swallowed")
	} else {
		wantCode(t, err, apierr.CodeInternal, 500)
	}
}
