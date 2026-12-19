package security

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
)

// si08Store is a minimal in-memory auth.Store for the refresh flow. The
// embedded nil Store satisfies the device-flow methods that are not used.
type si08Store struct {
	auth.Store
	agents    map[string]*si08Agent
	tokens    map[string]*si08TokenRow
	nonces    map[string]bool
	events    []si08Event
	policy    []byte
	version   int
	rotations int
}

type si08Agent struct {
	pubkey   []byte
	status   string
	walletID string
}

type si08TokenRow struct {
	hash      []byte
	agentID   string
	familyID  string
	usedAt    *time.Time
	expiresAt time.Time
	scopes    []string
}

type si08Event struct {
	walletID string
	agentID  string
	typ      string
	reason   string
}

func (s *si08Store) GetRefreshTokenByHash(_ context.Context, hash []byte) (auth.RefreshTokenRecord, error) {
	row, ok := s.tokens[hex.EncodeToString(hash)]
	if !ok {
		return auth.RefreshTokenRecord{}, auth.ErrNotFound
	}
	agent := s.agents[row.agentID]
	if agent == nil {
		return auth.RefreshTokenRecord{}, auth.ErrNotFound
	}
	return auth.RefreshTokenRecord{
		TokenHash:   append([]byte(nil), row.hash...),
		AgentID:     row.agentID,
		FamilyID:    row.familyID,
		UsedAt:      row.usedAt,
		ExpiresAt:   row.expiresAt,
		Scopes:      append([]string(nil), row.scopes...),
		AgentPubkey: append([]byte(nil), agent.pubkey...),
		AgentStatus: agent.status,
	}, nil
}

func (s *si08Store) RotateRefreshToken(_ context.Context, params auth.RotateParams) (auth.Completion, error) {
	row, ok := s.tokens[hex.EncodeToString(params.TokenHash)]
	if !ok {
		return auth.Completion{}, auth.ErrNotFound
	}
	agent := s.agents[row.agentID]
	if agent == nil {
		return auth.Completion{}, auth.ErrAgentRevoked
	}
	if row.usedAt != nil {
		wasActive := agent.status == "active"
		if wasActive {
			agent.status = "frozen"
		}
		revokedAt := params.Now
		for _, r := range s.tokens {
			if r.familyID == row.familyID && r.usedAt == nil {
				r.usedAt = &revokedAt
			}
		}
		if wasActive {
			s.events = append(s.events, si08Event{
				walletID: agent.walletID,
				agentID:  row.agentID,
				typ:      "agent.frozen",
				reason:   "REFRESH_REUSE",
			})
			return auth.Completion{}, auth.ErrRefreshReuse
		}
		if agent.status == "frozen" {
			return auth.Completion{}, auth.ErrAgentFrozen
		}
		return auth.Completion{}, auth.ErrAgentRevoked
	}
	switch agent.status {
	case "frozen":
		return auth.Completion{}, auth.ErrAgentFrozen
	case "revoked":
		return auth.Completion{}, auth.ErrAgentRevoked
	case "active":
	default:
		return auth.Completion{}, auth.ErrAgentRevoked
	}
	if !params.Now.Before(row.expiresAt) {
		return auth.Completion{}, auth.ErrTokenExpired
	}
	usedAt := params.Now
	row.usedAt = &usedAt
	s.tokens[hex.EncodeToString(params.RefreshTokenHash)] = &si08TokenRow{
		hash:      append([]byte(nil), params.RefreshTokenHash...),
		agentID:   row.agentID,
		familyID:  row.familyID,
		expiresAt: params.RefreshExpiresAt,
		scopes:    append([]string(nil), row.scopes...),
	}
	s.rotations++
	return auth.Completion{
		AgentID:       row.agentID,
		Scopes:        append([]string(nil), row.scopes...),
		PolicyVersion: s.version,
		PolicyBody:    append([]byte(nil), s.policy...),
	}, nil
}

func (s *si08Store) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	key := agentKey + "\x00" + nonce
	if s.nonces[key] {
		return false, nil
	}
	s.nonces[key] = true
	return true, nil
}

func si08Sign(priv ed25519.PrivateKey, body []byte, ts int64) string {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	return auth.SignRequest(priv, "ag_si08", "app.ql.example", http.MethodPost, "/v1/oauth/refresh", body, "", ts, base64.RawURLEncoding.EncodeToString(nonce))
}

// SI-8: reuse of an old refresh token freezes the agent, revokes the whole
// token family, and emits agent.frozen with reason REFRESH_REUSE. A stolen
// refresh token alone is also useless without the agent key signature.
func TestSec_SI08_RefreshReuseFreezesAgent(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	pol := policy.Policy{
		Agent: "ag_si08", Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	polBody, _, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const oldPlain = "qlr_si08_initial_refresh_token"
	oldHash := sha256.Sum256([]byte(oldPlain))
	store := &si08Store{
		agents: map[string]*si08Agent{"ag_si08": {pubkey: pub, status: "active", walletID: "w_si08"}},
		tokens: map[string]*si08TokenRow{
			hex.EncodeToString(oldHash[:]): {
				hash: oldHash[:], agentID: "ag_si08", familyID: "rf_si08",
				expiresAt: now.Add(24 * time.Hour), scopes: []string{"read", "lease"},
			},
		},
		nonces: map[string]bool{},
		policy: polBody, version: 1,
	}
	svc, err := auth.NewService(store, auth.Config{
		AppBaseURL: "https://app.ql.example",
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	body := []byte(`{"refresh_token":"` + oldPlain + `"}`)

	// Without the agent-key signature the stolen refresh token is rejected.
	_, err = svc.RefreshToken(ctx, oldPlain, body, "")
	var ae apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeInvalidSignature || ae.HTTP != http.StatusUnauthorized {
		t.Fatalf("unsigned refresh error = %v, want 401 INVALID_SIGNATURE", err)
	}
	if store.rotations != 0 || store.agents["ag_si08"].status != "active" {
		t.Fatal("unsigned refresh mutated token or agent state")
	}

	// Legitimate rotation succeeds and issues a new pair in the same family.
	grant, err := svc.RefreshToken(ctx, oldPlain, body, si08Sign(priv, body, now.Unix()))
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if store.rotations != 1 || grant.RefreshToken == oldPlain {
		t.Fatal("first refresh did not rotate the pair")
	}

	// Reuse of the old refresh token freezes the agent and revokes the family.
	reuseBody := []byte(`{"refresh_token":"` + oldPlain + `"}`)
	_, err = svc.RefreshToken(ctx, oldPlain, reuseBody, si08Sign(priv, reuseBody, now.Add(time.Minute).Unix()))
	var frozen apierr.Error
	if !errors.As(err, &frozen) || frozen.Code != apierr.CodeAgentFrozen || frozen.HTTP != http.StatusForbidden {
		t.Fatalf("reuse error = %v, want 403 AGENT_FROZEN", err)
	}
	if store.agents["ag_si08"].status != "frozen" {
		t.Errorf("agent status = %q, want frozen", store.agents["ag_si08"].status)
	}
	for key, row := range store.tokens {
		if row.familyID == "rf_si08" && row.usedAt == nil {
			t.Errorf("family token %s was not revoked", key)
		}
	}
	if len(store.events) != 1 {
		t.Fatalf("events = %+v, want one agent.frozen", store.events)
	}
	ev := store.events[0]
	if ev.typ != "agent.frozen" || ev.reason != "REFRESH_REUSE" || ev.walletID != "w_si08" || ev.agentID != "ag_si08" {
		t.Errorf("agent.frozen event = %+v", ev)
	}

	// Even the token minted by the legitimate rotation is now dead.
	nextBody := []byte(`{"refresh_token":"` + grant.RefreshToken + `"}`)
	_, err = svc.RefreshToken(ctx, grant.RefreshToken, nextBody, si08Sign(priv, nextBody, now.Add(2*time.Minute).Unix()))
	if !errors.As(err, &frozen) || frozen.Code != apierr.CodeAgentFrozen {
		t.Fatalf("rotated token after freeze error = %v, want 403 AGENT_FROZEN", err)
	}
	if store.rotations != 1 {
		t.Errorf("rotations = %d, want 1 (frozen agent must not rotate)", store.rotations)
	}
	if len(store.events) != 1 {
		t.Errorf("duplicate agent.frozen events: %+v", store.events)
	}
}
