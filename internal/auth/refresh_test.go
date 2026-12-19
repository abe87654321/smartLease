package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/policy"
)

type fakeRefreshRow struct {
	hash      []byte
	agentID   string
	familyID  string
	usedAt    *time.Time
	expiresAt time.Time
	scopes    []string
}

type fakeRefreshAgent struct {
	pubkey   []byte
	status   string
	walletID string
}

type fakeRefreshEvent struct {
	walletID string
	agentID  string
	typ      string
	reason   string
}

// refreshFakeStore implements only the refresh side of auth.Store; the
// embedded nil Store guards against accidental device-flow calls.
type refreshFakeStore struct {
	Store
	mu            sync.Mutex
	agents        map[string]*fakeRefreshAgent
	tokens        map[string]*fakeRefreshRow
	nonces        map[string]bool
	events        []fakeRefreshEvent
	policyBody    []byte
	policyVersion int
	rotateCalls   int
	lastRotate    RotateParams
}

func newRefreshFakeStore(t *testing.T, pol policy.Policy) *refreshFakeStore {
	t.Helper()
	body, _, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	return &refreshFakeStore{
		agents:        make(map[string]*fakeRefreshAgent),
		tokens:        make(map[string]*fakeRefreshRow),
		nonces:        make(map[string]bool),
		policyBody:    body,
		policyVersion: pol.Version,
	}
}

func (f *refreshFakeStore) GetRefreshTokenByHash(_ context.Context, hash []byte) (RefreshTokenRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.tokens[hex.EncodeToString(hash)]
	if !ok {
		return RefreshTokenRecord{}, ErrNotFound
	}
	agent := f.agents[row.agentID]
	if agent == nil {
		return RefreshTokenRecord{}, ErrNotFound
	}
	return RefreshTokenRecord{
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

func (f *refreshFakeStore) RotateRefreshToken(_ context.Context, params RotateParams) (Completion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.tokens[hex.EncodeToString(params.TokenHash)]
	if !ok {
		return Completion{}, ErrNotFound
	}
	agent := f.agents[row.agentID]
	if agent == nil {
		return Completion{}, ErrAgentRevoked
	}
	if row.usedAt != nil {
		wasActive := agent.status == "active"
		if wasActive {
			agent.status = "frozen"
		}
		revokedAt := params.Now
		for _, r := range f.tokens {
			if r.familyID == row.familyID && r.usedAt == nil {
				r.usedAt = &revokedAt
			}
		}
		if wasActive {
			f.events = append(f.events, fakeRefreshEvent{
				walletID: agent.walletID,
				agentID:  row.agentID,
				typ:      "agent.frozen",
				reason:   "REFRESH_REUSE",
			})
			return Completion{}, ErrRefreshReuse
		}
		if agent.status == "frozen" {
			return Completion{}, ErrAgentFrozen
		}
		return Completion{}, ErrAgentRevoked
	}
	switch agent.status {
	case "frozen":
		return Completion{}, ErrAgentFrozen
	case "revoked":
		return Completion{}, ErrAgentRevoked
	case "active":
	default:
		return Completion{}, ErrAgentRevoked
	}
	if !params.Now.Before(row.expiresAt) {
		return Completion{}, ErrTokenExpired
	}
	usedAt := params.Now
	row.usedAt = &usedAt
	f.tokens[hex.EncodeToString(params.RefreshTokenHash)] = &fakeRefreshRow{
		hash:      append([]byte(nil), params.RefreshTokenHash...),
		agentID:   row.agentID,
		familyID:  row.familyID,
		expiresAt: params.RefreshExpiresAt,
		scopes:    append([]string(nil), row.scopes...),
	}
	f.rotateCalls++
	f.lastRotate = params
	return Completion{
		AgentID:       row.agentID,
		Scopes:        append([]string(nil), row.scopes...),
		PolicyVersion: f.policyVersion,
		PolicyBody:    append([]byte(nil), f.policyBody...),
	}, nil
}

func (f *refreshFakeStore) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := agentKey + "\x00" + nonce
	if f.nonces[key] {
		return false, nil
	}
	f.nonces[key] = true
	return true, nil
}

type refreshFixture struct {
	store        *refreshFakeStore
	svc          *Service
	pub          ed25519.PublicKey
	priv         ed25519.PrivateKey
	now          time.Time
	agentID      string
	familyID     string
	initialToken string
	initialHash  []byte
}

const initialRefreshPlain = "qlr_initial_refresh_token_value_123456"

func newRefreshFixture(t *testing.T) *refreshFixture {
	t.Helper()
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	pol := testPolicy()
	pol.Agent = "ag_test"
	store := newRefreshFakeStore(t, pol)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store.agents["ag_test"] = &fakeRefreshAgent{pubkey: pub, status: "active", walletID: "w_test"}
	initialHash := sha256.Sum256([]byte(initialRefreshPlain))
	familyID := "rf_test_family"
	store.tokens[hex.EncodeToString(initialHash[:])] = &fakeRefreshRow{
		hash:      initialHash[:],
		agentID:   "ag_test",
		familyID:  familyID,
		expiresAt: now.Add(30 * 24 * time.Hour),
		scopes:    []string{"read", "lease"},
	}
	svc, err := NewService(store, Config{
		AppBaseURL: "https://app.ql.example",
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &refreshFixture{
		store: store, svc: svc, pub: pub, priv: priv, now: now,
		agentID: "ag_test", familyID: familyID, initialToken: initialRefreshPlain,
		initialHash: initialHash[:],
	}
}

func (f *refreshFixture) body(token string) []byte {
	return []byte(`{"refresh_token":"` + token + `"}`)
}

func (f *refreshFixture) signWithNonce(priv ed25519.PrivateKey, body []byte, ts int64) string {
	nonceBytes := make([]byte, 16)
	_, _ = rand.Read(nonceBytes)
	return SignRequest(priv, f.agentID, "app.ql.example", http.MethodPost, "/v1/oauth/refresh", body, "", ts, base64.RawURLEncoding.EncodeToString(nonceBytes))
}

func TestRefreshTokenRotatesPair(t *testing.T) {
	f := newRefreshFixture(t)
	body := f.body(f.initialToken)
	// A signature captured for another host is rejected before rotation.
	wrongNonce := make([]byte, 16)
	_, _ = rand.Read(wrongNonce)
	wrongHost := SignRequest(f.priv, f.agentID, "evil.example", http.MethodPost, "/v1/oauth/refresh", body, "", f.now.Unix(), base64.RawURLEncoding.EncodeToString(wrongNonce))
	if _, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, wrongHost); err == nil {
		t.Fatal("wrong-host refresh signature accepted")
	} else {
		wantCode(t, err, apierr.CodeInvalidSignature, http.StatusUnauthorized)
	}
	if f.store.rotateCalls != 0 {
		t.Fatal("wrong-host refresh signature rotated a token")
	}
	header := f.signWithNonce(f.priv, body, f.now.Unix())

	grant, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, header)
	if err != nil {
		t.Fatalf("RefreshToken: %v", err)
	}
	if !strings.HasPrefix(grant.AccessToken, "qla_") || !strings.HasPrefix(grant.RefreshToken, "qlr_") {
		t.Fatalf("token prefixes: access=%q refresh=%q", grant.AccessToken, grant.RefreshToken)
	}
	if grant.RefreshToken == f.initialToken || grant.AccessToken == grant.RefreshToken {
		t.Fatal("rotation returned the old refresh token or reused plaintext")
	}
	if grant.AgentID != "ag_test" || grant.ExpiresIn != 3600 || grant.PolicyVersion != 1 {
		t.Errorf("grant metadata = %+v", grant)
	}
	if len(grant.Scopes) != 2 || grant.Scopes[0] != "read" || grant.Scopes[1] != "lease" {
		t.Errorf("grant scopes = %v", grant.Scopes)
	}
	if grant.Policy.Currency != "CNY" || grant.Policy.Caps.SpendPerLeaseMax != "200.00" {
		t.Errorf("grant policy = %+v", grant.Policy)
	}

	old := f.store.tokens[hex.EncodeToString(f.initialHash)]
	if old.usedAt == nil || !old.usedAt.Equal(f.now) {
		t.Errorf("old refresh token used_at = %v, want %v", old.usedAt, f.now)
	}
	newHash := sha256.Sum256([]byte(grant.RefreshToken))
	newRow, ok := f.store.tokens[hex.EncodeToString(newHash[:])]
	if !ok {
		t.Fatal("rotated refresh token not persisted by hash")
	}
	if newRow.familyID != f.familyID || newRow.usedAt != nil {
		t.Errorf("rotated row family=%q used_at=%v", newRow.familyID, newRow.usedAt)
	}
	if !newRow.expiresAt.Equal(f.now.Add(90 * 24 * time.Hour)) {
		t.Errorf("rotated refresh expiry = %v", newRow.expiresAt)
	}
	if len(newRow.scopes) != 2 || newRow.scopes[1] != "lease" {
		t.Errorf("rotated scopes = %v", newRow.scopes)
	}
	if f.store.rotateCalls != 1 {
		t.Fatalf("rotate calls = %d", f.store.rotateCalls)
	}
	wantAccess := sha256.Sum256([]byte(grant.AccessToken))
	got := f.store.lastRotate
	if hex.EncodeToString(got.AccessTokenHash) != hex.EncodeToString(wantAccess[:]) {
		t.Error("access token hash mismatch")
	}
	if hex.EncodeToString(got.RefreshTokenHash) != hex.EncodeToString(newHash[:]) {
		t.Error("refresh token hash mismatch")
	}
	if !got.AccessExpiresAt.Equal(f.now.Add(time.Hour)) || !got.RefreshExpiresAt.Equal(f.now.Add(90*24*time.Hour)) {
		t.Errorf("rotate expiries = %v / %v", got.AccessExpiresAt, got.RefreshExpiresAt)
	}
}

func TestRefreshTokenValidationAndErrors(t *testing.T) {
	t.Run("blank token is 400", func(t *testing.T) {
		f := newRefreshFixture(t)
		body := f.body("   ")
		_, err := f.svc.RefreshToken(context.Background(), "   ", body, f.signWithNonce(f.priv, body, f.now.Unix()))
		wantCode(t, err, apierr.CodeInternal, http.StatusBadRequest)
	})
	t.Run("unknown token is 401 UNAUTHENTICATED", func(t *testing.T) {
		f := newRefreshFixture(t)
		body := f.body("qlr_unknown")
		_, err := f.svc.RefreshToken(context.Background(), "qlr_unknown", body, f.signWithNonce(f.priv, body, f.now.Unix()))
		wantCode(t, err, apierr.CodeUnauthenticated, http.StatusUnauthorized)
	})
	t.Run("bad signature is 401 INVALID_SIGNATURE", func(t *testing.T) {
		f := newRefreshFixture(t)
		_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
		body := f.body(f.initialToken)
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, f.signWithNonce(otherPriv, body, f.now.Unix()))
		wantCode(t, err, apierr.CodeInvalidSignature, http.StatusUnauthorized)
	})
	t.Run("mismatched signature agent is 401 INVALID_SIGNATURE", func(t *testing.T) {
		f := newRefreshFixture(t)
		body := f.body(f.initialToken)
		nonceBytes := make([]byte, 16)
		_, _ = rand.Read(nonceBytes)
		header := SignRequest(f.priv, "ag_other", "app.ql.example", http.MethodPost, "/v1/oauth/refresh", body, "", f.now.Unix(), base64.RawURLEncoding.EncodeToString(nonceBytes))
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, header)
		wantCode(t, err, apierr.CodeInvalidSignature, http.StatusUnauthorized)
	})
	t.Run("skew over 300s is 401 CLOCK_SKEW", func(t *testing.T) {
		f := newRefreshFixture(t)
		body := f.body(f.initialToken)
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, f.signWithNonce(f.priv, body, f.now.Add(-301*time.Second).Unix()))
		wantCode(t, err, apierr.CodeClockSkew, http.StatusUnauthorized)
	})
	t.Run("expired token is 401 TOKEN_EXPIRED", func(t *testing.T) {
		f := newRefreshFixture(t)
		f.store.tokens[hex.EncodeToString(f.initialHash)].expiresAt = f.now
		body := f.body(f.initialToken)
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, f.signWithNonce(f.priv, body, f.now.Unix()))
		wantCode(t, err, apierr.CodeTokenExpired, http.StatusUnauthorized)
	})
	t.Run("frozen agent is 403 AGENT_FROZEN", func(t *testing.T) {
		f := newRefreshFixture(t)
		f.store.agents["ag_test"].status = "frozen"
		body := f.body(f.initialToken)
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, f.signWithNonce(f.priv, body, f.now.Unix()))
		wantCode(t, err, apierr.CodeAgentFrozen, http.StatusForbidden)
	})
	t.Run("revoked agent is 401 AGENT_REVOKED", func(t *testing.T) {
		f := newRefreshFixture(t)
		f.store.agents["ag_test"].status = "revoked"
		body := f.body(f.initialToken)
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, f.signWithNonce(f.priv, body, f.now.Unix()))
		wantCode(t, err, apierr.CodeAgentRevoked, http.StatusUnauthorized)
	})
	t.Run("replayed signed request is 401 REPLAYED_REQUEST and does not freeze", func(t *testing.T) {
		f := newRefreshFixture(t)
		body := f.body(f.initialToken)
		header := f.signWithNonce(f.priv, body, f.now.Unix())
		if _, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, header); err != nil {
			t.Fatalf("first refresh: %v", err)
		}
		_, err := f.svc.RefreshToken(context.Background(), f.initialToken, body, header)
		wantCode(t, err, apierr.CodeReplayedRequest, http.StatusUnauthorized)
		if f.store.agents["ag_test"].status != "active" {
			t.Errorf("replayed nonce froze agent: %s", f.store.agents["ag_test"].status)
		}
		if len(f.store.events) != 0 {
			t.Errorf("replayed nonce emitted events: %+v", f.store.events)
		}
	})
}

func TestRefreshTokenReuseWhileInactiveRevokesFamilyWithoutNewEvent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		code   apierr.Code
		http   int
	}{
		{"frozen", "frozen", apierr.CodeAgentFrozen, http.StatusForbidden},
		{"revoked", "revoked", apierr.CodeAgentRevoked, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRefreshFixture(t)
			ctx := context.Background()
			firstBody := f.body(f.initialToken)
			if _, err := f.svc.RefreshToken(ctx, f.initialToken, firstBody, f.signWithNonce(f.priv, firstBody, f.now.Unix())); err != nil {
				t.Fatalf("first refresh: %v", err)
			}
			// Another control (not REFRESH_REUSE) froze/revoked the agent.
			f.store.agents["ag_test"].status = tc.status

			reuseBody := f.body(f.initialToken)
			_, err := f.svc.RefreshToken(ctx, f.initialToken, reuseBody, f.signWithNonce(f.priv, reuseBody, f.now.Add(time.Minute).Unix()))
			wantCode(t, err, tc.code, tc.http)

			f.store.mu.Lock()
			for key, row := range f.store.tokens {
				if row.familyID == f.familyID && row.usedAt == nil {
					t.Errorf("family token %s was not revoked", key)
				}
			}
			f.store.mu.Unlock()
			if len(f.store.events) != 0 {
				t.Errorf("reuse while %s emitted duplicate/new event: %+v", tc.status, f.store.events)
			}
			if f.store.rotateCalls != 1 {
				t.Errorf("rotate calls = %d, want 1", f.store.rotateCalls)
			}
		})
	}
}

func TestRefreshTokenReuseFreezesAgent(t *testing.T) {
	f := newRefreshFixture(t)
	ctx := context.Background()

	firstBody := f.body(f.initialToken)
	first, err := f.svc.RefreshToken(ctx, f.initialToken, firstBody, f.signWithNonce(f.priv, firstBody, f.now.Unix()))
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if len(f.store.events) != 0 || f.store.agents["ag_test"].status != "active" {
		t.Fatal("normal rotation froze agent or emitted event")
	}

	// Present the old (already used) refresh token with a fresh nonce.
	reuseBody := f.body(f.initialToken)
	_, err = f.svc.RefreshToken(ctx, f.initialToken, reuseBody, f.signWithNonce(f.priv, reuseBody, f.now.Add(time.Minute).Unix()))
	wantCode(t, err, apierr.CodeAgentFrozen, http.StatusForbidden)

	if f.store.agents["ag_test"].status != "frozen" {
		t.Errorf("agent status = %q, want frozen", f.store.agents["ag_test"].status)
	}
	if len(f.store.events) != 1 {
		t.Fatalf("events = %+v, want 1 agent.frozen", f.store.events)
	}
	ev := f.store.events[0]
	if ev.typ != "agent.frozen" || ev.reason != "REFRESH_REUSE" || ev.agentID != "ag_test" || ev.walletID == "" {
		t.Errorf("event = %+v", ev)
	}
	f.store.mu.Lock()
	for key, row := range f.store.tokens {
		if row.familyID == f.familyID && row.usedAt == nil {
			t.Errorf("family token %s was not revoked", key)
		}
	}
	f.store.mu.Unlock()

	// The rotated token from the legitimate call must also be unusable.
	nextBody := f.body(first.RefreshToken)
	_, err = f.svc.RefreshToken(ctx, first.RefreshToken, nextBody, f.signWithNonce(f.priv, nextBody, f.now.Add(2*time.Minute).Unix()))
	wantCode(t, err, apierr.CodeAgentFrozen, http.StatusForbidden)
	if len(f.store.events) != 1 {
		t.Errorf("second attempt emitted duplicate events: %+v", f.store.events)
	}
}
