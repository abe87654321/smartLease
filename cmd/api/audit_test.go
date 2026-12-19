package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/audit"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/redact"
)

type fakeAuditStore struct {
	mu    sync.Mutex
	calls []audit.ListParams
	rows  []audit.Entry
	err   error
}

func (f *fakeAuditStore) ListAuditEntries(_ context.Context, p audit.ListParams) ([]audit.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, p)
	if f.err != nil {
		return nil, f.err
	}
	return append([]audit.Entry(nil), f.rows...), nil
}

func (f *fakeAuditStore) snapshot() []audit.ListParams {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.ListParams(nil), f.calls...)
}

type auditAPIEnv struct {
	handler http.Handler
	store   *fakeAuditStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newAuditAPIEnv(t *testing.T, store *fakeAuditStore) *auditAPIEnv {
	t.Helper()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authStore := newFakeAuthStore()
	const token = "qla_audit_api_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	authStore.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_events", WalletID: "w_events",
		Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	var auditSvc auditService
	if store != nil {
		svc, err := audit.NewService(store, audit.Config{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		auditSvc = svc
	}
	h, err := newHandler(authStore, stubApprovalStore{}, stubPolicyStore{}, authStore, authStore, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		audit:         auditSvc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &auditAPIEnv{handler: h, store: store, priv: priv, token: token, agent: "ag_events", now: now}
}

func (e *auditAPIEnv) do(t *testing.T, method, pathWithQuery string, signed bool) (int, http.Header, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, pathWithQuery, nil)
	if signed {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, pathWithQuery, nil, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req.Header.Set("Authorization", "Bearer "+e.token)
		req.Header.Set("X-QL-Agent-Sig", sig)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func TestListAuditEndpointScopesToPrincipalWallet(t *testing.T) {
	seq := int64(42)
	created := time.Date(2026, 12, 19, 10, 30, 0, 0, time.UTC)
	store := &fakeAuditStore{rows: []audit.Entry{
		{
			ID: 11, AgentID: "ag_events", Action: "lease.signed",
			ParamsDigest: []byte{0xde, 0xad, 0xbe, 0xef}, Result: "signed",
			LedgerSeq: &seq, CreatedAt: created,
		},
		{ID: 12, Action: "lease.created", Result: "draft", CreatedAt: created.Add(time.Minute)},
		{ID: 13, Action: "lease.ready", Result: "active", CreatedAt: created.Add(2 * time.Minute)},
	}}
	env := newAuditAPIEnv(t, store)
	code, headers, body := env.do(t, http.MethodGet,
		"/v1/audit?since=24h&agent=ag_events&after=5&limit=2&wallet_id=w_other", true)
	if code != http.StatusOK {
		t.Fatalf("status = %d body=%s", code, body)
	}
	if got := headers.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	var resp struct {
		SpecVersion string `json:"spec_version"`
		Entries     []struct {
			SpecVersion  string    `json:"spec_version"`
			ID           int64     `json:"id"`
			AgentID      string    `json:"agent_id"`
			Action       string    `json:"action"`
			ParamsDigest string    `json:"params_digest"`
			Result       string    `json:"result"`
			LedgerSeq    *int64    `json:"ledger_seq"`
			CreatedAt    time.Time `json:"created_at"`
		} `json:"entries"`
		NextCursor int64 `json:"next_cursor"`
		HasMore    bool  `json:"has_more"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || len(resp.Entries) != 2 || resp.NextCursor != 12 || !resp.HasMore {
		t.Fatalf("response envelope = %+v", resp)
	}
	e0 := resp.Entries[0]
	if e0.SpecVersion != "1.1" || e0.ID != 11 || e0.AgentID != "ag_events" || e0.Action != "lease.signed" ||
		e0.ParamsDigest != "deadbeef" || e0.Result != "signed" || e0.LedgerSeq == nil || *e0.LedgerSeq != 42 ||
		!e0.CreatedAt.Equal(created) {
		t.Fatalf("entry[0] = %+v", e0)
	}
	if resp.Entries[1].ID != 12 || resp.Entries[1].AgentID != "" || resp.Entries[1].LedgerSeq != nil {
		t.Fatalf("entry[1] = %+v", resp.Entries[1])
	}
	if bytes.Contains(body, []byte("w_other")) {
		t.Fatalf("response leaked query wallet: %s", body)
	}
	calls := store.snapshot()
	if len(calls) != 1 {
		t.Fatalf("store calls = %+v", calls)
	}
	c := calls[0]
	if c.WalletID != "w_events" || c.AgentID != "ag_events" || c.AfterID != 5 || c.FetchLimit != 3 ||
		!c.Since.Equal(env.now.Add(-24*time.Hour)) {
		t.Fatalf("store params = %+v", c)
	}
}

func TestListAuditEndpointDefaultsAndValidation(t *testing.T) {
	store := &fakeAuditStore{}
	env := newAuditAPIEnv(t, store)
	code, _, body := env.do(t, http.MethodGet, "/v1/audit", true)
	if code != http.StatusOK {
		t.Fatalf("default status = %d body=%s", code, body)
	}
	if !bytes.Contains(body, []byte(`"entries":[]`)) || !bytes.Contains(body, []byte(`"next_cursor":0`)) ||
		!bytes.Contains(body, []byte(`"has_more":false`)) {
		t.Fatalf("empty page body = %s", body)
	}
	calls := store.snapshot()
	if len(calls) != 1 || calls[0].WalletID != "w_events" || calls[0].AgentID != "" ||
		calls[0].AfterID != 0 || calls[0].FetchLimit != audit.DefaultLimit+1 ||
		!calls[0].Since.Equal(env.now.Add(-audit.DefaultSince)) {
		t.Fatalf("default store call = %+v", calls)
	}
	for _, path := range []string{
		"/v1/audit?since=bogus",
		"/v1/audit?agent=bad%2Fagent",
		"/v1/audit?after=-1",
		"/v1/audit?after=abc",
		"/v1/audit?limit=0",
		"/v1/audit?limit=101",
		"/v1/audit?limit=-3",
	} {
		code, _, body := env.do(t, http.MethodGet, path, true)
		if code != http.StatusBadRequest {
			t.Errorf("%s status = %d body=%s, want 400", path, code, body)
		}
	}
	if again := store.snapshot(); len(again) != 1 {
		t.Fatalf("invalid requests reached store: %+v", again)
	}
}

func TestListAuditEndpointRequiresSignatureAndHidesInternalErrors(t *testing.T) {
	store := &fakeAuditStore{}
	env := newAuditAPIEnv(t, store)
	code, _, body := env.do(t, http.MethodGet, "/v1/audit", false)
	if code != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d body=%s, want 401", code, body)
	}
	if got := decodeErrorCode(t, body); got != apierr.CodeUnauthenticated {
		t.Fatalf("unsigned error code = %q", got)
	}

	store.err = errors.New("database exploded with secret detail")
	code, _, body = env.do(t, http.MethodGet, "/v1/audit", true)
	if code != http.StatusInternalServerError {
		t.Fatalf("store error status = %d body=%s, want 500", code, body)
	}
	if got := decodeErrorCode(t, body); got != apierr.CodeInternal {
		t.Fatalf("store error code = %q", got)
	}
	if strings.Contains(string(body), "exploded") {
		t.Fatalf("internal error leaked detail: %s", body)
	}

	// No service configured behaves like an internal error, not a panic.
	noSvc := newAuditAPIEnv(t, nil)
	code, _, body = noSvc.do(t, http.MethodGet, "/v1/audit", true)
	if code != http.StatusInternalServerError {
		t.Fatalf("nil service status = %d body=%s, want 500", code, body)
	}
}
