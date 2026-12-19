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
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/redact"
)

type fakeFreeCounts struct {
	counts map[string]int
	err    error
}

func (f fakeFreeCounts) FreeCounts(context.Context) (map[string]int, error) {
	return f.counts, f.err
}

func TestCatalogMachinesIncludesRegistryFreeCount(t *testing.T) {
	store := newFakeAuthStore()
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Logger:        redact.NewLogger(io.Discard, nil),
		nodeRegistry: fakeFreeCounts{counts: map[string]int{
			nodes.FreeCountKey("cn-gd", "dgx-spark-128g"): 3,
		}},
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	status, body := catalogGet(t, h, "/v1/catalog/machines?region=cn-gd")
	if status != http.StatusOK {
		t.Fatalf("GET machines status=%d body=%s", status, body)
	}
	var resp api.CatalogMachinesResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Machines) != 2 {
		t.Fatalf("machines = %+v", resp.Machines)
	}
	if resp.Machines[0].NodeClass != "dgx-spark-128g" || resp.Machines[0].FreeCount == nil || *resp.Machines[0].FreeCount != 3 {
		t.Fatalf("dgx machine free_count = %+v, want 3", resp.Machines[0])
	}
	if resp.Machines[1].NodeClass != "l40s-48g" || resp.Machines[1].FreeCount == nil || *resp.Machines[1].FreeCount != 0 {
		t.Fatalf("l40s machine free_count = %+v, want 0", resp.Machines[1])
	}

	// Registry failures are surfaced, not silently reported as zero capacity.
	badStore := newFakeAuthStore()
	bad, err := newHandler(badStore, stubApprovalStore{}, stubPolicyStore{}, badStore, badStore, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Logger:        redact.NewLogger(io.Discard, nil),
		nodeRegistry:  fakeFreeCounts{err: errors.New("db down")},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, body = catalogGet(t, bad, "/v1/catalog/machines")
	if status != http.StatusInternalServerError {
		t.Fatalf("GET machines with registry failure status=%d body=%s, want 500", status, body)
	}
}

func TestQuoteLeaseIncludesRegistryFreeCount(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_quote_free_count_token"
	hash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
		TokenHash: hash[:], AgentID: "ag_quote", WalletID: "w_quote",
		Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		nodeRegistry: fakeFreeCounts{counts: map[string]int{
			nodes.FreeCountKey("cn-gd", "dgx-spark-128g"): 2,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	sig := auth.SignRequest(priv, "ag_quote", "app.ql.example", http.MethodPost, "/v1/quotes/lease", raw, token, now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	req := httptest.NewRequest(http.MethodPost, "/v1/quotes/lease", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("quote lease status=%d body=%s", rec.Code, rec.Body.String())
	}
	var quote api.LeaseQuote
	if err := json.Unmarshal(rec.Body.Bytes(), &quote); err != nil {
		t.Fatal(err)
	}
	if quote.FreeCount == nil || *quote.FreeCount != 2 {
		t.Fatalf("lease quote free_count = %v, want 2", quote.FreeCount)
	}
}
