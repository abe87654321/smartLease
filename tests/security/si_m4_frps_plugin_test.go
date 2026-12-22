package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ql/compute-lease/internal/frpsauth"
)

type siM4Directory struct {
	hash   []byte
	active bool
	scopes []frpsauth.Scope
}

func (d *siM4Directory) VerifyTunnelCredential(_ context.Context, nodeID string, tokenHash []byte) (bool, error) {
	if !d.active || nodeID != "nd_si4" || len(tokenHash) != len(d.hash) {
		return false, nil
	}
	var diff byte
	for i := range tokenHash {
		diff |= tokenHash[i] ^ d.hash[i]
	}
	return diff == 0, nil
}

func (d *siM4Directory) ListTunnelScopes(_ context.Context, nodeID string) ([]frpsauth.Scope, error) {
	if nodeID != "nd_si4" {
		return nil, nil
	}
	return d.scopes, nil
}

func siM4Call(t *testing.T, p *frpsauth.Plugin, op string, content any) map[string]any {
	t.Helper()
	body, err := json.Marshal(map[string]any{"version": "0.1.0", "op": op, "content": content})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/handler?version=0.1.0&op="+op, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s status=%d body=%s", op, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSec_M4_FrpsPluginRejectsUnauthorizedDomainsAndRevokedCredentials pins
// the audit-M4 frps gateway: per-node tokens hash-match active credentials,
// NewProxy authorizes only assigned domains, Ping re-validates so revoked
// credentials drop live sessions, and token values are never logged.
func TestSec_M4_FrpsPluginRejectsUnauthorizedDomainsAndRevokedCredentials(t *testing.T) {
	const token = "qft_SI4_NODE_TOKEN_0123456789"
	sum := sha256.Sum256([]byte(token))
	dir := &siM4Directory{hash: sum[:], active: true, scopes: []frpsauth.Scope{{ID: "ls_si4", RegionID: "cn-gd"}}}
	var logs bytes.Buffer
	p, err := frpsauth.NewPlugin(frpsauth.Config{
		EndpointDomain: "ep.ql.example", Directory: dir,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	metas := map[string]string{frpsauth.MetadataNodeIDKey: "nd_si4", frpsauth.MetadataNodeTokenKey: token}
	if out := siM4Call(t, p, "Login", map[string]any{"metas": metas, "timestamp": int64(1700000000)}); out["reject"] == true {
		t.Fatalf("valid Login rejected: %v", out)
	}
	proxy := func(domains []string) map[string]any {
		return map[string]any{
			"user":           map[string]any{"metas": metas, "run_id": "run-1"},
			"proxy_name":     "ql-ls-si4",
			"proxy_type":     "https",
			"custom_domains": domains,
		}
	}
	if out := siM4Call(t, p, "NewProxy", proxy([]string{"ls-si4.cn-gd.ep.ql.example"})); out["reject"] == true {
		t.Fatalf("assigned domain rejected: %v", out)
	}
	for _, domains := range [][]string{
		{"ls-other.cn-gd.ep.ql.example"},
		{"ls-si4.cn-gd.ep.ql.example", "ls-other.cn-gd.ep.ql.example"},
	} {
		if out := siM4Call(t, p, "NewProxy", proxy(domains)); out["reject"] != true {
			t.Fatalf("unauthorized domains %v accepted: %v", domains, out)
		}
	}
	ping := map[string]any{"user": map[string]any{"metas": metas}}
	if out := siM4Call(t, p, "Ping", ping); out["reject"] == true {
		t.Fatalf("valid Ping rejected: %v", out)
	}
	dir.active = false
	if out := siM4Call(t, p, "Ping", ping); out["reject"] != true {
		t.Fatalf("revoked credential Ping accepted: %v", out)
	}
	if out := siM4Call(t, p, "Login", map[string]any{"metas": metas}); out["reject"] != true {
		t.Fatalf("revoked credential Login accepted: %v", out)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatalf("frps plugin log leaked token: %s", logs.String())
	}
}
