package frpsauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeDirectory struct {
	hash    []byte
	active  bool
	scopes  []Scope
	lookErr error
	listErr error
}

func (f *fakeDirectory) VerifyTunnelCredential(_ context.Context, nodeID string, tokenHash []byte) (bool, error) {
	if f.lookErr != nil {
		return false, f.lookErr
	}
	if !f.active || nodeID != "nd_test" || len(tokenHash) != len(f.hash) {
		return false, nil
	}
	for i := range tokenHash {
		if tokenHash[i] != f.hash[i] {
			return false, nil
		}
	}
	return true, nil
}

func (f *fakeDirectory) ListTunnelScopes(_ context.Context, nodeID string) ([]Scope, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if nodeID != "nd_test" {
		return nil, nil
	}
	return f.scopes, nil
}

func testPlugin(t *testing.T, dir Directory) (*Plugin, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p, err := NewPlugin(Config{
		EndpointDomain: "ep.ql.example",
		Directory:      dir,
		Logger:         logger,
	})
	if err != nil {
		t.Fatalf("NewPlugin: %v", err)
	}
	return p, &logs
}

func postPlugin(t *testing.T, p *Plugin, op string, content any) map[string]any {
	t.Helper()
	body, err := json.Marshal(map[string]any{"version": "0.1.0", "op": op, "content": content})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/handler?version=0.1.0&op="+op, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s status = %d body=%s, want 200", op, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s response: %v (%s)", op, err, rec.Body.String())
	}
	return out
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func TestPluginLoginValidatesPerNodeCredentialWithoutRewriting(t *testing.T) {
	const token = "qft_test_node_token_0123456789"
	dir := &fakeDirectory{hash: tokenHash(token), active: true, scopes: []Scope{{ID: "ls_abc", RegionID: "cn-gd"}}}
	p, logs := testPlugin(t, dir)
	out := postPlugin(t, p, "Login", map[string]any{
		"version":       "0.72.1",
		"user":          "",
		"metas":         map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: token},
		"timestamp":     int64(1700000000),
		"privilege_key": "untrusted-client-value",
	})
	if out["reject"] == true || out["unchange"] != true {
		t.Fatalf("Login response = %v, want allow unchange", out)
	}
	if _, ok := out["content"]; ok {
		t.Fatalf("Login returned rewritten content: %v", out)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatalf("plugin log leaked per-node token: %s", logs.String())
	}
}

func TestPluginLoginRejectsBadCredentialsWithoutOracle(t *testing.T) {
	const good = "qft_test_node_token_0123456789"
	cases := []struct {
		name   string
		dir    *fakeDirectory
		metas  map[string]string
		reason string
	}{
		{"missing token", &fakeDirectory{hash: tokenHash(good), active: true}, map[string]string{MetadataNodeIDKey: "nd_test"}, "authentication failed"},
		{"wrong token", &fakeDirectory{hash: tokenHash(good), active: true}, map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: "qft_wrong_token_0123456789"}, "authentication failed"},
		{"missing node id", &fakeDirectory{hash: tokenHash(good), active: true}, map[string]string{MetadataNodeTokenKey: good}, "authentication failed"},
		{"revoked/inactive", &fakeDirectory{hash: tokenHash(good), active: false}, map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: good}, "authentication failed"},
		{"missing prefix", &fakeDirectory{hash: tokenHash("not-prefixed-token-0123456789"), active: true}, map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: "not-prefixed-token-0123456789"}, "authentication failed"},
		{"directory error", &fakeDirectory{lookErr: errors.New("db down")}, map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: good}, "authentication failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, logs := testPlugin(t, tc.dir)
			out := postPlugin(t, p, "Login", map[string]any{
				"version": "0.72.1", "metas": tc.metas, "timestamp": int64(1700000000), "privilege_key": "x",
			})
			if out["reject"] != true || out["reject_reason"] != tc.reason {
				t.Fatalf("Login response = %v, want reject %q", out, tc.reason)
			}
			if _, ok := out["content"]; ok {
				t.Fatalf("rejected Login returned content: %v", out)
			}
			if strings.Contains(logs.String(), good) || strings.Contains(logs.String(), "not-prefixed") {
				t.Fatalf("plugin log leaked credential: %s", logs.String())
			}
		})
	}
}

func TestPluginNewProxyAuthorizesOnlyAssignedDomains(t *testing.T) {
	const token = "qft_test_node_token_0123456789"
	dir := &fakeDirectory{
		hash: tokenHash(token), active: true,
		scopes: []Scope{{ID: "ls_abc", RegionID: "cn-gd"}, {ID: "pd_pool", RegionID: "cn-gd"}},
	}
	p, _ := testPlugin(t, dir)
	newProxy := func(domains []string, subdomain, proxyType, metaToken string) map[string]any {
		return map[string]any{
			"user": map[string]any{
				"user":   "",
				"run_id": "run-1",
				"metas":  map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: metaToken},
			},
			"proxy_name":     "ql-ls-abc",
			"proxy_type":     proxyType,
			"custom_domains": domains,
			"subdomain":      subdomain,
		}
	}
	valid := []string{"ls-abc.cn-gd.ep.ql.example"}
	out := postPlugin(t, p, "NewProxy", newProxy(valid, "", "https", token))
	if out["reject"] == true || out["unchange"] != true {
		t.Fatalf("valid NewProxy = %v, want allow unchange", out)
	}
	poolOut := postPlugin(t, p, "NewProxy", newProxy([]string{"pd-pool.cn-gd.ep.ql.example"}, "", "https", token))
	if poolOut["reject"] == true {
		t.Fatalf("pool deployment domain rejected: %v", poolOut)
	}

	for name, content := range map[string]map[string]any{
		"wrong domain":    newProxy([]string{"ls-other.cn-gd.ep.ql.example"}, "", "https", token),
		"subdomain claim": newProxy(valid, "attacker", "https", token),
		"non-https type":  newProxy(valid, "", "http", token),
		"empty domains":   newProxy(nil, "", "https", token),
		"wrong token":     newProxy(valid, "", "https", "qft_wrong_token_0123456789"),
		"missing node id": newProxy(valid, "", "https", token),
	} {
		t.Run(name, func(t *testing.T) {
			if name == "missing node id" {
				u := content["user"].(map[string]any)
				u["metas"] = map[string]string{MetadataNodeTokenKey: token}
			}
			out := postPlugin(t, p, "NewProxy", content)
			if out["reject"] != true {
				t.Fatalf("NewProxy response = %v, want reject", out)
			}
		})
	}

	// A directory error fails closed with a generic rejection.
	dir.listErr = errors.New("db down")
	if out := postPlugin(t, p, "NewProxy", newProxy(valid, "", "https", token)); out["reject"] != true {
		t.Fatalf("directory error NewProxy = %v, want reject", out)
	}
}

func TestPluginPingRevalidatesRevokedCredential(t *testing.T) {
	const token = "qft_test_node_token_0123456789"
	dir := &fakeDirectory{hash: tokenHash(token), active: true}
	p, _ := testPlugin(t, dir)
	ping := map[string]any{
		"user": map[string]any{
			"user":   "",
			"run_id": "run-1",
			"metas":  map[string]string{MetadataNodeIDKey: "nd_test", MetadataNodeTokenKey: token},
		},
		"privilege_key": "x",
		"timestamp":     int64(1700000000),
	}
	if out := postPlugin(t, p, "Ping", ping); out["reject"] == true || out["unchange"] != true {
		t.Fatalf("valid Ping = %v, want allow unchange", out)
	}
	dir.active = false
	if out := postPlugin(t, p, "Ping", ping); out["reject"] != true {
		t.Fatalf("revoked Ping = %v, want reject", out)
	}
	delete(ping["user"].(map[string]any), "metas")
	if out := postPlugin(t, p, "Ping", ping); out["reject"] != true {
		t.Fatalf("missing-metas Ping = %v, want reject", out)
	}
}

func TestPluginConfigValidationAndUnknownOp(t *testing.T) {
	dir := &fakeDirectory{}
	for _, cfg := range []Config{
		{EndpointDomain: "ep.ql.example", Directory: nil},
		{EndpointDomain: "bad domain", Directory: dir},
	} {
		if _, err := NewPlugin(cfg); err == nil {
			t.Fatalf("NewPlugin accepted invalid config %+v", cfg)
		}
	}
	p, _ := testPlugin(t, dir)
	for _, op := range []string{"CloseProxy", "Unknown"} {
		if out := postPlugin(t, p, op, map[string]any{}); out["reject"] != true {
			t.Fatalf("%s response = %v, want reject", op, out)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/handler?op=Login", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["reject"] != true {
		t.Fatalf("GET /handler = %s, want reject", rec.Body.String())
	}
}
