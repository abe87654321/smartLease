package prober

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/butler"
)

func writeProberCreds(t *testing.T, dir, apiURL string, now time.Time) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := butler.NewFileStore(filepath.Join(dir, "credentials.json"))
	creds := butler.Credentials{
		AgentID:         "ag_1",
		APIOrigin:       apiURL,
		AgentName:       "prober-test",
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     "qla_test_access",
		RefreshToken:    "qlr_test_refresh",
		AccessExpiresAt: now.Add(72 * time.Hour),
		Scopes:          []string{"read", "lease"},
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("agent:ag_1", string(raw)); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("current", "ag_1"); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfigRequires32BytePromptSeed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "seed.txt"), []byte("short-seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.txt"), []byte("qlk_cn-gd_TEST_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids := make([]map[string]any, 0, 3)
	for i := 0; i < 3; i++ {
		ids = append(ids, map[string]any{
			"name": fmt.Sprintf("p%d", i), "butler_config_dir": dir,
			"pool_key_files": map[string]string{"rc-12": "key.txt"},
		})
	}
	doc, err := json.Marshal(map[string]any{
		"region": "cn-gd", "api_url": "http://127.0.0.1:8080",
		"prompt_seed_file": "seed.txt", "identities": ids,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("LoadConfig short seed err = %v, want at-least-32-bytes error", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "seed.txt"), []byte(strings.Repeat("x", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil || len(cfg.PromptSeed) != 32 {
		t.Fatalf("LoadConfig 32-byte seed = %+v err=%v", cfg, err)
	}
}

func TestClassifySessionError(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		status int
		code   string
		want   string
	}{
		{404, "NO_CAPACITY", OutcomeDraining},
		{409, "NO_CAPACITY", OutcomeDraining},
		{503, "NO_CAPACITY", OutcomeDraining},
		{404, "NOT_FOUND", OutcomePlatformError},
		{400, "INTERNAL", OutcomePlatformError},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d_%s", tc.status, tc.code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"detail":"x"}}`, tc.code)
			}))
			defer srv.Close()
			dir := t.TempDir()
			writeProberCreds(t, dir, srv.URL, now)
			cache, err := NewSessionCache(srv.URL, []Identity{{
				Name: "p1", ButlerConfigDir: dir, PoolKeys: map[string]string{"rc-12": "qlk_cn-gd_TEST"},
			}}, func() time.Time { return now }, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = cache.Open(context.Background(), cacheIdentities(t, dir)[0], Target{
				DeploymentID: "pd_1", RecipeID: "rc-12",
			}, now)
			if err == nil {
				t.Fatal("expected API error from session open")
			}
			if got := classifySessionError(err); got != tc.want {
				t.Fatalf("classifySessionError(%v) = %q, want %q", err, got, tc.want)
			}
		})
	}
	if got := classifySessionError(nil); got != "" {
		t.Fatalf("classifySessionError(nil) = %q, want empty", got)
	}
}

func cacheIdentities(t *testing.T, dir string) []Identity {
	t.Helper()
	return []Identity{{
		Name: "p1", ButlerConfigDir: dir, PoolKeys: map[string]string{"rc-12": "qlk_cn-gd_TEST"},
	}}
}

func TestSessionCacheReusesInvalidatesAndExpires(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/token/sessions" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec_version": "1.1", "session_id": fmt.Sprintf("ts_%d", n),
			"contract_id": "ct_1", "node_url": "https://node.example",
			"session_key": fmt.Sprintf("qls_cn-gd_session_%d", n),
			"model":       "DeepSeek-V4.1-Flash", "strategy": "cheapest",
			"expires_at":          now.Add(23 * time.Hour).UTC().Format(time.RFC3339),
			"session_ttl_seconds": 82800,
		})
	}))
	defer srv.Close()

	dirA, dirB := t.TempDir(), t.TempDir()
	writeProberCreds(t, dirA, srv.URL, now)
	writeProberCreds(t, dirB, srv.URL, now)
	ids := []Identity{
		{Name: "p1", ButlerConfigDir: dirA, PoolKeys: map[string]string{"rc-12": "qlk_a"}},
		{Name: "p2", ButlerConfigDir: dirB, PoolKeys: map[string]string{"rc-12": "qlk_b"}},
	}
	cache, err := NewSessionCache(srv.URL, ids, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	target := Target{DeploymentID: "pd_1", RecipeID: "rc-12"}
	url1, key1, err := cache.Open(ctx, ids[0], target, now)
	if err != nil || url1 != "https://node.example" || key1 != "qls_cn-gd_session_1" {
		t.Fatalf("first open = %q %q err=%v", url1, key1, err)
	}
	// Same identity + deployment reuses the cached session without a request.
	url1b, key1b, err := cache.Open(ctx, ids[0], target, now)
	if err != nil || url1b != url1 || key1b != key1 {
		t.Fatalf("cached open = %q %q err=%v", url1b, key1b, err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("session calls after cache hit = %d, want 1", got)
	}
	// Another identity gets its own session.
	_, key2, err := cache.Open(ctx, ids[1], target, now)
	if err != nil || key2 != "qls_cn-gd_session_2" {
		t.Fatalf("second identity open = %q err=%v", key2, err)
	}
	// Invalidate forces a fresh session.
	cache.Invalidate(ids[0], target)
	_, key3, err := cache.Open(ctx, ids[0], target, now)
	if err != nil || key3 != "qls_cn-gd_session_3" {
		t.Fatalf("post-invalidate open = %q err=%v", key3, err)
	}
	// A session older than 23 hours is recreated.
	now = now.Add(24 * time.Hour)
	_, key4, err := cache.Open(ctx, ids[0], target, now)
	if err != nil || key4 != "qls_cn-gd_session_4" {
		t.Fatalf("expired session open = %q err=%v", key4, err)
	}
	// Missing recipe key and unknown client fail closed without a request.
	if _, _, err := cache.Open(ctx, Identity{Name: "p1", PoolKeys: map[string]string{}}, Target{
		DeploymentID: "pd_2", RecipeID: "rc-13",
	}, now); err == nil || !strings.Contains(err.Error(), "no pool key") {
		t.Fatalf("missing pool key err = %v", err)
	}
	if _, _, err := cache.Open(ctx, Identity{Name: "ghost"}, target, now); err == nil || !strings.Contains(err.Error(), "client not configured") {
		t.Fatalf("unknown identity err = %v", err)
	}
}
