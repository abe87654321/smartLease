package prober

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadConfigRequiresThreeIdentitiesAndLoadsKeys(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "seed.txt")
	const seedText = "0123456789abcdef0123456789abcdef\n"
	if err := os.WriteFile(seed, []byte(seedText), 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(key, []byte("qlk_cn-gd_TEST_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeCfg := func(n int) string {
		ids := make([]map[string]any, 0, n)
		for i := 0; i < n; i++ {
			ids = append(ids, map[string]any{
				"name": "p" + string(rune('a'+i)), "butler_config_dir": dir,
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
		p := filepath.Join(dir, "config.json")
		if err := os.WriteFile(p, doc, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadConfig(writeCfg(2)); err == nil {
		t.Fatal("LoadConfig accepted fewer than three identities")
	}
	cfg, err := LoadConfig(writeCfg(3))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Region != "cn-gd" || cfg.APIURL != "http://127.0.0.1:8080" ||
		string(cfg.PromptSeed) != strings.TrimSpace(seedText) || len(cfg.Identities) != 3 ||
		cfg.Identities[0].PoolKeys["rc-12"] != "qlk_cn-gd_TEST_KEY" {
		t.Fatalf("loaded config = %+v", cfg)
	}
}

type fakeSessions struct {
	mu       sync.Mutex
	opens    int
	invalids int
}

func (f *fakeSessions) Open(context.Context, Identity, Target, time.Time) (string, string, error) {
	f.mu.Lock()
	f.opens++
	f.mu.Unlock()
	return "http://127.0.0.1:1", "qls_cn-gd_fake", nil
}
func (f *fakeSessions) Invalidate(Identity, Target) {
	f.mu.Lock()
	f.invalids++
	f.mu.Unlock()
}

func TestRunRoundAllFailedRuleAndLogsNoSecrets(t *testing.T) {
	ctx := context.Background()
	// Point at a closed loopback port so every check is a connect_error.
	cfg := Config{
		Region: "cn-gd", APIURL: "http://127.0.0.1:1", PromptSeed: []byte("seed"),
		Identities: []Identity{
			{Name: "p1", PoolKeys: map[string]string{"rc-12": "qlk_SECRET_POOL_KEY"}},
			{Name: "p2", PoolKeys: map[string]string{"rc-12": "qlk_SECRET_POOL_KEY"}},
			{Name: "p3", PoolKeys: map[string]string{"rc-12": "qlk_SECRET_POOL_KEY"}},
		},
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	runner := &RoundRunner{
		Config: cfg, Writer: &captureWriter{}, Sessions: &fakeSessions{},
		CheckClient: NewCheckClient(nil, time.Now), Now: time.Now, Logger: logger,
		Jitter: func() time.Duration { return 0 },
	}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	targets := []Target{
		{DeploymentID: "pd_a", NodeID: "nd_a", OfferID: "of_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "m", OwnerID: "u_1"},
		{DeploymentID: "pd_b", NodeID: "nd_b", OfferID: "of_b", RegionID: "cn-gd", RecipeID: "rc-12", Model: "m", OwnerID: "u_2"},
		{DeploymentID: "pd_c", NodeID: "nd_c", OfferID: "of_c", RegionID: "cn-gd", RecipeID: "rc-12", Model: "m", OwnerID: ""},
	}
	samples, err := runner.RunRound(ctx, now, "chat", targets)
	if err != nil {
		t.Fatalf("RunRound: %v", err)
	}
	if len(samples) != 3 {
		t.Fatalf("samples = %d, want 3", len(samples))
	}
	for _, s := range samples {
		if s.Outcome != OutcomePlatformError {
			t.Fatalf("all-failed outcomes = %+v, want platform_error", samples)
		}
		if s.Prober == "" || len(s.Prober) < 2 {
			t.Fatalf("prober field empty: %+v", s)
		}
	}
	prompt, err := BuildPrompt(cfg.PromptSeed, AlignedRound(now, 5*time.Minute).Unix(), "chat")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "qlk_") || strings.Contains(logs.String(), string(cfg.PromptSeed)) ||
		strings.Contains(logs.String(), prompt[:20]) {
		t.Fatalf("prober logs leaked key/prompt: %s", logs.String())
	}
}

type captureWriter struct {
	mu      sync.Mutex
	samples []Sample
}

func (w *captureWriter) InsertPerfSample(_ context.Context, s Sample) error {
	w.mu.Lock()
	w.samples = append(w.samples, s)
	w.mu.Unlock()
	return nil
}
