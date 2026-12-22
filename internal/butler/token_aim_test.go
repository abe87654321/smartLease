package butler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestClientCreateTokenSessionAimedAndAPIErrors(t *testing.T) {
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	fake := newFakeTokenAPI(t, clock)
	defer fake.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const poolKey = "qlk_cn-gd_AIMED_POOL_KEY"
	fake.mu.Lock()
	fake.pub = pub
	fake.poolKeys[poolKey] = true
	fake.contract.Workload.Model = "DeepSeek-V4.1-Flash"
	fake.mu.Unlock()

	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_1", APIOrigin: fake.URL(), AgentName: "probe",
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     tokenTestToken,
		RefreshToken:    "qlr_test",
		AccessExpiresAt: now.Add(time.Hour),
		Scopes:          []string{"read", "lease"},
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(fake.URL(), store, nil, clock.Now, time.Sleep, 0, store.LockPath())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.CreateTokenSessionAimed(context.Background(), poolKey, "pd_target", 82800)
	if err != nil {
		t.Fatalf("CreateTokenSessionAimed: %v", err)
	}
	if resp.SessionId != "ts_0001" || resp.NodeUrl != "https://pd-01.cn-gd.ep.ql.example" ||
		resp.SessionKey != "qls_cn-gd_FAKE_SESSION_KEY_0001" || resp.SessionTtlSeconds != 3600 {
		t.Fatalf("aimed response = %+v", resp)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost || reqs[0].path != "/v1/token/sessions" {
		t.Fatalf("aimed requests = %+v", reqs)
	}
	var body map[string]any
	if err := json.Unmarshal(reqs[0].body, &body); err != nil {
		t.Fatal(err)
	}
	if body["pool_key"] != poolKey || body["deployment_id"] != "pd_target" || body["ttl_seconds"] != float64(82800) {
		t.Fatalf("aimed request body = %v", body)
	}
	if _, ok := body["strategy"]; ok {
		t.Fatalf("aimed request body unexpectedly set strategy: %v", body)
	}

	// APIErrorStatus / APIErrorCode expose the typed API error used by the
	// prober to classify NO_CAPACITY as draining.
	if _, err := client.CreateTokenSessionAimed(context.Background(), "qlk_unknown", "pd_target", 60); err == nil {
		t.Fatal("unknown pool key accepted")
	} else {
		status, ok := APIErrorStatus(err)
		code, codeOK := APIErrorCode(err)
		if !ok || status != http.StatusUnauthorized || !codeOK || code != "UNAUTHENTICATED" {
			t.Fatalf("APIErrorStatus/Code = %d/%v %q/%v err=%v", status, ok, code, codeOK, err)
		}
	}
	if status, ok := APIErrorStatus(errors.New("plain")); ok || status != 0 {
		t.Fatalf("APIErrorStatus(plain) = %d/%v, want 0/false", status, ok)
	}
	if code, ok := APIErrorCode(errors.New("plain")); ok || code != "" {
		t.Fatalf("APIErrorCode(plain) = %q/%v, want empty/false", code, ok)
	}
}
