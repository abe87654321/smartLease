package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeAPI struct {
	t               *testing.T
	clock           *fakeClock
	server          *httptest.Server
	mu              sync.Mutex
	pub             ed25519.PublicKey
	agentID         string
	access          string
	refresh         string
	agentName       string
	revoked         map[string]bool
	polls           int
	refreshes       int
	refreshAttempts int
	refreshDelay    time.Duration
	lastIdem        string
	listCalls       int
	omitCurrent     bool
}

func newFakeAPI(t *testing.T, clock *fakeClock) *fakeAPI {
	t.Helper()
	f := &fakeAPI{
		t: t, clock: clock, agentID: "ag_1", revoked: map[string]bool{},
		access: "qla_fake_access_1", refresh: "qlr_fake_refresh_1",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/oauth/device", f.handleDevice)
	mux.HandleFunc("POST /v1/oauth/token", f.handleToken)
	mux.HandleFunc("POST /v1/oauth/refresh", f.handleRefresh)
	mux.HandleFunc("GET /v1/auth/agents", f.handleListAgents)
	mux.HandleFunc("DELETE /v1/auth/agents/{id}", f.handleRevoke)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeAPI) Close()      { f.server.Close() }
func (f *fakeAPI) URL() string { return f.server.URL }

func writeTestJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) handleDevice(w http.ResponseWriter, r *http.Request) {
	var req api.DeviceAuthorizationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierr.Write(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	pub, err := base64.RawURLEncoding.DecodeString(req.AgentPubkey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		apierr.Write(w, apierr.New(apierr.CodeInternal, "bad pubkey"))
		return
	}
	f.mu.Lock()
	f.pub = ed25519.PublicKey(pub)
	f.agentName = req.AgentName
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, api.DeviceAuthorizationResponse{
		SpecVersion:     api.N11,
		DeviceCode:      "dev_code_1",
		UserCode:        "ABCD-2345",
		VerificationUri: "https://app.ql.example/link",
		Qr:              "data:image/png;base64,AAAA",
		Interval:        5,
		ExpiresIn:       600,
	})
}

func (f *fakeAPI) handleToken(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	pub := f.pub
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Host, http.MethodPost, "/v1/oauth/token", body, "", r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return
	}
	f.mu.Lock()
	f.polls++
	poll := f.polls
	var access, refresh string
	if poll == 1 {
		interval := 5
		resp := api.PendingResponse{SpecVersion: api.N11, Status: api.PendingResponseStatusPending, Interval: &interval}
		f.mu.Unlock()
		writeTestJSON(w, http.StatusAccepted, resp)
		return
	}
	access, refresh = f.access, f.refresh
	agentID := f.agentID
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, api.TokenResponse{
		SpecVersion:   api.N11,
		AgentId:       agentID,
		AccessToken:   access,
		RefreshToken:  refresh,
		TokenType:     api.Bearer,
		ExpiresIn:     3600,
		Scopes:        []string{"read", "lease"},
		PolicyVersion: 1,
		Caps: api.Caps{
			MaxConcurrentLeases:    2,
			SpendPerLeaseMax:       api.Money{Amount: "200.00", Currency: "CNY"},
			SpendPerMonthMax:       api.Money{Amount: "3000.00", Currency: "CNY"},
			UsagePerLeasePerDayMax: api.Money{Amount: "50.00", Currency: "CNY"},
		},
	})
}

func (f *fakeAPI) handleRefresh(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	pub, agentID := f.pub, f.agentID
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Host, http.MethodPost, "/v1/oauth/refresh", body, "", r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return
	}
	var req api.RefreshRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.Write(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	f.mu.Lock()
	f.refreshAttempts++
	delay := f.refreshDelay
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.RefreshToken != f.refresh {
		apierr.Write(w, apierr.New(apierr.CodeAgentFrozen, "refresh token reuse detected", "run `butler auth login` to re-bind this agent"))
		return
	}
	f.refreshes++
	f.access = "qla_fake_access_" + string(rune('1'+f.refreshes))
	f.refresh = "qlr_fake_refresh_" + string(rune('1'+f.refreshes))
	access, refresh := f.access, f.refresh
	writeTestJSON(w, http.StatusOK, api.TokenResponse{
		SpecVersion:   api.N11,
		AgentId:       agentID,
		AccessToken:   access,
		RefreshToken:  refresh,
		TokenType:     api.Bearer,
		ExpiresIn:     3600,
		Scopes:        []string{"read", "lease"},
		PolicyVersion: 2,
		Caps: api.Caps{
			MaxConcurrentLeases:    2,
			SpendPerLeaseMax:       api.Money{Amount: "200.00", Currency: "CNY"},
			SpendPerMonthMax:       api.Money{Amount: "3000.00", Currency: "CNY"},
			UsagePerLeasePerDayMax: api.Money{Amount: "50.00", Currency: "CNY"},
		},
	})
}

func (f *fakeAPI) verifyProtected(w http.ResponseWriter, r *http.Request, path string, body []byte) (string, bool) {
	authz := r.Header.Get("Authorization")
	token := strings.TrimPrefix(authz, "Bearer ")
	if !strings.HasPrefix(authz, "Bearer ") || token == "" {
		apierr.Write(w, apierr.New(apierr.CodeUnauthenticated, "missing token"))
		return "", false
	}
	f.mu.Lock()
	pub := f.pub
	current := f.access
	revoked := f.revoked[f.agentID]
	f.mu.Unlock()
	if revoked {
		apierr.Write(w, apierr.New(apierr.CodeAgentRevoked, "revoked"))
		return "", false
	}
	if token != current {
		apierr.Write(w, apierr.New(apierr.CodeTokenExpired, "expired"))
		return "", false
	}
	if _, err := auth.VerifyRequestSignature(pub, r.Host, r.Method, path, body, token, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return "", false
	}
	return token, true
}

func (f *fakeAPI) handleListAgents(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.verifyProtected(w, r, "/v1/auth/agents", nil); !ok {
		return
	}
	f.mu.Lock()
	f.listCalls++
	revoked := f.revoked["ag_1"]
	name := f.agentName
	omit := f.omitCurrent
	f.mu.Unlock()
	if name == "" {
		name = "butler test"
	}
	status := api.AgentSummaryStatusActive
	if revoked {
		status = api.AgentSummaryStatusRevoked
	}
	scopes := []string{"read", "lease"}
	agentScopes := []string{"read"}
	agents := []api.AgentSummary{}
	if !omit {
		agents = append(agents, api.AgentSummary{
			Id: f.agentID, WalletId: "w_1", DisplayName: name, KeyFp: "ed25519:11111111",
			Status: status, Scopes: &scopes, CreatedAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
		})
	}
	agents = append(agents, api.AgentSummary{
		Id: "ag_2", WalletId: "w_1", DisplayName: "second", KeyFp: "ed25519:22222222",
		Status: api.AgentSummaryStatusActive, Scopes: &agentScopes, CreatedAt: time.Date(2026, 12, 17, 10, 5, 0, 0, time.UTC),
	})
	writeTestJSON(w, http.StatusOK, api.AgentsResponse{SpecVersion: api.N11, Agents: agents})
}

func (f *fakeAPI) handleRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := f.verifyProtected(w, r, "/v1/auth/agents/"+id, nil); !ok {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if strings.TrimSpace(key) == "" {
		apierr.Write(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "missing key"))
		return
	}
	f.mu.Lock()
	f.lastIdem = key
	f.revoked[id] = true
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func newTestApp(t *testing.T, store SecretStore, clock *fakeClock, stdout, stderr io.Writer) *App {
	t.Helper()
	app := NewApp()
	app.Stdout = stdout
	app.Stderr = stderr
	app.Getenv = func(string) string { return "" }
	app.Now = clock.Now
	app.Sleep = func(time.Duration) {}
	app.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	app.Store = store
	app.PollInterval = time.Millisecond
	return app
}

func TestCLILoginWhoAmIRefreshAgentsRevoke(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	apiSrv := newFakeAPI(t, clock)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	app := newTestApp(t, store, clock, &out, &errOut)

	code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "login", "--name", "butler test"})
	if code != ExitOK {
		t.Fatalf("login exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("login output lines=%d output=%q", len(lines), out.String())
	}
	var prompt struct {
		SpecVersion     string `json:"spec_version"`
		Status          string `json:"status"`
		AgentName       string `json:"agent_name"`
		KeyFingerprint  string `json:"key_fingerprint"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		QR              string `json:"qr"`
		ExpiresIn       int    `json:"expires_in"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &prompt); err != nil {
		t.Fatalf("decode prompt: %v line=%s", err, lines[0])
	}
	if prompt.Status != "pending" || prompt.UserCode != "ABCD-2345" ||
		prompt.VerificationURI != "https://app.ql.example/link" || prompt.QR == "" ||
		prompt.AgentName != "butler test" || !strings.HasPrefix(prompt.KeyFingerprint, "ed25519:") {
		t.Fatalf("prompt = %+v", prompt)
	}
	var linked struct {
		Status        string    `json:"status"`
		AgentID       string    `json:"agent_id"`
		Scopes        []string  `json:"scopes"`
		Caps          *api.Caps `json:"caps"`
		PolicyVersion int       `json:"policy_version"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &linked); err != nil {
		t.Fatalf("decode linked: %v line=%s", err, lines[1])
	}
	if linked.Status != "linked" || linked.AgentID != "ag_1" || len(linked.Scopes) != 2 || linked.PolicyVersion != 1 ||
		linked.Caps == nil || linked.Caps.SpendPerLeaseMax.Amount != "200.00" {
		t.Fatalf("linked result = %+v", linked)
	}
	for _, secret := range []string{apiSrv.access, apiSrv.refresh, "private_key_seed", "dev_code_1"} {
		if strings.Contains(out.String()+errOut.String(), secret) {
			t.Errorf("login output leaked secret %q", secret)
		}
	}
	creds, err := loadCurrentCredentials(store)
	if err != nil {
		t.Fatalf("load creds: %v", err)
	}
	if creds.AgentID != "ag_1" || creds.AccessToken != "qla_fake_access_1" || creds.RefreshToken != "qlr_fake_refresh_1" ||
		!creds.AccessExpiresAt.Equal(clock.Now().Add(time.Hour)) {
		t.Fatalf("stored creds = %+v", creds)
	}
	priv, err := creds.privateKey()
	if err != nil {
		t.Fatal(err)
	}
	if auth.KeyFingerprint(priv.Public().(ed25519.PublicKey)) != prompt.KeyFingerprint {
		t.Error("stored key fingerprint mismatch")
	}

	// whoami against the signed API.
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
	if code != ExitOK {
		t.Fatalf("whoami exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var who WhoAmIResult
	if err := json.Unmarshal(out.Bytes(), &who); err != nil {
		t.Fatalf("decode whoami: %v body=%s", err, out.String())
	}
	if who.AgentID != "ag_1" || who.WalletID != "w_1" || who.DisplayName != "butler test" ||
		who.Status != "active" || who.PolicyVersion != 1 || len(who.Scopes) != 2 {
		t.Fatalf("whoami = %+v", who)
	}

	// Proactive refresh after the access token expires.
	clock.Advance(2 * time.Hour)
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
	if code != ExitOK {
		t.Fatalf("whoami after expiry exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	apiSrv.mu.Lock()
	refreshes := apiSrv.refreshes
	apiSrv.mu.Unlock()
	if refreshes != 1 {
		t.Fatalf("refreshes = %d, want 1", refreshes)
	}
	creds, err = loadCurrentCredentials(store)
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessToken != "qla_fake_access_2" || creds.RefreshToken != "qlr_fake_refresh_2" || creds.PolicyVersion != 2 {
		t.Fatalf("refreshed creds = %+v", creds)
	}

	// Reactive refresh on 401 TOKEN_EXPIRED also retries once.
	creds.AccessToken = "qla_stale_access"
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
	if code != ExitOK {
		t.Fatalf("whoami reactive refresh exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	apiSrv.mu.Lock()
	refreshes = apiSrv.refreshes
	apiSrv.mu.Unlock()
	if refreshes != 2 {
		t.Fatalf("refreshes after reactive = %d, want 2", refreshes)
	}

	// agents (json and md).
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "agents"})
	if code != ExitOK {
		t.Fatalf("agents exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var agents api.AgentsResponse
	if err := json.Unmarshal(out.Bytes(), &agents); err != nil {
		t.Fatalf("decode agents: %v", err)
	}
	if len(agents.Agents) != 2 || agents.Agents[0].Id != "ag_1" {
		t.Fatalf("agents = %+v", agents)
	}
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "--format", "md", "auth", "agents"})
	if code != ExitOK || !strings.Contains(out.String(), "| ag_1 |") || !strings.Contains(out.String(), "butler test") {
		t.Fatalf("agents md exit=%d out=%s", code, out.String())
	}

	// revoke ag_2 with an idempotency key scoped to ag_1 + UUIDv7.
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "revoke", "ag_2"})
	if code != ExitOK {
		t.Fatalf("revoke exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"status":"revoked"`) || !strings.Contains(out.String(), `"agent_id":"ag_2"`) {
		t.Fatalf("revoke output = %s", out.String())
	}
	apiSrv.mu.Lock()
	lastIdem := apiSrv.lastIdem
	apiSrv.mu.Unlock()
	prefix := "ag_1:"
	if !strings.HasPrefix(lastIdem, prefix) {
		t.Fatalf("idempotency key = %q, want prefix %q", lastIdem, prefix)
	}
	parsed, err := uuid.Parse(strings.TrimPrefix(lastIdem, prefix))
	if err != nil || parsed.Version() != 7 {
		t.Fatalf("idempotency key suffix %q is not UUIDv7: %v", lastIdem, err)
	}

	// Revoke self; next call returns the API 401 AGENT_REVOKED JSON and exit 4.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "revoke", "ag_1"})
	if code != ExitOK {
		t.Fatalf("self revoke exit=%d stdout=%s", code, out.String())
	}
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
	if code != ExitAPIError {
		t.Fatalf("whoami after revoke exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"AGENT_REVOKED"`) || !strings.Contains(out.String(), `"http":401`) {
		t.Fatalf("revoked error output = %s", out.String())
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Errorf("API error also written to stderr: %s", errOut.String())
	}

	// Network error exits 5.
	apiSrv.Close()
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "agents"})
	if code != ExitNetwork || !strings.Contains(errOut.String(), "network error") {
		t.Fatalf("network error exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
}

func TestCLIConcurrentRefreshSerializedByLock(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	apiSrv := newFakeAPI(t, clock)
	defer apiSrv.Close()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	loginApp := newTestApp(t, store, clock, &out, &errOut)
	if code := loginApp.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "login", "--name", "parallel"}); code != ExitOK {
		t.Fatalf("login exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	clock.Advance(2 * time.Hour)
	apiSrv.mu.Lock()
	apiSrv.refreshDelay = 80 * time.Millisecond
	apiSrv.mu.Unlock()

	type result struct {
		code   int
		stdout string
		stderr string
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		var o, e bytes.Buffer
		app := newTestApp(t, store, clock, &o, &e)
		go func() {
			c := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
			results <- result{code: c, stdout: o.String(), stderr: e.String()}
		}()
	}
	for i := 0; i < 2; i++ {
		r := <-results
		if r.code != ExitOK {
			t.Fatalf("concurrent whoami exit=%d stdout=%s stderr=%s", r.code, r.stdout, r.stderr)
		}
		if strings.Contains(r.stdout, "AGENT_FROZEN") {
			t.Fatalf("concurrent refresh froze agent: %s", r.stdout)
		}
	}
	apiSrv.mu.Lock()
	refreshes, attempts := apiSrv.refreshes, apiSrv.refreshAttempts
	apiSrv.mu.Unlock()
	if refreshes != 1 || attempts != 1 {
		t.Fatalf("refreshes=%d attempts=%d, want 1/1 (single-flight refresh)", refreshes, attempts)
	}
	creds, err := loadCurrentCredentials(store)
	if err != nil {
		t.Fatal(err)
	}
	if creds.AccessToken != "qla_fake_access_2" || creds.RefreshToken != "qlr_fake_refresh_2" {
		t.Fatalf("stored creds after concurrent refresh = %+v", creds)
	}
}

func TestCLIRefreshFailureGuidesRebind(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	apiSrv := newFakeAPI(t, clock)
	defer apiSrv.Close()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	app := newTestApp(t, store, clock, &out, &errOut)
	if code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "login", "--name", "rebind"}); code != ExitOK {
		t.Fatalf("login exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	creds, err := loadCurrentCredentials(store)
	if err != nil {
		t.Fatal(err)
	}
	creds.RefreshToken = "qlr_wrong_token"
	creds.AccessExpiresAt = clock.Now().Add(-time.Minute)
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
	if code != ExitAPIError {
		t.Fatalf("refresh failure exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"AGENT_FROZEN"`) || !strings.Contains(out.String(), "butler auth login") {
		t.Fatalf("refresh failure missing rebind guidance: %s", out.String())
	}
	apiSrv.mu.Lock()
	attempts := apiSrv.refreshAttempts
	apiSrv.mu.Unlock()
	if attempts != 1 {
		t.Fatalf("refresh attempts = %d, want exactly 1 (never retry old refresh token)", attempts)
	}
}

func TestCLIMDOutputsEscapedAndFormatted(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	apiSrv := newFakeAPI(t, clock)
	defer apiSrv.Close()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	app := newTestApp(t, store, clock, &out, &errOut)
	if code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "login", "--name", "md agent"}); code != ExitOK {
		t.Fatalf("login exit=%d", code)
	}
	apiSrv.mu.Lock()
	apiSrv.agentName = "evil | forged | cell"
	apiSrv.mu.Unlock()

	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "--format", "md", "auth", "agents"}); code != ExitOK {
		t.Fatalf("agents md exit=%d stdout=%s", code, out.String())
	}
	if !strings.Contains(out.String(), `evil \| forged \| cell`) {
		t.Fatalf("agents md did not escape table cell: %s", out.String())
	}
	if strings.Contains(out.String(), "| evil | forged | cell |") {
		t.Fatalf("agents md contains unescaped cells: %s", out.String())
	}
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "--format", "md", "auth", "whoami"}); code != ExitOK {
		t.Fatalf("whoami md exit=%d stdout=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "# whoami") || !strings.Contains(out.String(), `evil \| forged \| cell`) {
		t.Fatalf("whoami md output = %s", out.String())
	}
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "--format", "md", "auth", "revoke", "ag_2"}); code != ExitOK {
		t.Fatalf("revoke md exit=%d stdout=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "Revoked agent ag_2") {
		t.Fatalf("revoke md output = %s", out.String())
	}
	out.Reset()
	if err := app.writeLoginPrompt("md", LoginPrompt{
		AgentName: "a | b", KeyFingerprint: "ed25519:11111111",
		Device: api.DeviceAuthorizationResponse{UserCode: "ABCD-2345", VerificationUri: "https://app.ql.example/link", ExpiresIn: 600},
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "# Link this agent") || !strings.Contains(out.String(), `a \| b`) || !strings.Contains(out.String(), "ABCD-2345") {
		t.Fatalf("login prompt md output = %s", out.String())
	}
}

func TestCLIWhoAmIMissingCurrentAgentIsAPIError(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	apiSrv := newFakeAPI(t, clock)
	defer apiSrv.Close()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	app := newTestApp(t, store, clock, &out, &errOut)
	if code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "login", "--name", "missing"}); code != ExitOK {
		t.Fatalf("login exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	apiSrv.mu.Lock()
	apiSrv.omitCurrent = true
	apiSrv.mu.Unlock()
	out.Reset()
	errOut.Reset()
	code := app.Run(context.Background(), []string{"--api", apiSrv.URL(), "auth", "whoami"})
	if code != ExitAPIError {
		t.Fatalf("missing agent whoami exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"http":404`) || !strings.Contains(out.String(), "butler auth login") {
		t.Fatalf("missing agent error output = %s", out.String())
	}
}

func TestCLIUsageAndNotLoggedInExitCodes(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	app := newTestApp(t, store, clock, &out, &errOut)

	if code := app.Run(context.Background(), []string{"nope"}); code != ExitUsage {
		t.Fatalf("unknown command exit=%d", code)
	}
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"--format", "xml", "auth", "agents"}); code != ExitUsage {
		t.Fatalf("bad format exit=%d", code)
	}
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"auth", "whoami"}); code != ExitUsage || !strings.Contains(errOut.String(), "not logged in") {
		t.Fatalf("not logged in exit=%d stderr=%s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"auth", "revoke"}); code != ExitUsage {
		t.Fatalf("revoke missing arg exit=%d", code)
	}
}
