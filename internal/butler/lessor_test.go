package butler

// butler lessor CLI tests (B3-09, DESIGN §10.3): signed writes with fresh
// per-agent idempotency keys, the pending-confirmation exit code for apply
// (human approval via /confirm — hard rule 3), body-less retire, labelled
// untrusted fields in the profile, and the owner-only reads.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

const lessorTestToken = "qla_lessor_cli_access_token"

type lessorRequest struct {
	method  string
	path    string
	idem    string
	body    []byte
	decoded map[string]any
}

type fakeLessorAPI struct {
	t       *testing.T
	clock   *fakeClock
	pub     ed25519.PublicKey
	server  *httptest.Server
	mu      sync.Mutex
	reqs    []lessorRequest
	applyOK bool
}

func newFakeLessorAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeLessorAPI {
	t.Helper()
	f := &fakeLessorAPI{t: t, clock: clock, pub: pub, applyOK: true}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/lessors/applications", f.handleApply)
	mux.HandleFunc("GET /v1/lessors/me", f.handleProfile)
	mux.HandleFunc("GET /v1/lessors/nodes", f.handleNodes)
	mux.HandleFunc("GET /v1/lessors/me/revenue", f.handleRevenue)
	mux.HandleFunc("GET /v1/lessors/calendar", f.handleCalendarList)
	mux.HandleFunc("POST /v1/lessors/calendar", f.handleCalendarDeclare)
	mux.HandleFunc("POST /v1/lessors/calendar/{id}/cancel", f.handleCalendarCancel)
	mux.HandleFunc("POST /v1/lessors/nodes/{id}/retire", f.handleRetire)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeLessorAPI) Close()      { f.server.Close() }
func (f *fakeLessorAPI) URL() string { return f.server.URL }

// check verifies the signature (with the body for writes), the bearer token
// and the Idempotency-Key (required for writes), recording the request.
func (f *fakeLessorAPI) check(w http.ResponseWriter, r *http.Request, write bool) (lessorRequest, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	uri := r.URL.RequestURI()
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, uri, body, lessorTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "bad signature"))
		return lessorRequest{}, false
	}
	idem := r.Header.Get("Idempotency-Key")
	if write && idem == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return lessorRequest{}, false
	}
	req := lessorRequest{method: r.Method, path: r.URL.Path, idem: idem, body: body}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req.decoded)
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	return req, true
}

func (f *fakeLessorAPI) take() []lessorRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]lessorRequest(nil), f.reqs...)
	f.reqs = nil
	return out
}

func (f *fakeLessorAPI) handleApply(w http.ResponseWriter, r *http.Request) {
	req, ok := f.check(w, r, true)
	if !ok {
		return
	}
	if !f.applyOK {
		e := apierr.New(apierr.CodeInvalidStateTransition, "the application or profile is not in a state that allows this operation")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version":     "1.1",
		"application_id":   "lo_1",
		"confirmation_id":  "lo_1",
		"status":           "pending",
		"verification_uri": f.server.URL + "/confirm/lo_1",
		"expires_at":       "2026-12-20T10:00:00Z",
	})
	_ = req
}

func (f *fakeLessorAPI) handleProfile(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.check(w, r, false); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version":     "1.1",
		"lessor_id":        "u_1",
		"region":           "cn-gd",
		"status":           "active",
		"display_name":     map[string]any{"text": "owner <b>name</b>", "untrusted": true},
		"hardware_summary": map[string]any{"text": "gpu x2", "untrusted": true},
		"reputation_score": 88.0,
		"reputation_tier":  "B",
		"recipes":          []any{},
		"created_at":       "2026-12-01T00:00:00Z",
		"updated_at":       "2026-12-01T00:00:00Z",
	})
}

func (f *fakeLessorAPI) handleNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.check(w, r, false); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"nodes": []map[string]any{{
			"node_id": "nd_1", "region_id": "cn-gd", "node_class": "dgx-spark-128g",
			"location_class": "home", "trust": "community", "status": "available", "retiring": false,
		}},
	})
}

func (f *fakeLessorAPI) handleRevenue(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.check(w, r, false); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"lessor_id":    "u_1",
		"accounts": []map[string]any{{
			"region": "cn-gd", "currency": "CNY", "balance": "10.50", "updated_at": "2026-12-19T00:00:00Z",
		}},
		"months": []map[string]any{{
			"region": "cn-gd", "currency": "CNY", "month": "2026-12", "accrued": "10.50", "reversed": "0",
		}},
	})
}

func (f *fakeLessorAPI) handleCalendarList(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.check(w, r, false); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"windows": []map[string]any{{
			"id": "na_1", "node_id": "nd_1", "kind": "self_use", "status": "declared",
			"starts_at": "2026-12-25T09:00:00Z", "ends_at": "2026-12-26T09:00:00Z",
			"min_lead_hours": 24,
			"created_at":     "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z",
		}},
	})
}

func (f *fakeLessorAPI) handleCalendarDeclare(w http.ResponseWriter, r *http.Request) {
	req, ok := f.check(w, r, true)
	if !ok {
		return
	}
	if req.decoded["node_id"] == "nd_bogus" {
		e := apierr.New(apierr.CodeNoCapacity, "the window overlaps another declared self_use or sold window of the node")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"window": map[string]any{
			"id": "na_2", "node_id": req.decoded["node_id"], "kind": req.decoded["kind"], "status": "declared",
			"min_lead_hours": 24, "created_at": "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z",
		},
	})
}

func (f *fakeLessorAPI) handleCalendarCancel(w http.ResponseWriter, r *http.Request) {
	req, ok := f.check(w, r, true)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"window": map[string]any{
			"id": r.PathValue("id"), "node_id": "nd_1", "kind": "self_use", "status": "cancelled",
			"min_lead_hours": 24, "created_at": "2026-12-20T00:00:00Z", "updated_at": "2026-12-20T00:00:00Z",
		},
	})
	_ = req
}

func (f *fakeLessorAPI) handleRetire(w http.ResponseWriter, r *http.Request) {
	req, ok := f.check(w, r, true)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"node_id":      r.PathValue("id"),
		"region_id":    "cn-gd",
		"node_class":   "dgx-spark-128g",
		"status":       "available",
		"retiring":     true,
		"announced_at": "2026-12-20T08:00:00Z",
		"effective_at": "2027-01-19T08:00:00Z", // server-computed (now + 30 d)
	})
	_ = req
}

func newLessorCLI(t *testing.T, clock *fakeClock) (*App, *fakeLessorAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeLessorAPI(t, clock, pub)
	t.Cleanup(fake.Close)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_lessor_cli", AgentName: "lessor cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     lessorTestToken,
		RefreshToken:    "qlr_lessor_cli_refresh",
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read", "lease"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	var out, errOut syncBuffer
	app := NewApp()
	app.Stdout = &out
	app.Stderr = &errOut
	app.Getenv = func(string) string { return "" }
	app.Now = clock.Now
	app.Sleep = func(time.Duration) {}
	app.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	app.Store = store
	app.PollInterval = time.Millisecond
	return app, fake, &out, &errOut
}

// TestCLILessorApplyPinsPendingConfirmationAndFreshKey pins: apply is a
// signed write with a fresh per-agent idempotency key (hard rule 9), exits
// 3 (pending confirmation) with the /confirm verification URI, and a second
// apply uses a DIFFERENT key (a rerun is a new request, not a replay).
func TestCLILessorApplyPinsPendingConfirmationAndFreshKey(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newLessorCLI(t, clock)

	out.Reset()
	code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "lessor", "apply", "--name", "my gpu", "--hardware-summary", "gpu x2",
	})
	if code != ExitPendingConfirmation {
		t.Fatalf("apply exit=%d, want %d (stdout=%s stderr=%s)", code, ExitPendingConfirmation, out.String(), errOut.String())
	}
	var resp struct {
		Status          string `json:"status"`
		ApplicationId   string `json:"application_id"`
		VerificationUri string `json:"verification_uri"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("apply output not json: %v (%s)", err, out.String())
	}
	if resp.Status != "pending" || !strings.Contains(resp.VerificationUri, "/confirm/lo_1") {
		t.Fatalf("apply output = %+v", resp)
	}
	reqs := fake.take()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	first := reqs[0]
	if first.method != http.MethodPost || first.path != "/v1/lessors/applications" {
		t.Fatalf("request = %+v", first)
	}
	if first.idem == "" || !strings.HasPrefix(first.idem, "ag_lessor_cli:") {
		t.Fatalf("idempotency key = %q, want a fresh ag_lessor_cli:-scoped key", first.idem)
	}
	if first.decoded["display_name"] != "my gpu" {
		t.Fatalf("body = %v", first.decoded)
	}

	// A rerun is a NEW request: a different idempotency key.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "apply", "--name", "my gpu"})
	if code != ExitPendingConfirmation {
		t.Fatalf("rerun exit=%d, want %d", code, ExitPendingConfirmation)
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].idem == first.idem {
		t.Fatalf("rerun keys = %v vs %v, want a fresh key per write", reqs, first.idem)
	}

	// Missing display name is a usage error (exit 2), no request sent.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "apply"})
	pending := fake.take()
	if code != ExitUsage || len(pending) != 0 {
		t.Fatalf("apply without name exit=%d reqs=%d, want %d/0 (stderr=%s)", code, len(pending), ExitUsage, errOut.String())
	}
}

// TestCLILessorReadsPinJSONAndLabeledUntrustedMD pins: the reads return
// exit 0 with the server data; the md profile labels the agent-supplied
// fields as untrusted (hard rule 7) and escapes them.
func TestCLILessorReadsPinJSONAndLabeledUntrustedMD(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newLessorCLI(t, clock)

	t.Run("profile json", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "profile"})
		if code != ExitOK {
			t.Fatalf("profile exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		var resp struct {
			LessorId    string `json:"lessor_id"`
			DisplayName struct {
				Text      string `json:"text"`
				Untrusted bool   `json:"untrusted"`
			} `json:"display_name"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("profile output not json: %v (%s)", err, out.String())
		}
		if resp.LessorId != "u_1" || resp.DisplayName.Text != "owner <b>name</b>" || !resp.DisplayName.Untrusted {
			t.Fatalf("profile = %+v", resp)
		}
	})

	t.Run("profile md labels and escapes untrusted fields", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "--md", "lessor", "profile"})
		if code != ExitOK {
			t.Fatalf("profile md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		body := out.String()
		if !strings.Contains(body, "owner <b>name</b>") || !strings.Contains(body, "untrusted") {
			t.Fatalf("profile md missing escaped agent name + untrusted label: %s", body)
		}
		if !strings.Contains(body, "gpu x2") {
			t.Fatalf("profile md missing hardware summary: %s", body)
		}
	})

	t.Run("nodes", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "nodes"})
		if code != ExitOK {
			t.Fatalf("nodes exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		var resp struct {
			Nodes []struct {
				NodeId   string `json:"node_id"`
				Retiring bool   `json:"retiring"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || len(resp.Nodes) != 1 || resp.Nodes[0].NodeId != "nd_1" {
			t.Fatalf("nodes = %+v err=%v", resp, err)
		}
	})

	t.Run("revenue", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "revenue"})
		if code != ExitOK {
			t.Fatalf("revenue exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		var resp struct {
			Accounts []struct {
				Balance string `json:"balance"`
			} `json:"accounts"`
			Months []struct {
				Accrued string `json:"accrued"`
			} `json:"months"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil ||
			len(resp.Accounts) != 1 || resp.Accounts[0].Balance != "10.50" ||
			len(resp.Months) != 1 || resp.Months[0].Accrued != "10.50" {
			t.Fatalf("revenue = %+v err=%v", resp, err)
		}
	})

	t.Run("calendar list", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "calendar", "list"})
		if code != ExitOK {
			t.Fatalf("calendar list exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		var resp struct {
			Windows []struct {
				Id   string `json:"id"`
				Kind string `json:"kind"`
			} `json:"windows"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || len(resp.Windows) != 1 || resp.Windows[0].Id != "na_1" {
			t.Fatalf("calendar list = %+v err=%v", resp, err)
		}
	})
}

// TestCLILessorWritesPinRetireBodylessAndCalendarShapes pins: retire is
// body-less with a fresh idempotency key (the server computes the effective
// time — §6.17), and the calendar declare/cancel writes carry the right
// fields with fresh keys; a 409 from the server is an API error (exit 4).
func TestCLILessorWritesPinRetireBodylessAndCalendarShapes(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newLessorCLI(t, clock)

	t.Run("retire is body-less", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "retire", "nd_1"})
		if code != ExitOK {
			t.Fatalf("retire exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		var resp struct {
			NodeId      string `json:"node_id"`
			EffectiveAt string `json:"effective_at"`
			Retiring    bool   `json:"retiring"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.NodeId != "nd_1" || !resp.Retiring {
			t.Fatalf("retire = %+v err=%v", resp, err)
		}
		reqs := fake.take()
		if len(reqs) != 1 || reqs[0].path != "/v1/lessors/nodes/nd_1/retire" {
			t.Fatalf("requests = %+v", reqs)
		}
		if len(reqs[0].body) != 0 {
			t.Fatalf("retire body = %q, want empty (server computes the effective time)", reqs[0].body)
		}
		if reqs[0].idem == "" || !strings.HasPrefix(reqs[0].idem, "ag_lessor_cli:") {
			t.Fatalf("retire key = %q, want a fresh ag_lessor_cli:-scoped key", reqs[0].idem)
		}
	})

	t.Run("weekly declare", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{
			"--api", fake.URL(), "lessor", "calendar", "declare",
			"--node", "nd_1", "--kind", "weekly", "--weekday", "3",
			"--start-local", "09:00", "--end-local", "17:00",
		})
		if code != ExitOK {
			t.Fatalf("weekly declare exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		reqs := fake.take()
		if len(reqs) != 1 || reqs[0].path != "/v1/lessors/calendar" {
			t.Fatalf("requests = %+v", reqs)
		}
		d := reqs[0].decoded
		if d["node_id"] != "nd_1" || d["kind"] != "weekly" || d["weekday"] != float64(3) ||
			d["start_local"] != "09:00" || d["end_local"] != "17:00" {
			t.Fatalf("weekly body = %v", d)
		}
	})

	t.Run("ad-hoc declare", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{
			"--api", fake.URL(), "lessor", "calendar", "declare",
			"--node", "nd_1", "--kind", "sold",
			"--starts-at", "2026-12-25T09:00:00Z", "--ends-at", "2026-12-26T09:00:00Z",
		})
		if code != ExitOK {
			t.Fatalf("ad-hoc declare exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		reqs := fake.take()
		d := reqs[0].decoded
		if d["kind"] != "sold" || d["starts_at"] != "2026-12-25T09:00:00Z" || d["ends_at"] != "2026-12-26T09:00:00Z" {
			t.Fatalf("ad-hoc body = %v", d)
		}
	})

	t.Run("bad kind is a usage error", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "calendar", "declare", "--node", "nd_1", "--kind", "bogus"})
		pending := fake.take()
		if code != ExitUsage || len(pending) != 0 {
			t.Fatalf("bogus kind exit=%d reqs=%d, want %d/0 (stderr=%s)", code, len(pending), ExitUsage, errOut.String())
		}
	})

	t.Run("overlap is an API error", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{
			"--api", fake.URL(), "lessor", "calendar", "declare",
			"--node", "nd_bogus", "--kind", "self_use",
			"--starts-at", "2026-12-25T09:00:00Z", "--ends-at", "2026-12-26T09:00:00Z",
		})
		if code != ExitAPIError {
			t.Fatalf("overlap declare exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), "NO_CAPACITY") {
			t.Fatalf("error output = %s", out.String())
		}
		reqs := fake.take()
		if len(reqs) != 1 || reqs[0].decoded["node_id"] != "nd_bogus" {
			t.Fatalf("overlap requests = %+v", reqs)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "lessor", "calendar", "cancel", "na_1"})
		if code != ExitOK {
			t.Fatalf("cancel exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
		reqs := fake.take()
		if len(reqs) != 1 || reqs[0].path != "/v1/lessors/calendar/na_1/cancel" || len(reqs[0].body) != 0 {
			t.Fatalf("cancel requests = %+v", reqs)
		}
	})
}
