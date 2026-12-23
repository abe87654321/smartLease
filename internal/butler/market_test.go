package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

const marketTestToken = "qla_market_cli_access_token"

type marketRequest struct {
	Method   string
	Path     string
	RawQuery string
	Body     []byte
	Idem     string
}

type fakeMarketAPI struct {
	t      *testing.T
	clock  *fakeClock
	pub    ed25519.PublicKey
	server *httptest.Server

	mu         sync.Mutex
	reqs       []marketRequest
	routePrefs map[string]api.RoutePreferenceResponse
	streams    int
}

func newFakeMarketAPI(t *testing.T, clock *fakeClock) *fakeMarketAPI {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMarketAPI{
		t: t, clock: clock, pub: pub,
		routePrefs: map[string]api.RoutePreferenceResponse{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/market/models/{model}/board", f.handleBoard)
	mux.HandleFunc("GET /v1/market/models/{model}/stream", f.handleStream)
	mux.HandleFunc("GET /v1/market/offers/{offer_id}/evidence", f.handleEvidence)
	mux.HandleFunc("GET /v1/market/models/{model}/changes", f.handleChanges)
	mux.HandleFunc("GET /v1/token-contracts/{id}/route-preference", f.handleGetRoutePreference)
	mux.HandleFunc("PUT /v1/token-contracts/{id}/route-preference", f.handlePutRoutePreference)
	mux.HandleFunc("GET /v1/token-contracts/{id}/route-changes", f.handleRouteChanges)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeMarketAPI) URL() string { return f.server.URL }

func (f *fakeMarketAPI) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	f.mu.Lock()
	pub := f.pub
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Host, r.Method, r.URL.RequestURI(), body, marketTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, marketRequest{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Body: append([]byte(nil), body...), Idem: r.Header.Get("Idempotency-Key"),
	})
	f.mu.Unlock()
	return true
}

func (f *fakeMarketAPI) take() []marketRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]marketRequest(nil), f.reqs...)
	f.reqs = nil
	return out
}

func (f *fakeMarketAPI) setRoutePref(id string, p api.RoutePreferenceResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p.SpecVersion = api.N11
	p.ContractId = id
	f.routePrefs[id] = p
}

func newSignedInMarketApp(t *testing.T, fake *fakeMarketAPI, clock *fakeClock, stdout, stderr io.Writer) *App {
	t.Helper()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The fake verifies against its own public key: replace it from this
	// app's generated keypair by using the public key derived from priv.
	pub := priv.Public().(ed25519.PublicKey)
	fake.mu.Lock()
	fake.pub = pub
	fake.mu.Unlock()
	creds := Credentials{
		AgentID: "ag_1", AgentName: "market cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     marketTestToken,
		RefreshToken:    "qlr_market_cli_refresh",
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read", "lease"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	return newTestApp(t, store, clock, stdout, stderr)
}

func (f *fakeMarketAPI) boardResponse(model, requestType, sort string, snap int64) api.MarketBoardResponse {
	if requestType == "" {
		requestType = "chat"
	}
	if sort == "" {
		sort = "answer_time"
	}
	computed := f.clock.Now().Add(-time.Minute).UTC()
	rank := 1
	typical := int64(7900)
	slow := int64(9000)
	firstWord := int64(400)
	return api.MarketBoardResponse{
		SpecVersion: api.N11, Model: model, Region: "cn-gd",
		RequestType: api.MarketRequestType(requestType), Sort: api.MarketSort(sort),
		Variants: []api.MarketBoardVariant{{
			RecipeId: "rc-12", Quant: "fp8", ComputedAt: &computed,
			Stale: false, SnapshotId: snap, SettingsVersion: "2026-12-1",
			Rows: []api.MarketBoardRow{{
				OfferId: "of_a", Platform: false,
				Provider:    api.Note{Text: "Lessor | Pipe", Untrusted: true},
				NodeClass:   "dgx-spark-128g",
				NodeCount:   2,
				NodesUp:     2,
				Rank:        &rank,
				Tied:        true,
				Recommended: true,
				Current:     false,
				State:       api.MarketBoardRowStateRanked,
				Status:      api.MarketBoardRowStatusUp,
				StatusSince: f.clock.Now().Add(-time.Hour).UTC(),
				TypicalMs:   &typical,
				SlowCaseMs:  &slow,
				FirstWordMs: &firstWord,
				SuccessPct:  "100.0",
				Checks:      288,
				Rounds:      288,
				Price:       api.Money{Amount: "0.0044", Currency: "CNY"},
				Switch:      api.MarketSwitch{SameContract: true},
				Reasons: []api.MarketReason{{
					Code: api.MarketReasonCodeLeads, Text: "line one\nline | two", Untrusted: true,
				}},
				LastCheckAt: computed,
			}},
		}},
	}
}

func writeFakeMarketJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeMarketAPI) handleBoard(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	q := r.URL.Query()
	writeFakeMarketJSON(w, http.StatusOK, f.boardResponse(
		r.PathValue("model"), q.Get("request_type"), q.Get("sort"), 7))
}

func (f *fakeMarketAPI) handleStream(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	f.mu.Lock()
	f.streams++
	f.mu.Unlock()
	q := r.URL.Query()
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	for _, snap := range []int64{7, 8} {
		board := f.boardResponse(r.PathValue("model"), q.Get("request_type"), q.Get("sort"), snap)
		if snap == 8 {
			board.Variants[0].Stale = true
			board.Variants[0].Rows[0].Recommended = false
		}
		data, _ := json.Marshal(board)
		_, _ = fmt.Fprintf(w, "id: %d\nevent: board\ndata: %s\n\n", snap, data)
		if flusher != nil {
			flusher.Flush()
		}
	}
	<-r.Context().Done()
}

func (f *fakeMarketAPI) handleEvidence(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	now := f.clock.Now().UTC()
	computed := now.Add(-time.Minute)
	first, total := int64(400), int64(1000)
	row := f.boardResponse("DeepSeek-V4.1-Flash", r.URL.Query().Get("request_type"), "answer_time", 7).Variants[0].Rows[0]
	writeFakeMarketJSON(w, http.StatusOK, api.MarketEvidenceResponse{
		SpecVersion: api.N11, OfferId: r.PathValue("offer_id"),
		Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RecipeId: "rc-12",
		RequestType: api.MarketRequestType(r.URL.Query().Get("request_type")),
		Provider:    api.Note{Text: "Lessor | Pipe", Untrusted: true},
		Platform:    false,
		NodeClass:   "dgx-spark-128g", NodeCount: 2, NodesUp: 2,
		Definitions: api.MarketEvidenceDefinitions{
			RequestType: "chat", TokensIn: 512, TokensOut: 128,
			IntervalSeconds: 60, WindowSeconds: 86400, Rounds: 288, TimeoutSeconds: 60,
			Metrics: map[string]string{"answer_time": "median ms"},
			Outcomes: []api.MarketOutcomeDefinition{{
				Code: "ok", Counted: true, Failure: false, Description: "completed",
			}},
		},
		Settings: api.MarketSettings{
			Version: "2026-12-1", MinGapPct: "5.0", MinRounds: 72,
			MaxFailureRatePct: "1.0", LeaderHoldMinutes: 15,
			SlowCaseMarginPct: "10.0", ModelCheckMaxAgeHours: 48,
			RequireModelCheck: false,
		},
		ComputedAt: &computed, SnapshotId: 7, Stale: false,
		Checks: []api.MarketEvidenceCheck{{
			Time: now, Node: "node 1", Outcome: "ok",
			FirstTokenMs: &first, TotalMs: &total,
		}},
		Row: &row, NextAfter: 0, HasMore: false,
	})
}

func (f *fakeMarketAPI) handleChanges(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	now := f.clock.Now().UTC()
	writeFakeMarketJSON(w, http.StatusOK, api.MarketChangesResponse{
		SpecVersion: api.N11, Model: r.PathValue("model"), Region: "cn-gd",
		RequestType: api.MarketRequestType(r.URL.Query().Get("request_type")),
		Changes: []api.MarketBoardChange{{
			Id: "bc_9", At: now.Add(-time.Minute), RecipeId: "rc-12",
			Kind: api.LeaderChanged, OfferId: ptr("of_a"),
			FromValue: ptr("of_b"), ToValue: ptr("of_a"),
			Reason: api.MarketChangeReason{
				Code: "overtaken", Text: "Lessor | Pipe replaced Lessor B. | done",
				Params:    map[string]string{"from": "Lessor B", "to": "Lessor | Pipe"},
				Untrusted: true,
			},
			SnapshotBefore: ptr(int64(6)), SnapshotAfter: 8,
		}},
		NextBefore: 0, HasMore: false,
	})
}

func (f *fakeMarketAPI) handleGetRoutePreference(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	if id == "ct_locked" {
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired, "route choice is locked by the owner; only the owner web page can change it"))
		return
	}
	f.mu.Lock()
	p, ok := f.routePrefs[id]
	f.mu.Unlock()
	if !ok {
		p = api.RoutePreferenceResponse{
			SpecVersion: api.N11, ContractId: id,
			Mode: "default", Fallback: "next_best", RequestType: "chat", Version: 0,
		}
	}
	writeFakeMarketJSON(w, http.StatusOK, p)
}

func (f *fakeMarketAPI) handlePutRoutePreference(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	id := r.PathValue("id")
	if id == "ct_locked" {
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired, "route choice is locked by the owner; only the owner web page can change it"))
		return
	}
	var req api.RoutePreferenceUpdateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	fallback := "next_best"
	if req.Fallback != nil {
		fallback = string(*req.Fallback)
	}
	requestType := "chat"
	if req.RequestType != nil {
		requestType = string(*req.RequestType)
	}
	now := f.clock.Now().UTC()
	resp := api.RoutePreferenceResponse{
		SpecVersion: api.N11, ContractId: id,
		Mode:        api.RoutePreferenceResponseMode(req.Mode),
		Fallback:    api.RoutePreferenceResponseFallback(fallback),
		RequestType: api.RoutePreferenceResponseRequestType(requestType),
		OwnerLocked: false,
		Version:     req.ExpectedVersion + 1,
		UpdatedAt:   &now,
		SetByKind:   ptr(api.RoutePreferenceResponseSetByKindAgent),
		SetById:     ptr("ag_market_cli"),
	}
	if req.OfferId != nil {
		offer := *req.OfferId
		resp.OfferId = &offer
	}
	f.mu.Lock()
	f.routePrefs[id] = resp
	f.mu.Unlock()
	writeFakeMarketJSON(w, http.StatusOK, resp)
}

func fakeRouteRow(id string, now time.Time, withNote bool) api.RouteChange {
	at := now.Add(-time.Minute)
	row := api.RouteChange{
		Id: id, At: at, Kind: "provider_changed",
		Actor: api.RouteActor{Kind: api.RouteActorKindAgent, Id: ptr("ag_1")},
		From: &api.RouteOfferRef{
			OfferId:  "of_b",
			Provider: &api.Note{Text: "Lessor | B", Untrusted: true},
		},
		To: &api.RouteOfferRef{
			OfferId:  "of_a",
			Provider: &api.Note{Text: "Lessor A", Untrusted: true},
		},
		Reason: api.RouteReason{
			Code: "requested",
			Text: "Changed from Lessor | B to Lessor A because this session asked for Lessor A.\nDone",
			Params: map[string]string{
				"from": "Lessor | B", "to": "Lessor A",
			},
			Untrusted: true,
		},
		SessionId:       ptr("ts_1"),
		BoardSnapshotId: ptr(int64(7)),
	}
	if withNote {
		row.Note = &api.Note{Untrusted: true, Text: "note | keep"}
	}
	return row
}

func (f *fakeMarketAPI) handleRouteChanges(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	if id == "ct_unknown" {
		e := apierr.New(apierr.CodeInternal, "not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
		return
	}
	now := f.clock.Now().UTC()
	before := r.URL.Query().Get("before")
	if before == "10" {
		row := api.RouteChange{
			Id: "rc_5", At: now.Add(-5 * time.Minute), Kind: "provider_selected",
			Actor:     api.RouteActor{Kind: api.RouteActorKindSystem},
			To:        &api.RouteOfferRef{OfferId: "of_a", Provider: &api.Note{Text: "Lessor A", Untrusted: true}},
			Reason:    api.RouteReason{Code: "first_session", Text: "First session for this contract. Lessor A was selected by the rule \"cheapest\".", Params: map[string]string{"to": "Lessor A", "strategy": "cheapest"}, Untrusted: true},
			SessionId: ptr("ts_0"),
		}
		writeFakeMarketJSON(w, http.StatusOK, api.RouteChangesResponse{
			SpecVersion: api.N11, ContractId: id,
			Changes: []api.RouteChange{row}, NextBefore: 0, HasMore: false,
		})
		return
	}
	writeFakeMarketJSON(w, http.StatusOK, api.RouteChangesResponse{
		SpecVersion: api.N11, ContractId: id,
		Changes:    []api.RouteChange{fakeRouteRow("rc_12", now, true)},
		NextBefore: 10, HasMore: true,
	})
}

func TestCLIMarketBoardJSONMDAndWatch(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	fake := newFakeMarketAPI(t, clock)
	var out, errOut bytes.Buffer
	app := newSignedInMarketApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	// JSON board with explicit query flags.
	code := app.Run(ctx, []string{
		"--api", fake.URL(), "market", "board", "DeepSeek-V4.1-Flash",
		"--request-type", "coding", "--sort", "slow_case",
	})
	if code != ExitOK {
		t.Fatalf("market board exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var board api.MarketBoardResponse
	if err := json.Unmarshal(out.Bytes(), &board); err != nil {
		t.Fatalf("decode board JSON: %v (%s)", err, out.String())
	}
	if board.Model != "DeepSeek-V4.1-Flash" || len(board.Variants) != 1 ||
		board.Variants[0].Rows[0].OfferId != "of_a" || !board.Variants[0].Rows[0].Provider.Untrusted {
		t.Fatalf("board = %+v", board)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].Method != http.MethodGet ||
		reqs[0].Path != "/v1/market/models/DeepSeek-V4.1-Flash/board" ||
		reqs[0].RawQuery != "request_type=coding&sort=slow_case" {
		t.Fatalf("board requests = %+v", reqs)
	}

	// Markdown ranked table: provider and reasons pass through mdCell.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{
		"--api", fake.URL(), "--format", "md", "market", "board", "DeepSeek-V4.1-Flash",
		"--request-type", "coding", "--sort", "slow_case",
	})
	if code != ExitOK {
		t.Fatalf("market board md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	for _, want := range []string{
		"# Market board: DeepSeek-V4.1-Flash", "- Region: cn-gd",
		"- Request type: coding", "- Sort: slow_case", "## Variant rc-12",
		"| Rank | Offer | Provider |", "Tied", "of_a", `Lessor \| Pipe`,
		`line one line \| two`, "100.0",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("board md missing %q:\n%s", want, md)
		}
	}
	for _, bad := range []string{"Lessor | Pipe", "line | two"} {
		if strings.Contains(md, bad) {
			t.Fatalf("board md contains unescaped cell %q:\n%s", bad, md)
		}
	}
	fake.take()

	// --watch consumes SSE board frames (JSON lines) until cancelled.
	var wout, werr syncBuffer
	watchApp := newSignedInMarketApp(t, fake, clock, &wout, &werr)
	watchCtx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- watchApp.Run(watchCtx, []string{
			"--api", fake.URL(), "market", "board", "DeepSeek-V4.1-Flash",
			"--request-type", "coding", "--sort", "slow_case", "--watch",
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for strings.Count(wout.String(), "\n") < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("watch exit=%d stdout=%s stderr=%s", code, wout.String(), werr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not stop after context cancellation")
	}
	lines := strings.Split(strings.TrimSpace(wout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("watch output lines = %d, want 2: %q", len(lines), wout.String())
	}
	var first, second api.MarketBoardResponse
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("decode first watch frame: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("decode second watch frame: %v", err)
	}
	if first.Variants[0].SnapshotId != 7 || second.Variants[0].SnapshotId != 8 || !second.Variants[0].Stale {
		t.Fatalf("watch frames snapshots = %d/%d stale=%v", first.Variants[0].SnapshotId, second.Variants[0].SnapshotId, second.Variants[0].Stale)
	}
	reqs = fake.take()
	if len(reqs) == 0 || reqs[0].Path != "/v1/market/models/DeepSeek-V4.1-Flash/stream" ||
		reqs[0].RawQuery != "request_type=coding&sort=slow_case" {
		t.Fatalf("watch requests = %+v", reqs)
	}
}

func TestCLIMarketWhyAndChanges(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	fake := newFakeMarketAPI(t, clock)
	var out, errOut bytes.Buffer
	app := newSignedInMarketApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	// market why JSON.
	code := app.Run(ctx, []string{
		"--api", fake.URL(), "market", "why", "of_a",
		"--request-type", "chat", "--after", "5", "--limit", "10",
	})
	if code != ExitOK {
		t.Fatalf("market why exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var evidence api.MarketEvidenceResponse
	if err := json.Unmarshal(out.Bytes(), &evidence); err != nil {
		t.Fatalf("decode evidence JSON: %v (%s)", err, out.String())
	}
	if evidence.OfferId != "of_a" || evidence.Provider.Text != "Lessor | Pipe" ||
		len(evidence.Checks) != 1 || evidence.Checks[0].Node != "node 1" {
		t.Fatalf("evidence = %+v", evidence)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].Path != "/v1/market/offers/of_a/evidence" ||
		reqs[0].RawQuery != "request_type=chat&after=5&limit=10" {
		t.Fatalf("why requests = %+v", reqs)
	}

	// market why md.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "market", "why", "of_a"})
	if code != ExitOK {
		t.Fatalf("market why md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	for _, want := range []string{
		"# Evidence for of_a", "Lessor \\| Pipe", "Settings", "Version: 2026-12-1",
		"Tokens in: 512", "node 1", "| 400 | 1000 |", "| Time (UTC) | Node | Outcome |",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("why md missing %q:\n%s", want, md)
		}
	}
	fake.take()

	// market changes JSON + md.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{
		"--api", fake.URL(), "market", "changes", "DeepSeek-V4.1-Flash",
		"--request-type", "coding", "--before", "100", "--limit", "2",
	})
	if code != ExitOK {
		t.Fatalf("market changes exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var changes api.MarketChangesResponse
	if err := json.Unmarshal(out.Bytes(), &changes); err != nil {
		t.Fatalf("decode changes JSON: %v (%s)", err, out.String())
	}
	if changes.Model != "DeepSeek-V4.1-Flash" || len(changes.Changes) != 1 || changes.Changes[0].Id != "bc_9" {
		t.Fatalf("changes = %+v", changes)
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].Path != "/v1/market/models/DeepSeek-V4.1-Flash/changes" ||
		reqs[0].RawQuery != "request_type=coding&before=100&limit=2" {
		t.Fatalf("changes requests = %+v", reqs)
	}
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "market", "changes", "DeepSeek-V4.1-Flash"})
	if code != ExitOK {
		t.Fatalf("market changes md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md = out.String()
	for _, want := range []string{
		"# Market changes: DeepSeek-V4.1-Flash", "| Time (UTC) | Recipe | Kind | Offer | From | To | Why |",
		"bc_9", "rc-12", "leader_changed", "of_a", "of_b",
		`Lessor \| Pipe replaced Lessor B. \| done`,
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("changes md missing %q:\n%s", want, md)
		}
	}
	fake.take()
}

func TestCLITokenRouteShowUseBestHistory(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)}
	fake := newFakeMarketAPI(t, clock)
	var out, errOut bytes.Buffer
	app := newSignedInMarketApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	// route show uses the stored GET response.
	fake.setRoutePref("ct_route", api.RoutePreferenceResponse{
		Mode: "pinned", OfferId: ptr("of_a"), Fallback: "stop",
		RequestType: "coding", OwnerLocked: true, Version: 2,
	})
	code := app.Run(ctx, []string{"--api", fake.URL(), "token", "route", "show", "ct_route"})
	if code != ExitOK {
		t.Fatalf("route show exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var pref api.RoutePreferenceResponse
	if err := json.Unmarshal(out.Bytes(), &pref); err != nil {
		t.Fatalf("decode route show: %v (%s)", err, out.String())
	}
	if pref.ContractId != "ct_route" || pref.Mode != "pinned" || pref.OfferId == nil ||
		*pref.OfferId != "of_a" || pref.Fallback != "stop" || !pref.OwnerLocked || pref.Version != 2 {
		t.Fatalf("route show = %+v", pref)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].Method != http.MethodGet || reqs[0].Path != "/v1/token-contracts/ct_route/route-preference" {
		t.Fatalf("route show requests = %+v", reqs)
	}

	// route show md.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "route", "show", "ct_route"})
	if code != ExitOK {
		t.Fatalf("route show md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{
		"# Route choice for ct_route", "- Mode: pinned", "- Offer: of_a",
		"- Fallback: stop", "- Request type: coding", "- Owner locked: true", "- Version: 2",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("route show md missing %q:\n%s", want, out.String())
		}
	}
	fake.take()

	// route use fetches current version, then PUTs pinned with fallback/note and a fresh idempotency key.
	fake.setRoutePref("ct_use", api.RoutePreferenceResponse{
		Mode: "auto", Fallback: "next_best", RequestType: "chat", Version: 4,
	})
	out.Reset()
	code = app.Run(ctx, []string{
		"--api", fake.URL(), "token", "route", "use", "ct_use", "of_b",
		"--fallback", "stop", "--note", "note | text",
	})
	if code != ExitOK {
		t.Fatalf("route use exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var used api.RoutePreferenceResponse
	if err := json.Unmarshal(out.Bytes(), &used); err != nil {
		t.Fatalf("decode route use: %v (%s)", err, out.String())
	}
	if used.Mode != "pinned" || used.OfferId == nil || *used.OfferId != "of_b" ||
		used.Fallback != "stop" || used.Version != 5 {
		t.Fatalf("route use response = %+v", used)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[0].Method != http.MethodGet ||
		reqs[0].Path != "/v1/token-contracts/ct_use/route-preference" ||
		reqs[1].Method != http.MethodPut ||
		reqs[1].Path != "/v1/token-contracts/ct_use/route-preference" {
		t.Fatalf("route use requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[1].Idem)
	var putBody api.RoutePreferenceUpdateRequest
	if err := json.Unmarshal(reqs[1].Body, &putBody); err != nil {
		t.Fatalf("decode route use PUT body: %v (%s)", err, reqs[1].Body)
	}
	if putBody.Mode != api.RoutePreferenceUpdateRequestModePinned || putBody.OfferId == nil ||
		*putBody.OfferId != "of_b" || putBody.Fallback == nil || string(*putBody.Fallback) != "stop" ||
		putBody.Note == nil || *putBody.Note != "note | text" ||
		putBody.ExpectedVersion != 4 || putBody.RequestType != nil {
		t.Fatalf("route use PUT body = %+v", putBody)
	}

	// route best fetches current version, then PUTs auto.
	fake.setRoutePref("ct_best", api.RoutePreferenceResponse{
		Mode: "pinned", OfferId: ptr("of_b"), Fallback: "stop", RequestType: "chat", Version: 7,
	})
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "route", "best", "ct_best"})
	if code != ExitOK {
		t.Fatalf("route best exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var best api.RoutePreferenceResponse
	if err := json.Unmarshal(out.Bytes(), &best); err != nil {
		t.Fatalf("decode route best: %v (%s)", err, out.String())
	}
	if best.Mode != "auto" || best.OfferId != nil || best.Version != 8 {
		t.Fatalf("route best response = %+v", best)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[1].Method != http.MethodPut ||
		reqs[1].Path != "/v1/token-contracts/ct_best/route-preference" {
		t.Fatalf("route best requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[1].Idem)
	var bestBody api.RoutePreferenceUpdateRequest
	if err := json.Unmarshal(reqs[1].Body, &bestBody); err != nil {
		t.Fatalf("decode route best PUT body: %v", err)
	}
	if bestBody.Mode != api.RoutePreferenceUpdateRequestModeAuto || bestBody.OfferId != nil ||
		bestBody.ExpectedVersion != 7 || bestBody.Fallback != nil || bestBody.Note != nil {
		t.Fatalf("route best PUT body = %+v", bestBody)
	}

	// route history single page JSON is the audit export (full rows).
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "route", "history", "ct_route"})
	if code != ExitOK {
		t.Fatalf("route history exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var page api.RouteChangesResponse
	if err := json.Unmarshal(out.Bytes(), &page); err != nil {
		t.Fatalf("decode route history: %v (%s)", err, out.String())
	}
	if page.ContractId != "ct_route" || len(page.Changes) != 1 || !page.HasMore || page.NextBefore != 10 {
		t.Fatalf("route history page = %+v", page)
	}
	row := page.Changes[0]
	if row.Id != "rc_12" || row.Actor.Kind != api.RouteActorKindAgent || row.Actor.Id == nil || *row.Actor.Id != "ag_1" ||
		row.From == nil || row.From.Provider == nil || row.From.Provider.Text != "Lessor | B" ||
		row.To == nil || row.To.OfferId != "of_a" || row.Note == nil || row.Note.Text != "note | keep" ||
		row.SessionId == nil || *row.SessionId != "ts_1" || row.BoardSnapshotId == nil || *row.BoardSnapshotId != 7 ||
		row.Reason.Code != "requested" || !row.Reason.Untrusted || row.Reason.Params["from"] != "Lessor | B" {
		t.Fatalf("route history row = %+v", row)
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].Path != "/v1/token-contracts/ct_route/route-changes" || reqs[0].RawQuery != "" {
		t.Fatalf("history requests = %+v", reqs)
	}

	// --all reads every page and returns all full rows.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "route", "history", "ct_route", "--all"})
	if code != ExitOK {
		t.Fatalf("route history --all exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if err := json.Unmarshal(out.Bytes(), &page); err != nil {
		t.Fatalf("decode route history --all: %v (%s)", err, out.String())
	}
	if page.ContractId != "ct_route" || len(page.Changes) != 2 || page.Changes[0].Id != "rc_12" ||
		page.Changes[1].Id != "rc_5" || page.HasMore || page.NextBefore != 0 {
		t.Fatalf("route history --all page = %+v", page)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[0].RawQuery != "" || reqs[1].RawQuery != "before=10" {
		t.Fatalf("history --all requests = %+v", reqs)
	}

	// route history md: fixed columns, UTC time, who, from/to, why, note through mdCell.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "route", "history", "ct_route", "--all"})
	if code != ExitOK {
		t.Fatalf("route history md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	for _, want := range []string{
		"# Route history for ct_route",
		"| Time (UTC) | Who | From | To | Why | Note |",
		"2026-12-22T05:59:00Z", "agent ag_1", `Lessor \| B`, "Lessor A",
		`Changed from Lessor \| B to Lessor A because this session asked for Lessor A. Done`,
		`note \| keep`, "| system |", "First session for this contract.",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("route history md missing %q:\n%s", want, md)
		}
	}
	for _, bad := range []string{"Lessor | B", "note | keep"} {
		if strings.Contains(md, bad) {
			t.Fatalf("route history md contains unescaped cell %q:\n%s", bad, md)
		}
	}
	fake.take()

	// API errors map to exit 4 with the machine error envelope (locked choice on show/use).
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "route", "show", "ct_locked"})
	if code != ExitAPIError || !strings.Contains(out.String(), `"code":"HUMAN_APPROVAL_REQUIRED"`) {
		t.Fatalf("locked route show exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Errorf("API error also written to stderr: %s", errOut.String())
	}
	fake.take()
}

func TestCLIMarketAndRouteBadInputExitsUsageBeforeRequest(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)}
	fake := newFakeMarketAPI(t, clock)
	var out, errOut bytes.Buffer
	app := newSignedInMarketApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()
	longNote := strings.Repeat("n", 301)

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"board missing model", []string{"market", "board"}, "arg(s)"},
		{"board bad request type", []string{"market", "board", "M", "--request-type", "vision"}, "--request-type"},
		{"board bad sort", []string{"market", "board", "M", "--sort", "latency"}, "--sort"},
		{"board watch bad sort", []string{"market", "board", "M", "--watch", "--sort", "latency"}, "--sort"},
		{"why missing offer", []string{"market", "why"}, "arg(s)"},
		{"why bad offer prefix", []string{"market", "why", "offer_1"}, "of_"},
		{"why bad request type", []string{"market", "why", "of_a", "--request-type", "vision"}, "--request-type"},
		{"why negative after", []string{"market", "why", "of_a", "--after", "-1"}, "--after"},
		{"why limit too small", []string{"market", "why", "of_a", "--limit", "0"}, "--limit"},
		{"why limit too large", []string{"market", "why", "of_a", "--limit", "101"}, "--limit"},
		{"changes missing model", []string{"market", "changes"}, "arg(s)"},
		{"changes bad request type", []string{"market", "changes", "M", "--request-type", "vision"}, "--request-type"},
		{"changes negative before", []string{"market", "changes", "M", "--before", "-1"}, "--before"},
		{"changes limit too small", []string{"market", "changes", "M", "--limit", "0"}, "--limit"},
		{"changes limit too large", []string{"market", "changes", "M", "--limit", "101"}, "--limit"},
		{"route show missing contract", []string{"token", "route", "show"}, "arg(s)"},
		{"route show blank contract", []string{"token", "route", "show", "  "}, "contract id is required"},
		{"route use missing offer", []string{"token", "route", "use", "ct_1"}, "arg(s)"},
		{"route use bad offer", []string{"token", "route", "use", "ct_1", "bad_offer"}, "of_"},
		{"route use bad fallback", []string{"token", "route", "use", "ct_1", "of_a", "--fallback", "retry"}, "--fallback"},
		{"route use note too long", []string{"token", "route", "use", "ct_1", "of_a", "--note", longNote}, "note"},
		{"route best missing contract", []string{"token", "route", "best"}, "arg(s)"},
		{"route best blank contract", []string{"token", "route", "best", " "}, "contract id is required"},
		{"route history missing contract", []string{"token", "route", "history"}, "arg(s)"},
		{"route history blank contract", []string{"token", "route", "history", " "}, "contract id is required"},
		{"route history bad format", []string{"--format", "yaml", "token", "route", "history", "ct_1"}, "--format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errOut.Reset()
			code := app.Run(ctx, append([]string{"--api", fake.URL()}, tc.args...))
			if code != ExitUsage {
				t.Fatalf("exit=%d, want %d; stdout=%s stderr=%s", code, ExitUsage, out.String(), errOut.String())
			}
			if tc.wantErr != "" && !strings.Contains(errOut.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want it to contain %q", errOut.String(), tc.wantErr)
			}
			if reqs := fake.take(); len(reqs) != 0 {
				t.Fatalf("bad input sent requests: %+v", reqs)
			}
		})
	}
}
