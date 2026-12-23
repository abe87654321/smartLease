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
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
)

type fakeMarketService struct {
	boardInputs    []market.BoardQuery
	boardResult    market.BoardResult
	boardErr       error
	graphInputs    []market.GraphQuery
	graphResult    market.GraphResult
	graphErr       error
	evidenceInputs []market.EvidenceQuery
	evidenceResult market.EvidenceResult
	evidenceErr    error
	changesInputs  []market.ChangesQuery
	changesResult  market.ChangesResult
	changesErr     error
}

func (f *fakeMarketService) Board(_ context.Context, q market.BoardQuery) (market.BoardResult, error) {
	f.boardInputs = append(f.boardInputs, q)
	return f.boardResult, f.boardErr
}

func (f *fakeMarketService) Graph(_ context.Context, q market.GraphQuery) (market.GraphResult, error) {
	f.graphInputs = append(f.graphInputs, q)
	return f.graphResult, f.graphErr
}

func (f *fakeMarketService) Evidence(_ context.Context, q market.EvidenceQuery) (market.EvidenceResult, error) {
	f.evidenceInputs = append(f.evidenceInputs, q)
	return f.evidenceResult, f.evidenceErr
}

func (f *fakeMarketService) Changes(_ context.Context, q market.ChangesQuery) (market.ChangesResult, error) {
	f.changesInputs = append(f.changesInputs, q)
	return f.changesResult, f.changesErr
}

type marketTestEnv struct {
	handler http.Handler
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newMarketTestEnv(t *testing.T, svc marketService) *marketTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_market_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_market", WalletID: "w_market",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour),
		AgentPubkey: pub, AgentStatus: "active",
	}
	cfg := Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		market:        svc,
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &marketTestEnv{handler: h, priv: priv, token: token, agent: "ag_market", now: now}
}

func (e *marketTestEnv) do(t *testing.T, method, path string) (int, []byte, http.Header) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, nil, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), rec.Header()
}

func TestMarketHandlersMappingAndGates(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	int64Ptr := func(v int64) *int64 { return &v }
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &fakeMarketService{
		boardResult: market.BoardResult{
			Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RequestType: "coding", Sort: "first_word",
			Variants: []market.BoardVariant{{
				RecipeID: "rc-12", Quant: "fp8", ComputedAt: &now, Stale: false,
				SnapshotID: 42, SettingsVersion: "2026-12-1",
				Rows: []market.BoardRow{{
					OfferID: "of_b", Provider: market.Provider{Text: "Lessor B", Untrusted: true},
					Platform: false, NodeClass: "l40s-48g", NodeCount: 2, NodesUp: 2,
					Rank: intPtr(1), Tied: true, Recommended: true, Current: false,
					State: "ranked", Status: "up", StatusSince: now.Add(-time.Hour),
					TypicalMS: int64Ptr(7900), SlowCaseMS: int64Ptr(11200), FirstWordMS: int64Ptr(410),
					WritingSpeedTokS: "41.2", SuccessPct: "99.6", Checks: 576, Failures: 2, Rounds: 288,
					Price:       market.Price{Amount: "0.004400", Currency: "CNY"},
					Switch:      market.SwitchView{SameContract: true},
					Reasons:     []market.Reason{{Code: "tied", Text: "Too close to call with Lessor C. The measured gap is 2%.", Untrusted: true}},
					LastCheckAt: now.Add(-30 * time.Second),
				}},
			}},
		},
		graphResult: market.GraphResult{
			Model: "DeepSeek-V4.1-Flash", Region: "cn-gd",
			Variants: []market.GraphVariant{{
				RecipeID: "rc-12", Quant: "fp8",
				Offers: []market.GraphOffer{{
					OfferID: "of_b", Provider: market.Provider{Text: "Lessor B", Untrusted: true},
					NodeClass: "l40s-48g", NodeCount: 2, NodesUp: 2,
					Links: market.OfferLinks{Board: "/v1/market/models/DeepSeek-V4.1-Flash/board?recipe_id=rc-12&request_type=chat", Evidence: "/v1/market/offers/of_b/evidence"},
				}},
				Links: market.VariantLinks{Board: "/v1/market/models/DeepSeek-V4.1-Flash/board?recipe_id=rc-12&request_type=chat", Changes: "/v1/market/models/DeepSeek-V4.1-Flash/changes?request_type=chat"},
			}},
		},
		evidenceResult: market.EvidenceResult{
			OfferID: "of_b", Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RecipeID: "rc-12",
			RequestType: "chat", Provider: market.Provider{Text: "Lessor B", Untrusted: true},
			NodeClass: "l40s-48g", NodeCount: 2, NodesUp: 2,
			Row: nil,
			Definitions: market.Definitions{
				RequestType: "chat", TokensIn: 1000, TokensOut: 300, IntervalSeconds: 300,
				WindowSeconds: 86400, Rounds: 288, TimeoutSeconds: 60,
				Metrics:  map[string]string{"typical_ms": "Median total_ms over ok checks in the window."},
				Outcomes: []market.OutcomeDefinition{{Code: "ok", Counted: true, Description: "Finished with reason length."}},
			},
			Settings: perf.DefaultSettings.View(), ComputedAt: &now, SnapshotID: 42, Stale: false,
			Checks:    []market.EvidenceCheck{{Time: now, Node: "node 1", Outcome: "ok", FirstTokenMS: int64Ptr(100), TotalMS: int64Ptr(900)}},
			NextAfter: 101, HasMore: false,
		},
		changesResult: market.ChangesResult{
			Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RequestType: "chat",
			NextBefore: 7, HasMore: true,
			Changes: []market.BoardChange{{
				ID: 8, At: now, RecipeID: "rc-12", Kind: "leader_changed",
				OfferID: strPtrMarket("of_b"), ToValue: strPtrMarket("of_b"),
				Reason:        market.ChangeReason{Code: "first_leader", Text: "Lessor B is the first recommended provider on this board.", Params: map[string]string{"to": "Lessor B"}, Untrusted: true},
				SnapshotAfter: 42,
			}},
		},
	}
	env := newMarketTestEnv(t, svc)

	// Board forwarding + mapping.
	status, body, hdr := env.do(t, http.MethodGet, "/v1/market/models/DeepSeek-V4.1-Flash/board?request_type=coding&sort=first_word&recipe_id=rc-12")
	if status != http.StatusOK {
		t.Fatalf("board status=%d body=%s", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("board Cache-Control=%q", hdr.Get("Cache-Control"))
	}
	if len(svc.boardInputs) != 1 || svc.boardInputs[0] != (market.BoardQuery{WalletID: "w_market", Model: "DeepSeek-V4.1-Flash", RequestType: "coding", Sort: "first_word", RecipeID: "rc-12"}) {
		t.Fatalf("board input = %+v", svc.boardInputs)
	}
	var board api.MarketBoardResponse
	if err := json.Unmarshal(body, &board); err != nil {
		t.Fatal(err)
	}
	if board.SpecVersion != api.N11 || board.Model != "DeepSeek-V4.1-Flash" || board.RequestType != "coding" || board.Sort != "first_word" || len(board.Variants) != 1 {
		t.Fatalf("board response = %+v", board)
	}
	v := board.Variants[0]
	if v.RecipeId != "rc-12" || v.Quant != "fp8" || v.Stale || v.SnapshotId != 42 || v.SettingsVersion != "2026-12-1" || v.ComputedAt == nil {
		t.Fatalf("board variant = %+v", v)
	}
	row := v.Rows[0]
	if row.OfferId != "of_b" || row.Provider.Text != "Lessor B" || !row.Provider.Untrusted || row.Platform ||
		row.Rank == nil || *row.Rank != 1 || !row.Tied || !row.Recommended || row.Current ||
		row.State != "ranked" || row.Status != "up" || row.TypicalMs == nil || *row.TypicalMs != 7900 ||
		row.SlowCaseMs == nil || *row.SlowCaseMs != 11200 || row.FirstWordMs == nil || *row.FirstWordMs != 410 ||
		row.WritingSpeedTokS != "41.2" || row.SuccessPct != "99.6" || row.Checks != 576 || row.Failures != 2 || row.Rounds != 288 ||
		row.Price.Amount != "0.004400" || row.Price.Currency != "CNY" || !row.Switch.SameContract ||
		len(row.Reasons) != 1 || row.Reasons[0].Code != "tied" || !row.Reasons[0].Untrusted || row.LastCheckAt.IsZero() {
		t.Fatalf("board row = %+v", row)
	}

	// Graph forwarding + mapping.
	status, body, _ = env.do(t, http.MethodGet, "/v1/market/models/DeepSeek-V4.1-Flash/graph")
	if status != http.StatusOK {
		t.Fatalf("graph status=%d body=%s", status, body)
	}
	var graph api.MarketGraphResponse
	if err := json.Unmarshal(body, &graph); err != nil {
		t.Fatal(err)
	}
	if len(svc.graphInputs) != 1 || svc.graphInputs[0] != (market.GraphQuery{WalletID: "w_market", Model: "DeepSeek-V4.1-Flash"}) ||
		len(graph.Variants) != 1 || len(graph.Variants[0].Offers) != 1 ||
		graph.Variants[0].Offers[0].OfferId != "of_b" || !graph.Variants[0].Offers[0].Provider.Untrusted ||
		graph.Variants[0].Offers[0].Links.Evidence != "/v1/market/offers/of_b/evidence" {
		t.Fatalf("graph = %+v inputs=%+v", graph, svc.graphInputs)
	}

	// Evidence forwarding + mapping.
	status, body, _ = env.do(t, http.MethodGet, "/v1/market/offers/of_b/evidence?request_type=chat&after=10&limit=20")
	if status != http.StatusOK {
		t.Fatalf("evidence status=%d body=%s", status, body)
	}
	var ev api.MarketEvidenceResponse
	if err := json.Unmarshal(body, &ev); err != nil {
		t.Fatal(err)
	}
	if len(svc.evidenceInputs) != 1 || svc.evidenceInputs[0] != (market.EvidenceQuery{WalletID: "w_market", OfferID: "of_b", RequestType: "chat", After: 10, Limit: 20}) {
		t.Fatalf("evidence input = %+v", svc.evidenceInputs)
	}
	if ev.OfferId != "of_b" || ev.Row != nil || ev.Definitions.TokensIn != 1000 || ev.Definitions.TimeoutSeconds != 60 ||
		ev.Settings.MinGapPct != "5" || ev.Settings.MinRounds != 72 || len(ev.Checks) != 1 ||
		ev.Checks[0].Node != "node 1" || ev.Checks[0].TotalMs == nil || *ev.Checks[0].TotalMs != 900 ||
		ev.NextAfter != 101 || ev.HasMore || !ev.Provider.Untrusted {
		t.Fatalf("evidence = %+v", ev)
	}
	if !strings.Contains(string(body), `"row":null`) {
		t.Fatalf("evidence null row framing = %s", body)
	}

	// Changes forwarding + mapping.
	status, body, _ = env.do(t, http.MethodGet, "/v1/market/models/DeepSeek-V4.1-Flash/changes?request_type=chat&before=99&limit=5")
	if status != http.StatusOK {
		t.Fatalf("changes status=%d body=%s", status, body)
	}
	var ch api.MarketChangesResponse
	if err := json.Unmarshal(body, &ch); err != nil {
		t.Fatal(err)
	}
	if len(svc.changesInputs) != 1 || svc.changesInputs[0] != (market.ChangesQuery{WalletID: "w_market", Model: "DeepSeek-V4.1-Flash", RequestType: "chat", Before: 99, Limit: 5}) {
		t.Fatalf("changes input = %+v", svc.changesInputs)
	}
	if len(ch.Changes) != 1 || ch.Changes[0].Id != "bc_8" || ch.Changes[0].Kind != "leader_changed" ||
		ch.Changes[0].OfferId == nil || *ch.Changes[0].OfferId != "of_b" || ch.Changes[0].FromValue != nil ||
		ch.Changes[0].Reason.Code != "first_leader" || !ch.Changes[0].Reason.Untrusted ||
		ch.Changes[0].Reason.Params["to"] != "Lessor B" || ch.Changes[0].SnapshotBefore != nil ||
		ch.Changes[0].SnapshotAfter != 42 || !ch.HasMore || ch.NextBefore != 7 {
		t.Fatalf("changes = %+v", ch)
	}

	// Error mapping: no-oracle 404, invalid 400, internal 500 with generic body.
	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{"unknown model", market.ErrUnknownModel, http.StatusNotFound, apierr.CodeInternal},
		{"not found", market.ErrNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"invalid", market.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal},
		{"internal", errors.New("boom secret"), http.StatusInternalServerError, apierr.CodeInternal},
	}
	for _, tc := range cases {
		svc.boardErr = tc.err
		status, body, _ = env.do(t, http.MethodGet, "/v1/market/models/DeepSeek-V4.1-Flash/board")
		if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode || strings.Contains(string(body), "boom secret") {
			t.Fatalf("%s board: status=%d body=%s", tc.name, status, body)
		}
	}
	svc.boardErr = nil
	svc.evidenceErr = market.ErrNotFound
	status, body, _ = env.do(t, http.MethodGet, "/v1/market/offers/of_foreign/evidence")
	if status != http.StatusNotFound || strings.Contains(string(body), "of_foreign") {
		t.Fatalf("foreign evidence status=%d body=%s", status, body)
	}
	svc.evidenceErr = nil
	svc.graphErr = market.ErrUnknownModel
	status, body, _ = env.do(t, http.MethodGet, "/v1/market/models/Bad/graph")
	if status != http.StatusNotFound {
		t.Fatalf("unknown graph status=%d body=%s", status, body)
	}
	svc.graphErr = nil
	svc.changesErr = market.ErrInvalidInput
	status, body, _ = env.do(t, http.MethodGet, "/v1/market/models/DeepSeek-V4.1-Flash/changes?limit=999")
	if status != http.StatusBadRequest {
		t.Fatalf("invalid changes status=%d body=%s", status, body)
	}
	svc.changesErr = nil

	// Every new route is protected: unsigned requests are 401 before the handler.
	for _, path := range []string{
		"/v1/market/models/DeepSeek-V4.1-Flash/board",
		"/v1/market/models/DeepSeek-V4.1-Flash/graph",
		"/v1/market/offers/of_b/evidence",
		"/v1/market/models/DeepSeek-V4.1-Flash/changes",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("unsigned %s status=%d body=%s, want 401", path, rec.Code, rec.Body.String())
		}
	}
}

func strPtrMarket(s string) *string { return &s }

// marketStoreStub is a minimal market.Store for the end-to-end handler
// JSON-leak test.
type marketStoreStub struct {
	region      string
	snapshots   []market.Snapshot
	deployments []perf.OfferDeployment
	contracts   []market.WalletContract
	samples     []market.Sample
	changes     []market.ChangeRow
	providers   []market.OfferProviderRow
}

func (s *marketStoreStub) WalletRegion(context.Context, string) (string, error) {
	return s.region, nil
}
func (s *marketStoreStub) LatestSnapshots(_ context.Context, q market.SnapshotQuery) ([]market.Snapshot, error) {
	var out []market.Snapshot
	for _, snap := range s.snapshots {
		if q.RecipeID != "" && snap.RecipeID != q.RecipeID {
			continue
		}
		out = append(out, snap)
	}
	return out, nil
}
func (s *marketStoreStub) ActiveDeployments(context.Context, time.Time) ([]perf.OfferDeployment, error) {
	return s.deployments, nil
}
func (s *marketStoreStub) WalletContracts(context.Context, market.WalletContractsQuery) ([]market.WalletContract, error) {
	return s.contracts, nil
}
func (s *marketStoreStub) OfferSamples(context.Context, market.OfferSamplesQuery) ([]market.Sample, error) {
	return s.samples, nil
}
func (s *marketStoreStub) BoardChanges(context.Context, market.BoardChangesQuery) ([]market.ChangeRow, error) {
	return s.changes, nil
}
func (s *marketStoreStub) OfferProviders(context.Context, market.OfferProvidersQuery) ([]market.OfferProviderRow, error) {
	return s.providers, nil
}
func (s *marketStoreStub) ResolveOfferFromSamples(context.Context, string, string) (*market.OfferMetaRow, error) {
	return nil, nil
}

func TestMarketHandlerJSONHasNoInternalIDsAndUntrustedNames(t *testing.T) {
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	recipe, err := cat.Recipe("rc-12")
	if err != nil {
		t.Fatal(err)
	}
	offerID := perf.OfferID("cn-gd", recipe.RecipeID, "u_owner_supersecret")
	dep1 := "pd_secret1"
	dep2 := "pd_secret2"
	board := perf.Board{
		Region: "cn-gd", RecipeID: recipe.RecipeID, Model: recipe.Model, RequestType: "chat",
		ComputedAt: now.Add(-time.Minute), WindowStart: now.Add(-24*time.Hour - time.Minute),
		SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
		Leader: offerID, Best: []string{offerID}, Price: perf.PriceView{Amount: "0.004400", Currency: "CNY"},
		Offers: []perf.BoardOffer{{
			OfferID: offerID, NodeClasses: "l40s-48g", OwnerID: "u_owner_supersecret",
			ProviderName: "Lessor <B>", Deployments: []string{dep1, dep2},
			NodeCount: 2, NodesUp: 2, State: "ranked", Status: "up", StatusSince: now.Add(-time.Hour),
			Ranks: map[string]int{"answer_time": 1}, Rounds: 288, Checks: 288, Failures: 0,
			TypicalMS: int64PtrMarket(7900), SlowCaseMS: int64PtrMarket(11200), FirstWordMS: int64PtrMarket(410),
			SpeedTokS: "41.2", SuccessPct: "100.0", LastCheckAt: now.Add(-30 * time.Second),
		}},
		Pairs: []perf.PairView{},
	}
	store := &marketStoreStub{
		region: "cn-gd",
		snapshots: []market.Snapshot{{
			ID: 42, RecipeID: recipe.RecipeID, ComputedAt: board.ComputedAt,
			SettingsVersion: board.SettingsVersion, Board: board,
		}},
		deployments: []perf.OfferDeployment{
			{DeploymentID: dep1, NodeID: "nd_secret1", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: recipe.RecipeID, Model: recipe.Model, OwnerID: "u_owner_supersecret", ProviderName: "Lessor <B>", Sellable: true, HealthKnown: true, HealthUp: true},
			{DeploymentID: dep2, NodeID: "nd_secret2", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: recipe.RecipeID, Model: recipe.Model, OwnerID: "u_owner_supersecret", ProviderName: "Lessor <B>", Sellable: true, HealthKnown: true, HealthUp: true},
		},
		samples: []market.Sample{
			{ID: 1, RoundAt: now.Add(-time.Minute), StartedAt: now.Add(-time.Minute), DeploymentID: dep1, Outcome: "ok", FirstTokenMS: int64PtrMarket(100), TotalMS: int64PtrMarket(900)},
			{ID: 2, RoundAt: now.Add(-time.Minute), StartedAt: now.Add(-time.Minute), DeploymentID: dep2, Outcome: "timeout"},
		},
		changes: []market.ChangeRow{{
			ID: 5, At: now, RecipeID: recipe.RecipeID, Kind: "leader_changed", OfferID: &offerID, ToValue: &offerID,
			ReasonCode: "first_leader", ReasonText: "Lessor <B> is the first recommended provider on this board.",
			ReasonParams: map[string]string{"to": "Lessor <B>"}, SnapshotAfter: 42,
		}},
		providers: []market.OfferProviderRow{{
			OfferID: offerID, RecipeID: recipe.RecipeID, DisplayName: "Lessor <B>", Platform: false,
		}},
	}
	svc, err := market.NewService(store, cat, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	env := newMarketTestEnv(t, svc)

	boardStatus, boardBody, _ := env.do(t, http.MethodGet, "/v1/market/models/"+recipe.Model+"/board")
	graphStatus, graphBody, _ := env.do(t, http.MethodGet, "/v1/market/models/"+recipe.Model+"/graph")
	evStatus, evBody, _ := env.do(t, http.MethodGet, "/v1/market/offers/"+offerID+"/evidence")
	chStatus, chBody, _ := env.do(t, http.MethodGet, "/v1/market/models/"+recipe.Model+"/changes")
	for name, item := range map[string]struct {
		status int
		body   []byte
	}{
		"board": {boardStatus, boardBody}, "graph": {graphStatus, graphBody},
		"evidence": {evStatus, evBody}, "changes": {chStatus, chBody},
	} {
		if item.status != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", name, item.status, item.body)
		}
		for _, secret := range []string{"pd_secret", "nd_secret", "u_owner_supersecret"} {
			if bytes.Contains(item.body, []byte(secret)) {
				t.Errorf("%s response leaks %q: %s", name, secret, item.body)
			}
		}
	}
	var boardResp api.MarketBoardResponse
	if err := json.Unmarshal(boardBody, &boardResp); err != nil {
		t.Fatal(err)
	}
	var rc12 *api.MarketBoardVariant
	for i := range boardResp.Variants {
		if boardResp.Variants[i].RecipeId == recipe.RecipeID {
			rc12 = &boardResp.Variants[i]
		}
	}
	if rc12 == nil || len(rc12.Rows) != 1 || !rc12.Rows[0].Provider.Untrusted || rc12.Rows[0].Provider.Text != "Lessor <B>" {
		t.Fatalf("board response = %s", boardBody)
	}
	var evResp api.MarketEvidenceResponse
	if err := json.Unmarshal(evBody, &evResp); err != nil {
		t.Fatal(err)
	}
	if len(evResp.Checks) != 2 || evResp.Checks[0].Node != "node 1" || evResp.Checks[1].Node != "node 2" || !evResp.Provider.Untrusted {
		t.Fatalf("evidence response = %s", evBody)
	}
	var chResp api.MarketChangesResponse
	if err := json.Unmarshal(chBody, &chResp); err != nil {
		t.Fatal(err)
	}
	if len(chResp.Changes) != 1 || !chResp.Changes[0].Reason.Untrusted || chResp.Changes[0].Id != "bc_5" {
		t.Fatalf("changes response = %s", chBody)
	}

	// A valid offer id from another region is a generic 404.
	foreign := perf.OfferID("cn-bj", recipe.RecipeID, "u_owner_supersecret")
	status, body, _ := env.do(t, http.MethodGet, "/v1/market/offers/"+foreign+"/evidence")
	if status != http.StatusNotFound || strings.Contains(string(body), foreign) {
		t.Fatalf("foreign offer status=%d body=%s", status, body)
	}
}

func int64PtrMarket(v int64) *int64 { return &v }
