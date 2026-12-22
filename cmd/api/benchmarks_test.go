package main

// B4-05 handler tests (the B4-04 review gap): POST /v1/benchmarks/run (C-6)
// and GET /v1/catalog/market-data (C-7) over the FULL middleware stack
// (signature auth + per-agent idempotency), following the wallet/lessor
// handler-test env pattern. Pins:
//
//   - the C-6 write gate order at the wire: 401 unsigned (the signature
//     middleware), 403 FORBIDDEN_SCOPE without the lease scope, 400
//     IDEMPOTENCY_KEY_REQUIRED without the key (hard rule 9, middleware +
//     the handler's defence in depth);
//   - the no-oracle consent gate end to end: an unknown node, a
//     cross-region node and a node the acting principal does not own all
//     return the SAME generic 404 body (byte-identical — no oracle about
//     node existence, region or ownership) and write nothing;
//   - the C-6 idempotency semantics: same key + same body replays the
//     stored 200 byte-identically (one service call), same key + different
//     body is 409 IDEMPOTENCY_KEY_REUSED (no second call);
//   - the 200 recorded shape (submission id, the immutable record with the
//     server-derived source + node citation; the A0-frozen lossy
//     decode_tok_s/ttft_ms display stays a JSON number — DECISIONS B4-05);
//   - the C-7 public read: credential-free (no bearer/signature — the
//     public-route table), region required (400), an unregistered region is
//     the existing catalog 400 with ZERO store calls (the service gates
//     before any read), and the 200 body carries version/as_of + the
//     untrusted-labelled source Note + the exact decimal price strings
//     (hard rule 1/7).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/marketdata"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
)

// benchStore is the fake benchmarks.Store behind the REAL *benchmarks.Service
// (the service's consent/region gate + the stub runner run for real; only
// the persistence seam is faked — the same pattern as the SI-42 fake, wired
// here at the handler).
type benchStore struct {
	mu            sync.Mutex
	node          *benchmarks.NodeRef
	walletRegion  string
	walletOwner   string
	submitCalls   int
	markValidated map[string]int
	markRejected  map[string]int
	submissions   map[string]benchmarks.Submission
	records       []benchmarks.Record
	events        []string
}

func newBenchStore() *benchStore {
	return &benchStore{
		node: &benchmarks.NodeRef{
			ID: "nd_1", RegionID: "cn-gd", OwnerID: "",
			NodeClass: "l40s-48g", Status: "available",
		},
		walletRegion:  "cn-gd",
		walletOwner:   "u_1",
		markValidated: map[string]int{},
		markRejected:  map[string]int{},
		submissions:   map[string]benchmarks.Submission{},
	}
}

func (s *benchStore) GetBenchmarkNode(_ context.Context, nodeID string) (benchmarks.NodeRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.node == nil || s.node.ID != nodeID {
		return benchmarks.NodeRef{}, benchmarks.ErrNodeNotFound
	}
	return *s.node, nil
}

func (s *benchStore) GetWalletRegion(_ context.Context, _ string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walletRegion == "" {
		return "", benchmarks.ErrWalletNotFound
	}
	return s.walletRegion, nil
}

func (s *benchStore) GetWalletOwner(_ context.Context, _ string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walletRegion == "" {
		return "", benchmarks.ErrWalletNotFound
	}
	return s.walletOwner, nil
}

func (s *benchStore) SubmitBenchmark(_ context.Context, p benchmarks.SubmitParams) (benchmarks.Submission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.submitCalls++
	sub := benchmarks.Submission{
		ID: p.SubmissionID, OwnerID: p.OwnerID, NodeID: p.NodeID, NodeClass: p.NodeClass,
		RecipeID: p.RecipeID, Method: p.Method, CtxIn: p.CtxIn,
		DecodeTokS: p.DecodeTokS, TtftMs: p.TtftMs,
		Status: benchmarks.StatusSubmitted, CreatedAt: p.Now, UpdatedAt: p.Now,
	}
	s.submissions[p.SubmissionID] = sub
	s.events = append(s.events, "benchmark.submitted")
	return sub, nil
}

func (s *benchStore) MarkValidated(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markValidated[id]++
	sub, ok := s.submissions[id]
	if !ok || sub.Status != benchmarks.StatusSubmitted {
		return benchmarks.ErrSubmissionNotPending
	}
	sub.Status = benchmarks.StatusValidated
	sub.UpdatedAt = at
	s.submissions[id] = sub
	return nil
}

func (s *benchStore) RecordBenchmark(_ context.Context, p benchmarks.RecordParams) (benchmarks.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub, ok := s.submissions[p.SubmissionID]
	if !ok || (sub.Status != benchmarks.StatusSubmitted && sub.Status != benchmarks.StatusValidated) {
		return benchmarks.Record{}, benchmarks.ErrSubmissionNotPending
	}
	sub.Status = benchmarks.StatusRecorded
	s.submissions[p.SubmissionID] = sub
	s.records = append(s.records, p.Record)
	s.events = append(s.events, "benchmark.recorded")
	return p.Record, nil
}

func (s *benchStore) MarkRejected(_ context.Context, id string, reason benchmarks.RejectReason, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markRejected[id]++
	sub, ok := s.submissions[id]
	if !ok || (sub.Status != benchmarks.StatusSubmitted && sub.Status != benchmarks.StatusValidated) {
		return benchmarks.ErrSubmissionNotPending
	}
	sub.Status = benchmarks.StatusRejected
	sub.RejectReason = string(benchmarks.NormaliseRejectReason(reason))
	sub.UpdatedAt = at
	s.submissions[id] = sub
	return nil
}

func (s *benchStore) ListBenchmarkRecords(_ context.Context) ([]benchmarks.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]benchmarks.Record(nil), s.records...), nil
}

func (s *benchStore) writes() (submits, events int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.submitCalls, len(s.events)
}

// marketStore is the fake marketdata.Store behind the REAL *marketdata.Service
// (the region gate runs for real; the store counts its calls so the
// unknown-region zero-store-call pin is observable).
type marketStore struct {
	mu        sync.Mutex
	listCalls int
	refs      []marketdata.PriceRef
}

func (s *marketStore) ImportMarketPriceVersion(context.Context, marketdata.ImportParams) (marketdata.ImportResult, error) {
	return marketdata.ImportResult{}, nil
}

func (s *marketStore) ListLatestForRegion(_ context.Context, _ string) ([]marketdata.PriceRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listCalls++
	return append([]marketdata.PriceRef(nil), s.refs...), nil
}

type b4TestEnv struct {
	handler http.Handler
	bench   *benchStore
	market  *marketStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
	// The read-only agent (the scope-gate test): its own key + token.
	noleasePriv ed25519.PrivateKey
}

// newB4TestEnv builds the full API handler (signature auth + idempotency
// middleware + all routes) with the REAL C-6/C-7 services over the fakes.
// The principal agent carries the lease scope; a second token (agent
// ag_b4_nolease) carries only read for the scope-gate test.
func newB4TestEnv(t *testing.T, bench *benchStore, market *marketStore) *b4TestEnv {
	t.Helper()
	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authStore := newFakeAuthStore()
	const token = "qla_b4_access_token_value"
	hash := sha256.Sum256([]byte(token))
	authStore.accessTokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
		TokenHash: hash[:], AgentID: "ag_b4", WalletID: "w_b4",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour),
		AgentPubkey: pub, AgentStatus: "active",
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const noLeaseToken = "qla_b4_nolease_access_token_value"
	hash2 := sha256.Sum256([]byte(noLeaseToken))
	authStore.accessTokens[hex.EncodeToString(hash2[:])] = auth.TokenRecord{
		TokenHash: hash2[:], AgentID: "ag_b4_nolease", WalletID: "w_b4",
		Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour),
		AgentPubkey: pub2, AgentStatus: "active",
	}

	benchSvc, err := benchmarks.NewService(bench, benchmarks.NewStubRunner(), func() time.Time { return now })
	if err != nil {
		t.Fatalf("benchmarks.NewService: %v", err)
	}
	marketSvc, err := marketdata.NewService(region.DefaultRegistry(), market, func() time.Time { return now })
	if err != nil {
		t.Fatalf("marketdata.NewService: %v", err)
	}
	h, err := newHandler(authStore, stubApprovalStore{}, stubPolicyStore{}, authStore, authStore, Config{
		AppBaseURL:     "https://app.ql.example",
		SessionSecret:  []byte("0123456789abcdef0123456789abcdef"),
		Now:            func() time.Time { return now },
		Logger:         redact.NewLogger(io.Discard, nil),
		benchmark:      benchSvc,
		marketdataFeed: marketSvc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &b4TestEnv{handler: h, bench: bench, market: market, priv: priv, token: token, agent: "ag_b4", now: now, noleasePriv: priv2}
}

// do sends a signed, bearer-authenticated POST through the full stack (the
// C-6 write is the only signed POST in this suite).
func (e *b4TestEnv) do(t *testing.T, path string, raw []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	const method = http.MethodPost
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, raw, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// doGet sends a request with NO auth headers at all (the public market-data
// read must answer; the protected benchmark write must 401).
func (e *b4TestEnv) doGet(t *testing.T, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// doUnsignedPost sends a POST with no auth headers (the signature middleware
// must reject it with 401 before any handler runs).
func (e *b4TestEnv) doUnsignedPost(t *testing.T, path string, raw []byte) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// doNoLease signs with the read-only agent (the scope gate is in the
// handler, after the middleware).
func (e *b4TestEnv) doNoLease(t *testing.T, path string, raw []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	const token = "qla_b4_nolease_access_token_value"
	sig := auth.SignRequest(e.noleasePriv, "ag_b4_nolease", "app.ql.example", http.MethodPost, path, raw, token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(http.MethodPost, path, body)
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func benchRunBody(decode, ttft string) []byte {
	return []byte(`{"node_class":"l40s-48g","recipe_id":"rc-20","method":"vllm-bench-serving","ctx_in":32768,"node_id":"nd_1","decode_tok_s":"` + decode + `","ttft_ms":"` + ttft + `"}`)
}

// TestBenchmarkRunHandlerAuthAndKeyGates pins the wire gate order: unsigned
// -> 401 (signature middleware), missing lease scope -> 403, missing
// Idempotency-Key -> 400 (the idempotency middleware — hard rule 9).
func TestBenchmarkRunHandlerAuthAndKeyGates(t *testing.T) {
	env := newB4TestEnv(t, newBenchStore(), &marketStore{})

	status, body := env.doUnsignedPost(t, "/v1/benchmarks/run", benchRunBody("64.5", "690"))
	if status != http.StatusUnauthorized {
		t.Fatalf("unsigned POST status = %d body=%s, want 401", status, body)
	}
	if !strings.Contains(string(body), "UNAUTHENTICATED") {
		t.Fatalf("unsigned body = %s, want the UNAUTHENTICATED error", body)
	}

	status, body = env.doNoLease(t, "/v1/benchmarks/run", benchRunBody("64.5", "690"), map[string]string{"Idempotency-Key": "ag_b4_nolease:k1"})
	if status != http.StatusForbidden {
		t.Fatalf("no-lease-scope POST status = %d body=%s, want 403", status, body)
	}
	if !strings.Contains(string(body), "FORBIDDEN_SCOPE") {
		t.Fatalf("no-lease-scope body = %s, want FORBIDDEN_SCOPE", body)
	}

	status, body = env.do(t, "/v1/benchmarks/run", benchRunBody("64.5", "690"), map[string]string{})
	if status != http.StatusBadRequest {
		t.Fatalf("missing Idempotency-Key status = %d body=%s, want 400", status, body)
	}
	if !strings.Contains(string(body), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("missing-key body = %s, want IDEMPOTENCY_KEY_REQUIRED", body)
	}

	if submits, _ := env.bench.writes(); submits != 0 {
		t.Fatalf("gated requests reached the service: submits=%d", submits)
	}
}

// TestBenchmarkRunHandlerNoOracle404Identical pins the consent gate end to
// end: unknown node / cross-region node / foreign-owned node all yield the
// SAME generic 404 body (byte-identical) and write nothing — no oracle
// about node existence, region or ownership (SI-42(d) at the wire).
func TestBenchmarkRunHandlerNoOracle404Identical(t *testing.T) {
	body := benchRunBody("64.5", "690")
	cases := []struct {
		name   string
		mutate func(*benchStore)
	}{
		{"unknown node", func(s *benchStore) { s.node = nil }},
		{"cross-region node", func(s *benchStore) {
			s.mu.Lock()
			s.walletRegion = "us-east"
			s.mu.Unlock()
		}},
		{"node owned by another user", func(s *benchStore) {
			s.mu.Lock()
			s.node.OwnerID = "u_other"
			s.mu.Unlock()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newBenchStore()
			tc.mutate(store)
			env := newB4TestEnv(t, store, &marketStore{})
			status, got := env.do(t, "/v1/benchmarks/run", body, map[string]string{"Idempotency-Key": "ag_b4:" + tc.name})
			if status != http.StatusNotFound {
				t.Fatalf("status = %d body=%s, want the generic 404", status, got)
			}
			const want = `{"spec_version":"1.1","error":{"code":"INTERNAL","http":404,"detail":"not found","remediation":{"untrusted":false,"options":[]}}}`
			if string(got) != want {
				t.Fatalf("404 body = %s, want the ONE generic body %s (no oracle)", got, want)
			}
			for _, leak := range []string{"us-east", "u_other", "nd_1", "region", "owner", "wallet"} {
				if strings.Contains(string(got), leak) {
					t.Fatalf("404 body leaks %q: %s", leak, got)
				}
			}
			if submits, events := store.writes(); submits != 0 || events != 0 {
				t.Fatalf("a gated submission wrote something: submits=%d events=%d", submits, events)
			}
		})
	}
}

// TestBenchmarkRunHandlerRecorded200Shape pins the successful C-6 write:
// the 200 body is the submission + the immutable record with the
// SERVER-derived source + node citation, and the A0-frozen lossy display
// (decode_tok_s/ttft_ms as JSON numbers) decodes to the submitted values.
func TestBenchmarkRunHandlerRecorded200Shape(t *testing.T) {
	store := newBenchStore()
	env := newB4TestEnv(t, store, &marketStore{})

	status, got := env.do(t, "/v1/benchmarks/run", benchRunBody("64.5", "690"), map[string]string{"Idempotency-Key": "ag_b4:shape-1"})
	if status != http.StatusOK {
		t.Fatalf("status = %d body=%s, want 200", status, got)
	}
	var resp api.BenchmarkRunResponse
	if err := json.Unmarshal(got, &resp); err != nil {
		t.Fatalf("decode 200: %v (%s)", err, got)
	}
	if resp.SpecVersion != api.N11 || !strings.HasPrefix(resp.SubmissionId, "bsm_") ||
		resp.Status != "recorded" || resp.RejectReason != nil {
		t.Fatalf("response = %+v, want the recorded result", resp)
	}
	rec := resp.Benchmark
	if rec == nil {
		t.Fatalf("recorded response has no benchmark: %s", got)
	}
	if rec.BenchmarkId == "" || !strings.HasPrefix(rec.BenchmarkId, "bm-") ||
		rec.NodeClass != "l40s-48g" || rec.RecipeId != "rc-20" || rec.CtxIn != 32768 ||
		rec.EngineVersion == nil || *rec.EngineVersion != "0.11.0" ||
		rec.Method == nil || *rec.Method != "vllm-bench-serving" ||
		rec.Source == nil || *rec.Source != "owner" ||
		rec.NodeId == nil || *rec.NodeId != "nd_1" {
		t.Fatalf("record = %+v, want the catalog-pinned record with the submitter-asserted owner source + node citation", rec)
	}
	if rec.DecodeTokS <= 0 || rec.TtftMs <= 0 ||
		abs32(rec.DecodeTokS-64.5) > 1e-3 || abs32(rec.TtftMs-690) > 1e-1 {
		t.Fatalf("display figures decode=%v ttft=%v, want ~64.5/~690 (the A0-frozen lossy display)", rec.DecodeTokS, rec.TtftMs)
	}
	if !rec.MeasuredAt.Equal(env.now) {
		t.Fatalf("measured_at = %v, want the service clock %v", rec.MeasuredAt, env.now)
	}
	// The store saw exactly one submission + the two events (submitted,
	// recorded) — nothing else.
	if submits, events := store.writes(); submits != 1 || events != 2 {
		t.Fatalf("service activity = submits %d events %d, want 1/2", submits, events)
	}
}

// TestBenchmarkRunHandlerIdempotencyReplayAndConflict pins the hard-rule-9
// semantics at the wire: same key + same body (JCS-canonical, key order
// irrelevant) replays the stored 200 byte-identically WITHOUT re-running
// the service; same key + different body is 409 IDEMPOTENCY_KEY_REUSED
// without a second run; a fresh key executes again.
func TestBenchmarkRunHandlerIdempotencyReplayAndConflict(t *testing.T) {
	store := newBenchStore()
	env := newB4TestEnv(t, store, &marketStore{})
	key := map[string]string{"Idempotency-Key": "ag_b4:run-1"}

	status, first := env.do(t, "/v1/benchmarks/run", benchRunBody("64.5", "690"), key)
	if status != http.StatusOK {
		t.Fatalf("first run status = %d body=%s", status, first)
	}

	// Same key + same body, different JSON key order: the request hash is
	// the JCS body, so this is a replay.
	reordered := []byte(`{"ttft_ms":"690","node_id":"nd_1","ctx_in":32768,"method":"vllm-bench-serving","recipe_id":"rc-20","decode_tok_s":"64.5","node_class":"l40s-48g"}`)
	status, replay := env.do(t, "/v1/benchmarks/run", reordered, key)
	if status != http.StatusOK {
		t.Fatalf("replay status = %d body=%s, want the stored 200", status, replay)
	}
	if !bytes.Equal(replay, first) {
		t.Fatalf("replay body = %s, want byte-identical stored body %s", replay, first)
	}
	if submits, _ := store.writes(); submits != 1 {
		t.Fatalf("replay re-ran the service: submits=%d, want 1", submits)
	}

	// Same key + different body: 409 IDEMPOTENCY_KEY_REUSED, no second run.
	status, conflict := env.do(t, "/v1/benchmarks/run", benchRunBody("77.25", "690"), key)
	if status != http.StatusConflict {
		t.Fatalf("body-mismatch status = %d body=%s, want 409", status, conflict)
	}
	if !strings.Contains(string(conflict), "IDEMPOTENCY_KEY_REUSED") {
		t.Fatalf("body-mismatch = %s, want IDEMPOTENCY_KEY_REUSED", conflict)
	}
	if submits, _ := store.writes(); submits != 1 {
		t.Fatalf("mismatch re-ran the service: submits=%d, want 1", submits)
	}

	// A fresh key + the original body executes again (a rerun is a new
	// request).
	status, second := env.do(t, "/v1/benchmarks/run", benchRunBody("64.5", "690"), map[string]string{"Idempotency-Key": "ag_b4:run-2"})
	if status != http.StatusOK {
		t.Fatalf("fresh-key run status = %d body=%s", status, second)
	}
	var a, b api.BenchmarkRunResponse
	if err := json.Unmarshal(first, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(second, &b); err != nil {
		t.Fatal(err)
	}
	if a.SubmissionId == b.SubmissionId {
		t.Fatalf("fresh key minted the same submission id %s", a.SubmissionId)
	}
	if submits, _ := store.writes(); submits != 2 {
		t.Fatalf("fresh-key submits=%d, want 2", submits)
	}
}

// TestMarketDataCatalogHandler pins the C-7 public read at the wire:
// credential-free, region required, the unknown-region catalog 400 with
// ZERO store calls, and the 200 shape (version/as_of + the untrusted source
// Note + the exact decimal price strings).
func TestMarketDataCatalogHandler(t *testing.T) {
	asOf := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	market := &marketStore{refs: []marketdata.PriceRef{
		{
			ID: "mpr_1", Version: 2, Source: "official-api-prices-2026-12",
			AsOf: asOf, RegionID: "cn-gd", Model: "Qwen3-32B",
			PriceIn1K: "0.000500", PriceOut1K: "0.001500", ImportedAt: asOf,
		},
		{
			ID: "mpr_2", Version: 1, Source: "official-api-prices-2026-12",
			AsOf: asOf, RegionID: "cn-gd", Model: "DeepSeek-V4.1-Flash",
			PriceIn1K: "0", PriceOut1K: "0.002000", ImportedAt: asOf,
		},
	}}
	env := newB4TestEnv(t, newBenchStore(), market)

	// Missing region: 400 (the region is required — the response is a
	// single region, hard rule 10).
	status, body := env.doGet(t, "/v1/catalog/market-data")
	if status != http.StatusBadRequest {
		t.Fatalf("missing region status = %d body=%s, want 400", status, body)
	}
	if !strings.Contains(string(body), "region is required") {
		t.Fatalf("missing-region body = %s, want 'region is required'", body)
	}

	// Unknown region: the existing catalog 400 with ZERO store calls (the
	// service gates on the region registry before any read).
	status, body = env.doGet(t, "/v1/catalog/market-data?region=xx-nowhere")
	if status != http.StatusBadRequest {
		t.Fatalf("unknown region status = %d body=%s, want 400", status, body)
	}
	if !strings.Contains(string(body), "unknown region: xx-nowhere") {
		t.Fatalf("unknown-region body = %s, want the catalog 400 citing the region", body)
	}
	market.mu.Lock()
	calls := market.listCalls
	market.mu.Unlock()
	if calls != 0 {
		t.Fatalf("unknown region reached the store: listCalls=%d, want 0", calls)
	}

	// Registered region, credential-free: the 200 body shape.
	status, body = env.doGet(t, "/v1/catalog/market-data?region=cn-gd")
	if status != http.StatusOK {
		t.Fatalf("cn-gd status = %d body=%s, want 200", status, body)
	}
	var resp api.MarketDataCatalogResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode 200: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.Region != "cn-gd" || len(resp.Entries) != 2 {
		t.Fatalf("response = %+v, want cn-gd with the two entries", resp)
	}
	e0, e1 := resp.Entries[0], resp.Entries[1]
	if e0.Model != "Qwen3-32B" || e0.PriceIn1k != "0.000500" || e0.PriceOut1k != "0.001500" ||
		e0.Version != 2 || e0.Source.Text != "official-api-prices-2026-12" || !e0.Source.Untrusted || e0.Source.Generated != nil ||
		!e0.AsOf.Equal(asOf) {
		t.Fatalf("entry 0 = %+v, want the exact-decimal citation with the untrusted source", e0)
	}
	if e1.Model != "DeepSeek-V4.1-Flash" || e1.PriceIn1k != "0" || e1.PriceOut1k != "0.002000" || e1.Version != 1 {
		t.Fatalf("entry 1 = %+v, want the per-model version + the legal zero price", e1)
	}
	// Every price is the EXACT decimal string the store carried (never a
	// re-rendered float, hard rule 1) — pin the raw bytes.
	for _, want := range []string{`"price_in_1k":"0.000500"`, `"price_out_1k":"0.001500"`, `"price_in_1k":"0"`, `"price_out_1k":"0.002000"`, `"untrusted":true`} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("200 body missing %s: %s", want, body)
		}
	}
}

func abs32(f float32) float32 {
	if f < 0 {
		return -f
	}
	return f
}
