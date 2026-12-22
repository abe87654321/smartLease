package security

// SI-42 (IMPLEMENTATION.md §7): the B4-04 user-run benchmarks (C-6) and
// market-data feed (C-7) hold their invariants:
//
//   (a) the benchmark RECORD is immutable: no UPDATE/DELETE statement for
//       the benchmarks (or market_price_refs) table exists anywhere in
//       db/queries — a correction is a NEW row; the submission row is the
//       only mutable one (guarded one-way status updates);
//   (b) the B4 runner and feed execute NOTHING: internal/benchmarks and
//       internal/marketdata import no execution or network packages (no
//       model download, no container, no scraping, no API keys, no
//       network — the default config is the embedded seed fixture);
//   (c) market_price_refs is reference data ONLY: the ONLY sql readers are
//       db/queries/marketdata.sql and db/queries/comparison.sql, and the
//       billing package references neither the table nor the marketdata
//       (nor benchmarks) package;
//   (d) the C-6 target gate is no-oracle: an unknown node, a cross-region
//       node and a node the acting principal does not own are the SAME
//       ErrNodeNotFound sentinel (404 generic "not found" at the handler),
//       a missing wallet is the SAME no-oracle 404 family, and owner
//       submissions cite the owner while platform-node submissions are
//       open to any agent in the wallet's region (source = platform|owner
//       is SERVER-derived);
//   (e) the C-6 write stays signed + Idempotency-Key (hard rule 9; the
//       SI-13 middleware pins replay/409 for every /v1 write this route
//       included) with a handler-level defence in depth, and the
//       benchmark.submitted / benchmark.recorded events + audit rows are
//       written in the SAME transactions as the rows they describe;
//   (f) the C-7 public read is credential-free (the public-route table,
//       the OpenAPI security: [] and the SI-04 expectedPublic map agree),
//       region-scoped (required + registered region, else the existing
//       catalog 400) and every row's source is external text labelled
//       untrusted (hard rule 7).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/marketdata"
	"github.com/ql/compute-lease/internal/region"
)

// si42Read reads a repository file (local alias of the shared pattern).
func si42Read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// --- (a) immutability -------------------------------------------------------

// SI-42(a): no UPDATE/DELETE for the append-only tables (the regex is
// word-anchored: UPDATE benchmark_submissions never matches "benchmarks").
func TestSec_SI42_AppendOnlyBenchmarkAndMarketTables(t *testing.T) {
	benchUpdate := regexp.MustCompile(`(?i)\bUPDATE\s+benchmarks\b`)
	benchDelete := regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+benchmarks\b`)
	marketUpdate := regexp.MustCompile(`(?i)\bUPDATE\s+market_price_refs\b`)
	marketDelete := regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+market_price_refs\b`)

	entries, err := os.ReadDir(filepath.Join("..", "..", "db", "queries"))
	if err != nil {
		t.Fatalf("read db/queries: %v", err)
	}
	sawInsertBenchmarks, sawUpdateSubmissions, sawInsertMarket := false, false, false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		src, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if benchUpdate.Match(src) {
			t.Errorf("%s: UPDATE benchmarks exists — the record is append-only", e.Name())
		}
		if benchDelete.Match(src) {
			t.Errorf("%s: DELETE FROM benchmarks exists — the record is append-only", e.Name())
		}
		if marketUpdate.Match(src) || marketDelete.Match(src) {
			t.Errorf("%s: UPDATE/DELETE market_price_refs exists — versions are immutable", e.Name())
		}
		if strings.Contains(string(src), "INSERT INTO benchmarks") {
			sawInsertBenchmarks = true
		}
		if strings.Contains(string(src), "UPDATE benchmark_submissions") {
			sawUpdateSubmissions = true
		}
		if strings.Contains(string(src), "INSERT INTO market_price_refs") {
			sawInsertMarket = true
		}
	}
	if !sawInsertBenchmarks || !sawUpdateSubmissions || !sawInsertMarket {
		t.Fatalf("pin found nothing to check: insert-benchmarks=%v update-submissions=%v insert-market=%v",
			sawInsertBenchmarks, sawUpdateSubmissions, sawInsertMarket)
	}
}

// --- (b) no execution, no network --------------------------------------------

// SI-42(b): the stub runner and the seed feed make no I/O beyond the
// embedded fixture — no execution or network imports in the packages.
func TestSec_SI42_StubFeedNoExecutionNoNetwork(t *testing.T) {
	forbidden := []string{
		`"os"`, `"os/exec"`, `"net"`, `"net/http"`, `"syscall"`,
	}
	for _, dir := range []string{"internal/benchmarks", "internal/marketdata"} {
		entries, err := os.ReadDir(filepath.Join("..", "..", dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		found := false
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			found = true
			src, err := os.ReadFile(filepath.Join("..", "..", dir, e.Name()))
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, e.Name(), err)
			}
			for _, bad := range forbidden {
				if strings.Contains(string(src), bad) {
					t.Errorf("%s/%s imports %s — the B4 stub/seed is no-execution, no-network", dir, e.Name(), bad)
				}
			}
		}
		if !found {
			t.Fatalf("no source files in %s (the pin found nothing to check)", dir)
		}
	}
	// The deployment wiring uses the stubs explicitly (the composition
	// root is the only place that could swap in a real runner/source).
	server := si42Read(t, "cmd/api/server.go")
	if !strings.Contains(server, "benchmarks.NewStubRunner()") {
		t.Error("server.go: the API must wire benchmarks.NewStubRunner (the B4 no-execution runner)")
	}
	worker := si42Read(t, "cmd/worker/main.go")
	if !strings.Contains(worker, "marketdata.NewSeedSource()") {
		t.Error("worker main.go: the marketdata.import tick must use marketdata.NewSeedSource (the B4 embedded fixture)")
	}
}

// --- (g) exact decimals only ----------------------------------------------------

// SI-42(g): the C-6/C-7 packages carry EXACT DECIMALS ONLY — no float32 or
// float64 anywhere in the package sources (hard rule 1: money/measurement
// figures are decimal strings end to end — the submission/record columns,
// the market_price_refs prices and every service input/output). The pin is
// case-insensitive so the lossy decimal.Float64()/Float32() conversions are
// forbidden too, and json.Number is banned (a JSON-decoded number would be
// float64-typed in Go). The embedded-fixture decode targets are string-typed
// (the fixture prices never become floats before decimal.NewFromString).
//
// The WIRE display of the catalog Benchmark's decode_tok_s/ttft_ms as JSON
// numbers is the A0-frozen catalog shape (the api.Benchmark schema is frozen
// since A0 — additive-only), whose lossless exact-string replacement is a
// next-API-version decision (DECISIONS B4-05): this pin covers the B4
// packages, where the exact decimals never leave.
func TestSec_SI42_NoFloatInBenchmarksAndMarketData(t *testing.T) {
	forbidden := []string{"float32", "float64", "json.Number"}
	for _, dir := range []string{"internal/benchmarks", "internal/marketdata"} {
		entries, err := os.ReadDir(filepath.Join("..", "..", dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		found := false
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			found = true
			src, err := os.ReadFile(filepath.Join("..", "..", dir, e.Name()))
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, e.Name(), err)
			}
			lower := strings.ToLower(string(src))
			for _, bad := range forbidden {
				if strings.Contains(lower, strings.ToLower(bad)) {
					t.Errorf("%s/%s carries %s — the B4 packages are exact-decimal only (hard rule 1)", dir, e.Name(), bad)
				}
			}
		}
		if !found {
			t.Fatalf("no source files in %s (the pin found nothing to check)", dir)
		}
	}
	// The embedded-fixture decode targets are string-typed: the fixture's
	// prices are decoded as exact decimal STRINGS (decimal.NewFromString in
	// SeedSource.Fetch), never as numbers. The backtick-delimited json tags
	// are matched with the tick built up (a raw string cannot carry a
	// backtick).
	seed := si42Read(t, "internal/marketdata/seed.go")
	tick := "`"
	for _, field := range []string{
		"PriceIn1K\\s+string\\s+" + tick + `json:"price_in_1k"` + tick,
		"PriceOut1K\\s+string\\s+" + tick + `json:"price_out_1k"` + tick,
	} {
		if !regexp.MustCompile(field).MatchString(seed) {
			t.Errorf("seed.go: the fixture field must stay string-typed (pattern %s)", field)
		}
	}
}

// --- (c) reference data only -------------------------------------------------

// SI-42(c): billing never touches market data or benchmarks — the ONLY sql
// readers of market_price_refs are the feed and the comparison report.
func TestSec_SI42_BillingNeverReadsReferenceData(t *testing.T) {
	// The sql reader set.
	entries, err := os.ReadDir(filepath.Join("..", "..", "db", "queries"))
	if err != nil {
		t.Fatalf("read db/queries: %v", err)
	}
	readers := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		src, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if strings.Contains(string(src), "market_price_refs") {
			readers[e.Name()] = true
		}
	}
	if len(readers) != 2 || !readers["marketdata.sql"] || !readers["comparison.sql"] {
		t.Fatalf("market_price_refs readers = %v, want exactly [comparison.sql marketdata.sql]", readers)
	}

	// The billing package: no reference to the table or the feed packages.
	entries, err = os.ReadDir(filepath.Join("..", "..", "internal", "billing"))
	if err != nil {
		t.Fatalf("read internal/billing: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		found = true
		src, err := os.ReadFile(filepath.Join("..", "..", "internal", "billing", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, bad := range []string{
			"market_price_refs",
			`"github.com/ql/compute-lease/internal/marketdata"`,
			`"github.com/ql/compute-lease/internal/benchmarks"`,
		} {
			if strings.Contains(string(src), bad) {
				t.Errorf("internal/billing/%s references %s — billing reads only the signed contract's pinned prices", e.Name(), bad)
			}
		}
	}
	if !found {
		t.Fatal("no source files in internal/billing (the pin found nothing to check)")
	}
}

// --- (d) no-oracle consent gate ------------------------------------------------

type si42BenchStore struct {
	node         *benchmarks.NodeRef
	walletRegion string
	walletOwner  string
	submissions  map[string]benchmarks.Submission
	records      []benchmarks.Record
	events       []string
}

func newSI42BenchStore() *si42BenchStore {
	return &si42BenchStore{
		node:         &benchmarks.NodeRef{ID: "nd_1", RegionID: "cn-gd", OwnerID: "", NodeClass: "l40s-48g", Status: "available"},
		walletRegion: "cn-gd",
		walletOwner:  "u_1",
		submissions:  map[string]benchmarks.Submission{},
	}
}

func (s *si42BenchStore) GetBenchmarkNode(_ context.Context, nodeID string) (benchmarks.NodeRef, error) {
	if s.node == nil || s.node.ID != nodeID {
		return benchmarks.NodeRef{}, benchmarks.ErrNodeNotFound
	}
	return *s.node, nil
}
func (s *si42BenchStore) GetWalletRegion(_ context.Context, _ string) (string, error) {
	if s.walletRegion == "" {
		return "", benchmarks.ErrWalletNotFound
	}
	return s.walletRegion, nil
}
func (s *si42BenchStore) GetWalletOwner(_ context.Context, _ string) (string, error) {
	if s.walletRegion == "" {
		return "", benchmarks.ErrWalletNotFound
	}
	return s.walletOwner, nil
}
func (s *si42BenchStore) SubmitBenchmark(_ context.Context, p benchmarks.SubmitParams) (benchmarks.Submission, error) {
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
func (s *si42BenchStore) MarkValidated(_ context.Context, id string, at time.Time) error {
	sub, ok := s.submissions[id]
	if !ok || sub.Status != benchmarks.StatusSubmitted {
		return benchmarks.ErrSubmissionNotPending
	}
	sub.Status = benchmarks.StatusValidated
	sub.UpdatedAt = at
	s.submissions[id] = sub
	return nil
}
func (s *si42BenchStore) RecordBenchmark(_ context.Context, p benchmarks.RecordParams) (benchmarks.Record, error) {
	sub, ok := s.submissions[p.SubmissionID]
	if !ok {
		return benchmarks.Record{}, benchmarks.ErrSubmissionNotPending
	}
	sub.Status = benchmarks.StatusRecorded
	s.submissions[p.SubmissionID] = sub
	s.records = append(s.records, p.Record)
	s.events = append(s.events, "benchmark.recorded")
	return p.Record, nil
}
func (s *si42BenchStore) MarkRejected(_ context.Context, id string, reason benchmarks.RejectReason, at time.Time) error {
	sub, ok := s.submissions[id]
	if !ok {
		return benchmarks.ErrSubmissionNotPending
	}
	sub.Status = benchmarks.StatusRejected
	sub.RejectReason = string(benchmarks.NormaliseRejectReason(reason))
	sub.UpdatedAt = at
	s.submissions[id] = sub
	return nil
}
func (s *si42BenchStore) ListBenchmarkRecords(_ context.Context) ([]benchmarks.Record, error) {
	return append([]benchmarks.Record(nil), s.records...), nil
}

type si42Catalog struct{}

func (si42Catalog) Recipe(id string) (benchmarks.Recipe, error) {
	if id != "rc-20" {
		return benchmarks.Recipe{}, benchmarks.ErrInvalidInput
	}
	return benchmarks.Recipe{
		RecipeID: "rc-20", Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
		EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
		CtxIn: 32768, MemRequiredGB: decimal.NewFromInt(32),
	}, nil
}
func (si42Catalog) NodeClassKnown(c string) bool { return c == "l40s-48g" }
func (si42Catalog) CatalogMethods() map[string]struct{} {
	return map[string]struct{}{"vllm-bench-serving": {}}
}

func si42Input() benchmarks.SubmitInput {
	return benchmarks.SubmitInput{
		AgentID: "ag_1", WalletID: "w_1", NodeID: "nd_1", NodeClass: "l40s-48g",
		RecipeID: "rc-20", Method: "vllm-bench-serving", CtxIn: 32768,
		DecodeTokS: "64.5", TtftMs: "690",
	}
}

func si42Service(t *testing.T, store *si42BenchStore) *benchmarks.Service {
	t.Helper()
	svc, err := benchmarks.NewService(store, benchmarks.NewStubRunner(), func() time.Time {
		return time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// SI-42(d): the SAME no-oracle sentinel for unknown / cross-region /
// foreign-owned nodes and the missing wallet; the consent rule (owner node
// = the owner's own wallet; platform node = any agent in the region) and
// the source rule: every C-6 agent submission is source=owner
// (submitter-asserted, excluded from routing by B5-02), NEVER
// source=platform — the platform source is reserved for platform
// seed/operator-measured records.
func TestSec_SI42_BenchmarkNoOracleConsentGate(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		mutate  func(*si42BenchStore)
		wantErr error
	}{
		"unknown node": {
			mutate:  func(s *si42BenchStore) { s.node = nil },
			wantErr: benchmarks.ErrNodeNotFound,
		},
		"cross-region node": {
			mutate:  func(s *si42BenchStore) { s.walletRegion = "us-east" },
			wantErr: benchmarks.ErrNodeNotFound,
		},
		"node owned by another user": {
			mutate: func(s *si42BenchStore) {
				s.node = &benchmarks.NodeRef{ID: "nd_1", RegionID: "cn-gd", OwnerID: "u_other", NodeClass: "l40s-48g", Status: "available"}
				s.walletOwner = "u_1"
			},
			wantErr: benchmarks.ErrNodeNotFound,
		},
		"missing wallet row": {
			mutate:  func(s *si42BenchStore) { s.walletRegion = "" },
			wantErr: benchmarks.ErrWalletNotFound,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := newSI42BenchStore()
			tc.mutate(store)
			_, err := si42Service(t, store).Submit(ctx, si42Catalog{}, si42Input())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v (no oracle — the SAME sentinel)", err, tc.wantErr)
			}
			if len(store.submissions) != 0 || len(store.events) != 0 {
				t.Fatalf("a gated-out submission must write nothing: subs=%d events=%v", len(store.submissions), store.events)
			}
		})
	}

	// Owner consent: the acting wallet's owner IS the node owner.
	owner := newSI42BenchStore()
	owner.node = &benchmarks.NodeRef{ID: "nd_1", RegionID: "cn-gd", OwnerID: "u_9", NodeClass: "l40s-48g", Status: "available"}
	owner.walletOwner = "u_9"
	res, err := si42Service(t, owner).Submit(ctx, si42Catalog{}, si42Input())
	if err != nil || res.Rejected || res.Record == nil {
		t.Fatalf("owner submission: err=%v res=%+v, want recorded", err, res)
	}
	if res.Submission.OwnerID != "u_9" || res.Record.Source != benchmarks.SourceOwner || res.Record.NodeID != "nd_1" {
		t.Fatalf("owner citation = sub.%+v rec.source=%q node=%q, want owner u_9 / owner / nd_1",
			res.Submission, res.Record.Source, res.Record.NodeID)
	}

	// Platform node: any agent in the region may submit, but the record is
	// still agent-submitted/unverified -> source=owner (NEVER platform).
	platform := newSI42BenchStore()
	res, err = si42Service(t, platform).Submit(ctx, si42Catalog{}, si42Input())
	if err != nil || res.Rejected || res.Record == nil {
		t.Fatalf("platform submission: err=%v res=%+v, want recorded", err, res)
	}
	if res.Submission.OwnerID != "" || res.Record.Source != benchmarks.SourceOwner {
		t.Fatalf("platform-node submission citation = sub.%+v source=%q, want no owner / owner (submitter-asserted)", res.Submission, res.Record.Source)
	}
	benchSvc := si35FuncBody(si42Read(t, "internal/benchmarks/benchmarks.go"), "func (s *Service) Submit(")
	if benchSvc == "" {
		t.Fatal("benchmarks.go: Service.Submit missing")
	}
	if strings.Contains(benchSvc, "source := SourcePlatform") || strings.Contains(benchSvc, "source = SourcePlatform") {
		t.Fatal("Service.Submit must never label an agent submission source=platform")
	}
	merge := si35FuncBody(si42Read(t, "cmd/api/router_store.go"), "func mergeRankingBenchmarks(")
	if merge == "" || !strings.Contains(merge, "rec.Source == benchmarks.SourceOwner") {
		t.Fatal("mergeRankingBenchmarks must skip source=owner records (B5-02) so agent submissions cannot steer routing")
	}

	// Handler mapping: the no-oracle sentinels are the SAME 404 with a
	// generic detail (never the sentinel text); invalid input is a 400.
	handler := si42Read(t, "cmd/api/benchmarks.go")
	mapBody := si40Flat(si35FuncBody(handler, "func mapBenchmarkError("))
	nfCase := strings.Index(mapBody, "benchmarks.ErrNodeNotFound")
	nfMap := strings.Index(mapBody, "http.StatusNotFound")
	if nfCase < 0 || nfMap < 0 || nfCase > nfMap ||
		!strings.Contains(mapBody[nfCase:], `apierr.New(apierr.CodeInternal, "not found")`) {
		t.Error("mapBenchmarkError: ErrNodeNotFound/ErrWalletNotFound must map to a generic 404 (no oracle)")
	}
	inCase := strings.Index(mapBody, "benchmarks.ErrInvalidInput")
	inMap := strings.Index(mapBody, "badRequest(")
	if inCase < 0 || inMap < 0 {
		t.Error("mapBenchmarkError: ErrInvalidInput must map to a 400 input error")
	}
}

// --- (e) handler gate + events/audit in-transaction -----------------------------

// SI-42(e): the C-6 write is principal -> scope -> Idempotency-Key -> body
// (hard rule 9, with SI-13's middleware owning the replay/409 semantics),
// and the events + audit rows share the rows' transactions.
func TestSec_SI42_BenchmarkHandlerGateAndInTxEvents(t *testing.T) {
	handler := si42Read(t, "cmd/api/benchmarks.go")
	body := si40Flat(si35FuncBody(handler, "func (s *apiServer) RunBenchmark("))
	authIdx := strings.Index(body, "auth.PrincipalFromContext(")
	scopeIdx := strings.Index(body, `hasScope(p.Scopes, "lease")`)
	idemIdx := strings.Index(body, "params.IdempotencyKey")
	nilSvcIdx := strings.Index(body, "s.benchmarks == nil")
	bodyIdx := strings.Index(body, "decodeJSON(r, &req)")
	submitIdx := strings.Index(body, "s.benchmarks.Submit(")
	if authIdx < 0 || scopeIdx < 0 || idemIdx < 0 || nilSvcIdx < 0 || bodyIdx < 0 || submitIdx < 0 ||
		authIdx > scopeIdx || scopeIdx > idemIdx || idemIdx > nilSvcIdx || nilSvcIdx > bodyIdx || bodyIdx > submitIdx {
		t.Fatalf("RunBenchmark gate order wrong: auth=%d scope=%d idem=%d nil=%d body=%d submit=%d",
			authIdx, scopeIdx, idemIdx, nilSvcIdx, bodyIdx, submitIdx)
	}
	if !strings.Contains(body, "apierr.CodeIdempotencyKeyRequired") {
		t.Error("the handler-level Idempotency-Key check (defence in depth) is missing")
	}
	// The OpenAPI operation carries the Idempotency-Key parameter and is
	// NOT a public route (no operation-level security: []).
	openapi := si42Read(t, "api/openapi.yaml")
	i := strings.Index(openapi, "/v1/benchmarks/run:")
	if i < 0 {
		t.Fatal("openapi.yaml: /v1/benchmarks/run missing")
	}
	seg := openapi[i : i+1500]
	if !strings.Contains(seg, `'#/components/parameters/IdempotencyKey'`) {
		t.Error("/v1/benchmarks/run must carry the Idempotency-Key parameter (hard rule 9)")
	}
	if j := strings.Index(seg, "security: []"); j >= 0 && j < strings.Index(seg, "responses:") {
		t.Error("/v1/benchmarks/run must stay agent-authenticated (no public security: [])")
	}

	// The store writes the event + audit in the SAME transaction as the
	// row (submit and record).
	dbSrc := si42Read(t, "internal/db/benchmarks.go")
	type txPin struct {
		name      string
		body      string
		eventType string
	}
	pins := []txPin{
		{"submit", si35FuncBody(dbSrc, "func (s *Store) SubmitBenchmark("), "benchmark.submitted"},
		{"record", si35FuncBody(dbSrc, "func (s *Store) RecordBenchmark("), "benchmark.recorded"},
	}
	for _, pin := range pins {
		if pin.body == "" {
			t.Fatalf("db/benchmarks.go: %s function missing", pin.name)
		}
		if !strings.Contains(pin.body, "s.pool.Begin(") || !strings.Contains(pin.body, "tx.Commit(") {
			t.Errorf("%s: must be one transaction", pin.name)
		}
		evIdx := strings.Index(pin.body, "Type:      \""+pin.eventType+"\"")
		auditIdx := strings.Index(pin.body, "InsertAuditLog(")
		commitIdx := strings.Index(pin.body, "tx.Commit(")
		if evIdx < 0 || auditIdx < 0 || evIdx > auditIdx || auditIdx > commitIdx {
			t.Errorf("%s: the %s event + the audit row must be in the transaction before commit (ev=%d audit=%d commit=%d)",
				pin.name, pin.eventType, evIdx, auditIdx, commitIdx)
		}
	}

	// The market-data import shares its transaction too (event + audit).
	mkSrc := si42Read(t, "internal/db/marketdata.go")
	importTx := si35FuncBody(mkSrc, "func (s *Store) ImportMarketPriceVersion(")
	evIdx := strings.Index(importTx, "Type:      \"market_data.updated\"")
	auditIdx := strings.Index(importTx, "InsertAuditLog(")
	commitIdx := strings.Index(importTx, "tx.Commit(")
	if evIdx < 0 || auditIdx < 0 || evIdx > auditIdx || auditIdx > commitIdx {
		t.Errorf("ImportMarketPriceVersion: event + audit in-transaction pins missing (ev=%d audit=%d commit=%d)", evIdx, auditIdx, commitIdx)
	}

	// The worker tick is gated OFF by default (the nil-channel idiom: the
	// ticker exists only when MARKETDATA_IMPORT is on).
	worker := si42Read(t, "cmd/worker/main.go")
	for _, frag := range []string{
		`marketDataImportJobLockKey = "worker:marketdata.import"`,
		`var marketDataTick <-chan time.Time`,
		"if cfg.MarketDataImport {",
		`os.Getenv("MARKETDATA_IMPORT")`,
	} {
		if !strings.Contains(worker, frag) {
			t.Errorf("worker main.go missing the marketdata.import gate pin %q", frag)
		}
	}
}

// SI-42(e, runtime): a runner failure outside the allow-list terminates the
// submission as rejected with the normalised RUNNER_FAILED — free text never
// reaches the column (hard rule 7) and no record is written.
func TestSec_SI42_RejectReasonNeverFreeText(t *testing.T) {
	store := newSI42BenchStore()
	svc, err := benchmarks.NewService(store, si42BoomRunner{}, func() time.Time {
		return time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Submit(context.Background(), si42Catalog{}, si42Input())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if !res.Rejected || res.Submission.RejectReason != string(benchmarks.RejectRunnerFailed) {
		t.Fatalf("result = %+v, want rejected/RUNNER_FAILED (normalised)", res)
	}
	if strings.Contains(res.Submission.RejectReason, "secret") ||
		res.Submission.RejectReason == "boom: secret internal detail" {
		t.Fatalf("rejection carries runner detail: %q", res.Submission.RejectReason)
	}
	if len(store.records) != 0 {
		t.Fatalf("a rejected submission wrote %d records", len(store.records))
	}
}

type si42BoomRunner struct{}

func (si42BoomRunner) Run(context.Context, benchmarks.RunInput) (benchmarks.RunResult, error) {
	return benchmarks.RunResult{}, errors.New("boom: secret internal detail")
}

// --- (f) public market-data read --------------------------------------------------

// SI-42(f): the public route is in the bearer-exempt table (and NOT the
// C-6 write), the OpenAPI declares security: [], the handler requires the
// region and maps an unknown region to the existing catalog 400, and every
// entry's source is a Note with untrusted: true (hard rule 7).
func TestSec_SI42_MarketDataPublicRouteUntrustedSource(t *testing.T) {
	middleware := si42Read(t, "internal/auth/middleware.go")
	table := si35FuncBody(middleware, "var bearerExemptV1Routes = map[string]struct{}{")
	if table == "" {
		t.Fatal("middleware.go: bearerExemptV1Routes missing")
	}
	if !strings.Contains(table, `"GET /v1/catalog/market-data"`) {
		t.Error("bearerExemptV1Routes must include GET /v1/catalog/market-data")
	}
	if strings.Contains(table, "/v1/benchmarks/run") {
		t.Error("POST /v1/benchmarks/run must stay behind agent auth (not bearer-exempt)")
	}

	openapi := si42Read(t, "api/openapi.yaml")
	i := strings.Index(openapi, "/v1/catalog/market-data:")
	if i < 0 {
		t.Fatal("openapi.yaml: /v1/catalog/market-data missing")
	}
	seg := openapi[i : i+800]
	if j := strings.Index(seg, "security: []"); j < 0 || j > strings.Index(seg, "responses:") {
		t.Error("/v1/catalog/market-data must declare security: [] (public read)")
	}

	handler := si42Read(t, "cmd/api/marketdata.go")
	body := si40Flat(si35FuncBody(handler, "func (s *apiServer) GetMarketDataCatalog("))
	reqIdx := strings.Index(body, `"region is required"`)
	unknownIdx := strings.Index(body, "marketdata.ErrUnknownRegion")
	unknownMap := strings.Index(body, `"unknown region: "`)
	if reqIdx < 0 || unknownIdx < 0 || unknownMap < 0 || unknownIdx > unknownMap {
		t.Errorf("handler region gate pins missing (required=%d unknown=%d map=%d)", reqIdx, unknownIdx, unknownMap)
	}
	if !strings.Contains(body, "api.Note{Untrusted: true, Text: ref.Source}") {
		t.Error("every market-data entry's source must be api.Note{Untrusted: true} (hard rule 7)")
	}

	// Runtime: the service gates the region BEFORE any store access.
	store := &si42MarketStore{}
	svc, err := marketdata.NewService(region.DefaultRegistry(), store, func() time.Time {
		return time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListLatestForRegion(context.Background(), "xx-nowhere"); !errors.Is(err, marketdata.ErrUnknownRegion) {
		t.Fatalf("ListLatestForRegion(unknown) = %v, want ErrUnknownRegion (the catalog 400)", err)
	}
	if store.listCalls != 0 {
		t.Fatalf("an unknown region must not reach the store (calls=%d)", store.listCalls)
	}
}

type si42MarketStore struct {
	listCalls int
}

func (s *si42MarketStore) ImportMarketPriceVersion(context.Context, marketdata.ImportParams) (marketdata.ImportResult, error) {
	return marketdata.ImportResult{}, nil
}
func (s *si42MarketStore) ListLatestForRegion(_ context.Context, _ string) ([]marketdata.PriceRef, error) {
	s.listCalls++
	return nil, nil
}
