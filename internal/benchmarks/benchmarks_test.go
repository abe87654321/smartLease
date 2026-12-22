package benchmarks

// C-6 service tests (B4-04, IMPLEMENTATION §6.20): the consent gate
// (platform node = any agent in the region; owner node = the owner's own
// wallet; everything else the SAME no-oracle sentinel), the catalog
// preconditions, the submission/record/transition flow through the
// BenchmarkRunner (the stub records without executing), and the
// allow-listed rejection normalisation (never free text — hard rule 7).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shopspring/decimal"
)

var testClock = time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)

// --- fakes -------------------------------------------------------------------

type fakeStore struct {
	mu           sync.Mutex
	node         *NodeRef
	walletRegion string
	walletOwner  string
	submissions  map[string]Submission
	records      []Record
	events       []string
	submitErr    error
	markErr      error
	recordErr    error
	rejectErr    error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		node:         &NodeRef{ID: "nd_1", RegionID: "cn-gd", OwnerID: "", NodeClass: "l40s-48g", Status: "available"},
		walletRegion: "cn-gd",
		walletOwner:  "u_1",
		submissions:  map[string]Submission{},
	}
}

func (f *fakeStore) GetBenchmarkNode(_ context.Context, nodeID string) (NodeRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.node == nil || f.node.ID != nodeID {
		return NodeRef{}, ErrNodeNotFound
	}
	n := *f.node
	return n, nil
}

func (f *fakeStore) GetWalletRegion(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.walletRegion == "" {
		return "", ErrWalletNotFound
	}
	return f.walletRegion, nil
}

func (f *fakeStore) GetWalletOwner(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.walletRegion == "" {
		return "", ErrWalletNotFound
	}
	return f.walletOwner, nil
}

func (f *fakeStore) SubmitBenchmark(_ context.Context, p SubmitParams) (Submission, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.submitErr != nil {
		return Submission{}, f.submitErr
	}
	sub := Submission{
		ID: p.SubmissionID, OwnerID: p.OwnerID, NodeID: p.NodeID, NodeClass: p.NodeClass,
		RecipeID: p.RecipeID, Method: p.Method, CtxIn: p.CtxIn,
		DecodeTokS: p.DecodeTokS, TtftMs: p.TtftMs,
		Status: StatusSubmitted, CreatedAt: p.Now, UpdatedAt: p.Now,
	}
	f.submissions[p.SubmissionID] = sub
	f.events = append(f.events, "benchmark.submitted")
	return sub, nil
}

func (f *fakeStore) MarkValidated(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.markErr != nil {
		return f.markErr
	}
	sub, ok := f.submissions[id]
	if !ok || sub.Status != StatusSubmitted {
		return ErrSubmissionNotPending
	}
	sub.Status = StatusValidated
	sub.UpdatedAt = at
	f.submissions[id] = sub
	return nil
}

func (f *fakeStore) RecordBenchmark(_ context.Context, p RecordParams) (Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recordErr != nil {
		return Record{}, f.recordErr
	}
	sub, ok := f.submissions[p.SubmissionID]
	if !ok || (sub.Status != StatusSubmitted && sub.Status != StatusValidated) {
		return Record{}, ErrSubmissionNotPending
	}
	sub.Status = StatusRecorded
	f.submissions[p.SubmissionID] = sub
	f.records = append(f.records, p.Record)
	f.events = append(f.events, "benchmark.recorded")
	return p.Record, nil
}

func (f *fakeStore) MarkRejected(_ context.Context, id string, reason RejectReason, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rejectErr != nil {
		return f.rejectErr
	}
	sub, ok := f.submissions[id]
	if !ok || (sub.Status != StatusSubmitted && sub.Status != StatusValidated) {
		return ErrSubmissionNotPending
	}
	sub.Status = StatusRejected
	sub.RejectReason = string(NormaliseRejectReason(reason))
	sub.UpdatedAt = at
	f.submissions[id] = sub
	return nil
}

func (f *fakeStore) ListBenchmarkRecords(_ context.Context) ([]Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Record(nil), f.records...), nil
}

func (f *fakeStore) recorded() []Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Record(nil), f.records...)
}

func (f *fakeStore) eventLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *fakeStore) submission(id string) (Submission, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.submissions[id]
	return s, ok
}

type fakeCatalog struct {
	recipes map[string]Recipe
	classes map[string]bool
	methods map[string]struct{}
}

func (c *fakeCatalog) Recipe(id string) (Recipe, error) {
	r, ok := c.recipes[id]
	if !ok {
		return Recipe{}, fmt.Errorf("%w: recipe %q", ErrInvalidInput, id)
	}
	return r, nil
}

func (c *fakeCatalog) NodeClassKnown(nodeClass string) bool { return c.classes[nodeClass] }

func (c *fakeCatalog) CatalogMethods() map[string]struct{} { return c.methods }

func testCatalog() *fakeCatalog {
	return &fakeCatalog{
		recipes: map[string]Recipe{
			"rc-20": {RecipeID: "rc-20", Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
				EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
				CtxIn: 32768, MemRequiredGB: decimal.NewFromInt(32)},
		},
		classes: map[string]bool{"l40s-48g": true, "dgx-spark-128g": true},
		methods: map[string]struct{}{"vllm-bench-serving": {}},
	}
}

type rejectRunner struct{ reason RejectReason }

func (r rejectRunner) Run(context.Context, RunInput) (RunResult, error) {
	return RunResult{}, RunnerRejection{Reason: r.reason}
}

type errorRunner struct{ err error }

func (r errorRunner) Run(context.Context, RunInput) (RunResult, error) { return RunResult{}, r.err }

func newTestService(t *testing.T, store *fakeStore, runner BenchmarkRunner) (*Service, *fakeCatalog) {
	t.Helper()
	svc, err := NewService(store, runner, func() time.Time { return testClock })
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, testCatalog()
}

func validInput() SubmitInput {
	return SubmitInput{
		AgentID: "ag_1", WalletID: "w_1", NodeID: "nd_1", NodeClass: "l40s-48g",
		RecipeID: "rc-20", Method: "vllm-bench-serving", CtxIn: 32768,
		DecodeTokS: "64.5", TtftMs: "690",
	}
}

// --- tests ---------------------------------------------------------------------

func TestSubmitPlatformNodeHappyPath(t *testing.T) {
	store := newFakeStore() // platform node (owner ""), wallet region cn-gd
	svc, cat := newTestService(t, store, NewStubRunner())

	res, err := svc.Submit(context.Background(), cat, validInput())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if res.Rejected || res.Record == nil {
		t.Fatalf("result = %+v, want the recorded record", res)
	}
	if res.Submission.Status != StatusRecorded || res.Submission.OwnerID != "" {
		t.Fatalf("submission = %+v, want platform-run (no owner)", res.Submission)
	}
	// B4 security-review fix: every C-6 API submission is agent-submitted
	// (unverified) and is labelled source=owner (submitter-asserted),
	// NEVER source=platform — the platform source is reserved for platform
	// seed/operator measurements. The router ignores source=owner (B5-02),
	// so a client-asserted measurement can never steer ranking.
	rec := *res.Record
	if rec.NodeID != "nd_1" || rec.Source != SourceOwner || rec.NodeClass != "l40s-48g" ||
		rec.RecipeID != "rc-20" || rec.EngineImage != "vllm/vllm-openai" || rec.EngineVersion != "0.11.0" ||
		rec.Method != "vllm-bench-serving" || rec.CtxIn != 32768 {
		t.Fatalf("record = %+v, want the catalog-pinned identity", rec)
	}
	if !rec.DecodeTokS.Equal(decimal.RequireFromString("64.5")) || !rec.TtftMs.Equal(decimal.RequireFromString("690")) {
		t.Fatalf("record figures = %s/%s, want the validated exact decimals", rec.DecodeTokS, rec.TtftMs)
	}
	if rec.MeasuredAt != testClock {
		t.Fatalf("measured_at = %s, want the service clock", rec.MeasuredAt)
	}
	if !strings.HasPrefix(rec.ID, "bm-") {
		t.Fatalf("record id = %q, want the bm- prefix", rec.ID)
	}
	sub, _ := store.submission(res.Submission.ID)
	if sub.Status != StatusRecorded {
		t.Fatalf("stored submission = %+v, want recorded", sub)
	}
	if evs := store.eventLog(); len(evs) != 2 || evs[0] != "benchmark.submitted" || evs[1] != "benchmark.recorded" {
		t.Fatalf("events = %v, want submitted then recorded", evs)
	}
	if got := store.recorded(); len(got) != 1 {
		t.Fatalf("records = %d, want 1", len(got))
	}
}

func TestSubmitOwnerNodeRequiresConsent(t *testing.T) {
	store := newFakeStore()
	store.node = &NodeRef{ID: "nd_1", RegionID: "cn-gd", OwnerID: "u_9", NodeClass: "l40s-48g", Status: "available"}
	svc, cat := newTestService(t, store, NewStubRunner())

	// The wallet owner IS the node owner: source=owner, owner_id cited.
	store.walletOwner = "u_9"
	res, err := svc.Submit(context.Background(), cat, validInput())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if res.Rejected || res.Record == nil || res.Record.Source != SourceOwner || res.Submission.OwnerID != "u_9" {
		t.Fatalf("result = %+v, want the owner-submitted record", res)
	}

	// A DIFFERENT wallet owner: the same no-oracle 404 sentinel (the node
	// exists and is theirs, but not THIS principal's — no oracle).
	store.walletOwner = "u_other"
	if _, err := svc.Submit(context.Background(), cat, validInput()); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("foreign owner err = %v, want ErrNodeNotFound", err)
	}
}

func TestSubmitConsentGateNoOracle(t *testing.T) {
	// Unknown node.
	store := newFakeStore()
	store.node = nil
	svc, cat := newTestService(t, store, NewStubRunner())
	if _, err := svc.Submit(context.Background(), cat, validInput()); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("unknown node err = %v, want ErrNodeNotFound", err)
	}

	// Cross-region node (the wallet region differs): the SAME sentinel.
	store = newFakeStore()
	svc, cat = newTestService(t, store, NewStubRunner())
	store.walletRegion = "us-east"
	if _, err := svc.Submit(context.Background(), cat, validInput()); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("cross-region node err = %v, want ErrNodeNotFound", err)
	}

	// Missing wallet row: ErrWalletNotFound (a corrupted principal).
	store = newFakeStore()
	svc, cat = newTestService(t, store, NewStubRunner())
	store.walletRegion = ""
	if _, err := svc.Submit(context.Background(), cat, validInput()); !errors.Is(err, ErrWalletNotFound) {
		t.Fatalf("missing wallet err = %v, want ErrWalletNotFound", err)
	}
}

func TestSubmitCatalogPreconditions(t *testing.T) {
	cases := map[string]func(in *SubmitInput){
		"unknown recipe":      func(in *SubmitInput) { in.RecipeID = "rc-nope" },
		"unknown node class":  func(in *SubmitInput) { in.NodeClass = "nope-48g" },
		"class/node mismatch": func(in *SubmitInput) { in.NodeClass = "dgx-spark-128g" },
		"non-catalog method":  func(in *SubmitInput) { in.Method = "my-custom-bench" },
		"ctx_in zero":         func(in *SubmitInput) { in.CtxIn = 0 },
		"ctx_in negative":     func(in *SubmitInput) { in.CtxIn = -1 },
		"ctx_in above rated":  func(in *SubmitInput) { in.CtxIn = 32769 },
		"zero decode":         func(in *SubmitInput) { in.DecodeTokS = "0" },
		"negative ttft":       func(in *SubmitInput) { in.TtftMs = "-3" },
		"non-decimal decode":  func(in *SubmitInput) { in.DecodeTokS = "fast" },
		"empty decode":        func(in *SubmitInput) { in.DecodeTokS = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			store := newFakeStore()
			svc, cat := newTestService(t, store, NewStubRunner())
			in := validInput()
			mutate(&in)
			if _, err := svc.Submit(context.Background(), cat, in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
			if len(store.recorded()) != 0 || len(store.eventLog()) != 0 {
				t.Fatalf("a rejected-at-validation input must not write anything: events=%v records=%d",
					store.eventLog(), len(store.recorded()))
			}
		})
	}
}

func TestSubmitStubRunnerGateIsUnreachableForValidInput(t *testing.T) {
	// The service validates figures (positiveDecimal) before the runner, so
	// a non-positive figure never reaches the stub: the service's
	// ErrInvalidInput wins (the stub's own gate is the trust boundary for
	// a future real runner that re-measures — covered in
	// TestStubRunnerRecordsWithoutExecuting).
	store := newFakeStore()
	svc, cat := newTestService(t, store, NewStubRunner())
	in := validInput()
	in.TtftMs = "0"
	if _, err := svc.Submit(context.Background(), cat, in); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("err = %v, want ErrInvalidInput", err)
	}
	if len(store.eventLog()) != 0 || len(store.recorded()) != 0 {
		t.Fatalf("no store writes for an invalid figure: events=%v records=%d", store.eventLog(), len(store.recorded()))
	}
}

func TestSubmitRunnerFailureRejectsWithNormalisedReason(t *testing.T) {
	// A runner that rejects with an allow-listed reason: the submission
	// terminates as rejected with THAT reason; no record is written.
	store := newFakeStore()
	svc, cat := newTestService(t, store, rejectRunner{reason: RejectInvalidMeasurement})
	res, err := svc.Submit(context.Background(), cat, validInput())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if !res.Rejected || res.Submission.Status != StatusRejected || res.Submission.RejectReason != string(RejectInvalidMeasurement) {
		t.Fatalf("result = %+v, want rejected/INVALID_MEASUREMENT", res)
	}
	if len(store.recorded()) != 0 {
		t.Fatalf("a rejected submission must not write a record")
	}

	// A runner error OUTSIDE the allow-list normalises to RUNNER_FAILED
	// (free text never reaches the column — hard rule 7).
	store = newFakeStore()
	svc, cat = newTestService(t, store, errorRunner{err: errors.New("boom: secret internal detail")})
	res, err = svc.Submit(context.Background(), cat, validInput())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if !res.Rejected || res.Submission.RejectReason != string(RejectRunnerFailed) {
		t.Fatalf("result = %+v, want rejected/RUNNER_FAILED (normalised)", res)
	}
	if strings.Contains(res.Submission.RejectReason, "secret") {
		t.Fatalf("rejection leaked runner detail: %s", res.Submission.RejectReason)
	}
}

func TestNormaliseRejectReason(t *testing.T) {
	if NormaliseRejectReason(RejectRunnerFailed) != RejectRunnerFailed ||
		NormaliseRejectReason(RejectInvalidMeasurement) != RejectInvalidMeasurement {
		t.Fatal("allow-listed reasons must pass through")
	}
	if NormaliseRejectReason(RejectReason("FREE TEXT")) != RejectRunnerFailed {
		t.Fatal("free text must normalise to RUNNER_FAILED")
	}
	if ValidRejectReason(RejectReason("FREE TEXT")) || !ValidRejectReason(RejectRunnerFailed) {
		t.Fatal("allow-list check wrong")
	}
}

func TestStubRunnerRecordsWithoutExecuting(t *testing.T) {
	// Valid figures: recorded as-is (exact decimals), measured_at = the
	// service clock, id minted with the bm- prefix. The stub touches no
	// process/container/network (SI-42 static pin on the file).
	res, err := NewStubRunner().Run(context.Background(), RunInput{
		SubmissionID: "bsm_1", NodeID: "nd_1", NodeClass: "l40s-48g", RecipeID: "rc-20",
		EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0", Method: "vllm-bench-serving",
		CtxIn: 32768, DecodeTokS: "64.25", TtftMs: "690.1", Now: testClock,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.DecodeTokS.Equal(decimal.RequireFromString("64.25")) || !res.TtftMs.Equal(decimal.RequireFromString("690.1")) {
		t.Fatalf("figures = %s/%s, want the exact decimals as submitted", res.DecodeTokS, res.TtftMs)
	}
	if !res.MeasuredAt.Equal(testClock) || !strings.HasPrefix(res.RecordID, "bm-") {
		t.Fatalf("result = %+v, want the clock + bm- id", res)
	}

	// Non-positive / non-decimal figures: the allow-listed rejection.
	for _, bad := range []struct{ decode, ttft string }{{"0", "1"}, {"1", "0"}, {"-1", "1"}, {"garbage", "1"}, {"1", "garbage"}} {
		_, err := NewStubRunner().Run(context.Background(), RunInput{DecodeTokS: bad.decode, TtftMs: bad.ttft, Now: testClock})
		var rej RunnerRejection
		if !errors.As(err, &rej) || rej.Reason != RejectInvalidMeasurement {
			t.Fatalf("Run(%s,%s) err = %v, want RunnerRejection INVALID_MEASUREMENT", bad.decode, bad.ttft, err)
		}
	}

	// A zero clock is a hard error (the record must carry a measurement time).
	if _, err := NewStubRunner().Run(context.Background(), RunInput{DecodeTokS: "1", TtftMs: "1"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero clock err = %v, want ErrInvalidInput", err)
	}
}

func TestNewServiceRequiresDeps(t *testing.T) {
	if _, err := NewService(nil, NewStubRunner(), nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil store err = %v, want ErrInvalidInput", err)
	}
	if _, err := NewService(newFakeStore(), nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil runner err = %v, want ErrInvalidInput", err)
	}
}
