package perfstore_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/perfstore"
	"github.com/ql/compute-lease/internal/sla"
)

type fakeHealthStore struct {
	mu      sync.Mutex
	deps    []perfstore.HealthDeployment
	saved   map[string]perf.Health
	order   []string
	saveErr error
}

func (s *fakeHealthStore) ListHealthDeployments(context.Context) ([]perfstore.HealthDeployment, error) {
	return append([]perfstore.HealthDeployment(nil), s.deps...), nil
}

func (s *fakeHealthStore) SaveDeploymentHealth(_ context.Context, id string, h perf.Health) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	if s.saved == nil {
		s.saved = map[string]perf.Health{}
	}
	s.saved[id] = h
	s.order = append(s.order, id)
	return nil
}

func (s *fakeHealthStore) savedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.order)
}

type fakeProber struct {
	mu      sync.Mutex
	targets []sla.ProbeTarget
	fn      func(target sla.ProbeTarget) bool
}

func (p *fakeProber) Probe(_ context.Context, target sla.ProbeTarget) sla.ProbeOutcome {
	p.mu.Lock()
	p.targets = append(p.targets, target)
	fn := p.fn
	p.mu.Unlock()
	up := false
	if fn != nil {
		up = fn(target)
	}
	return sla.ProbeOutcome{Up: up}
}

func TestRunHealthTickUpdatesThroughStoreAndBuildsEndpointURL(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	before := perf.Health{Up: true, Misses: 0, Hits: 3, ChangedAt: now.Add(-time.Hour), CheckedAt: now.Add(-30 * time.Second)}
	store := &fakeHealthStore{deps: []perfstore.HealthDeployment{{
		DeploymentID: "pd_1", NodeID: "nd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "m",
		Health: before,
	}}}
	prober := &fakeProber{fn: func(sla.ProbeTarget) bool { return false }}
	res, err := perfstore.RunHealthTick(context.Background(), store, prober, "ep.example.test", now, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatalf("RunHealthTick: %v", err)
	}
	if res.Checked != 1 || res.Written != 1 || res.SkippedAllFailed {
		t.Fatalf("result = %+v", res)
	}
	wantURL, err := endpointkeys.EndpointURL("pd_1", "cn-gd", "ep.example.test")
	if err != nil {
		t.Fatal(err)
	}
	prober.mu.Lock()
	if len(prober.targets) != 1 || prober.targets[0].URL != wantURL {
		t.Fatalf("probe targets = %+v, want URL %q", prober.targets, wantURL)
	}
	prober.mu.Unlock()
	got := store.saved["pd_1"]
	if !got.Up || got.Misses != 1 || got.Hits != 0 || !got.ChangedAt.Equal(before.ChangedAt) || !got.CheckedAt.Equal(now) {
		t.Fatalf("saved health = %+v", got)
	}
}

func TestRunHealthTickAllFailedGuard(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	deps := []perfstore.HealthDeployment{
		{DeploymentID: "pd_1", RegionID: "cn-gd", Health: perf.Health{Up: true, ChangedAt: now}},
		{DeploymentID: "pd_2", RegionID: "cn-gd", Health: perf.Health{Up: true, ChangedAt: now}},
		{DeploymentID: "pd_3", RegionID: "cn-gd", Health: perf.Health{Up: true, ChangedAt: now}},
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	store := &fakeHealthStore{deps: deps}
	prober := &fakeProber{fn: func(sla.ProbeTarget) bool { return false }}
	res, err := perfstore.RunHealthTick(context.Background(), store, prober, "", now, logger)
	if err != nil {
		t.Fatalf("RunHealthTick: %v", err)
	}
	if !res.SkippedAllFailed || res.Written != 0 || res.Checked != 3 {
		t.Fatalf("result = %+v, want skipped all-failed", res)
	}
	if store.savedCount() != 0 {
		t.Fatalf("saved %d rows on all-failed tick, want 0", store.savedCount())
	}
	if !strings.Contains(logs.String(), "all deployments failed") {
		t.Fatalf("warning not logged: %s", logs.String())
	}

	// Fewer than three deployments all failing is NOT the platform-fault
	// guard: those results are written.
	store2 := &fakeHealthStore{deps: deps[:2]}
	res, err = perfstore.RunHealthTick(context.Background(), store2, prober, "", now, logger)
	if err != nil {
		t.Fatalf("RunHealthTick two: %v", err)
	}
	if res.SkippedAllFailed || res.Written != 2 || store2.savedCount() != 2 {
		t.Fatalf("two-deployment all-failed result = %+v saved=%d", res, store2.savedCount())
	}
	// One passing deployment means not every deployment failed.
	store3 := &fakeHealthStore{deps: deps}
	var calls atomic.Int32
	prober3 := &fakeProber{fn: func(target sla.ProbeTarget) bool {
		return calls.Add(1) == 1
	}}
	res, err = perfstore.RunHealthTick(context.Background(), store3, prober3, "", now, logger)
	if err != nil {
		t.Fatalf("RunHealthTick mixed: %v", err)
	}
	if res.SkippedAllFailed || res.Written != 3 || store3.savedCount() != 3 {
		t.Fatalf("mixed failure result = %+v saved=%d", res, store3.savedCount())
	}
}

func TestRunHealthTickAtMostSixteenConcurrentChecks(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	deps := make([]perfstore.HealthDeployment, 32)
	for i := range deps {
		deps[i] = perfstore.HealthDeployment{DeploymentID: "pd_" + string(rune('a'+i%26)) + string(rune('a'+i/26)), RegionID: "cn-gd"}
	}
	store := &fakeHealthStore{deps: deps}
	var active, maxActive atomic.Int32
	prober := &fakeProber{fn: func(sla.ProbeTarget) bool {
		n := active.Add(1)
		for {
			cur := maxActive.Load()
			if n <= cur || maxActive.CompareAndSwap(cur, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		active.Add(-1)
		return true
	}}
	res, err := perfstore.RunHealthTick(context.Background(), store, prober, "", now, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatalf("RunHealthTick: %v", err)
	}
	if res.Checked != 32 || res.Written != 32 {
		t.Fatalf("result = %+v", res)
	}
	if maxActive.Load() > 16 {
		t.Fatalf("max concurrent probes = %d, want at most 16", maxActive.Load())
	}
}
