package marketdata

// C-7 service tests (B4-04, IMPLEMENTATION §6.20): the seed source fixture
// (embedded, no network — SI-42 static pin), the fail-closed snapshot
// validation (unknown region / empty model / negative price / missing
// source or as_of fail the WHOLE import — never a partial write), the
// empty-snapshot no-op, the import parameter wiring (the store computes
// versions in the transaction), and the public-read region gate.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/region"
)

var testClock = time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)

// --- fakes -------------------------------------------------------------------

type fakeStore struct {
	mu        sync.Mutex
	imported  []ImportParams
	latest    map[string][]PriceRef
	importErr error
	listErr   error
}

func newFakeStore() *fakeStore {
	return &fakeStore{latest: map[string][]PriceRef{}}
}

func (f *fakeStore) ImportMarketPriceVersion(_ context.Context, p ImportParams) (ImportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.importErr != nil {
		return ImportResult{}, f.importErr
	}
	f.imported = append(f.imported, p)
	versions := map[string]int{}
	for _, e := range p.Entries {
		versions[e.RegionID+"/"+e.Model] = 1
	}
	return ImportResult{Imported: len(p.Entries), Versions: versions}, nil
}

func (f *fakeStore) ListLatestForRegion(_ context.Context, regionID string) ([]PriceRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.latest[regionID], nil
}

func (f *fakeStore) importCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.imported)
}

func newTestService(t *testing.T, store *fakeStore) *Service {
	t.Helper()
	svc, err := NewService(region.DefaultRegistry(), store, func() time.Time { return testClock })
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// --- seed source ---------------------------------------------------------------

// TestSeedSourceFixture pins the embedded B4 fixture: the untrusted source
// label, the as_of and the exact-decimal reference prices (never floats).
func TestSeedSourceFixture(t *testing.T) {
	src := NewSeedSource()
	if src.Name() != "seed-fixture" {
		t.Fatalf("Name = %q, want seed-fixture", src.Name())
	}
	snap, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if snap.Source != "official-api-prices-2026-12" {
		t.Fatalf("source = %q, want the fixture citation", snap.Source)
	}
	want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if !snap.AsOf.Equal(want) {
		t.Fatalf("as_of = %s, want %s", snap.AsOf, want)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(snap.Entries))
	}
	got := map[string][2]decimal.Decimal{}
	for _, e := range snap.Entries {
		got[e.RegionID+"/"+e.Model] = [2]decimal.Decimal{e.PriceIn1K, e.PriceOut1K}
	}
	wantDSV := [2]decimal.Decimal{decimal.RequireFromString("0.002000"), decimal.RequireFromString("0.008000")}
	if pair, ok := got["cn-gd/DeepSeek-V4.1-Flash"]; !ok || !pair[0].Equal(wantDSV[0]) || !pair[1].Equal(wantDSV[1]) {
		t.Fatalf("entries = %+v, want the fixture rows", snap.Entries)
	}
	wantQwen := [2]decimal.Decimal{decimal.RequireFromString("0.000500"), decimal.RequireFromString("0.001500")}
	if pair, ok := got["cn-gd/Qwen3-32B"]; !ok || !pair[0].Equal(wantQwen[0]) || !pair[1].Equal(wantQwen[1]) {
		t.Fatalf("entries = %+v, want the fixture rows", snap.Entries)
	}
}

// TestSeedSourceOverrideFailsClosed pins: an operator-provided override
// (still no network) decodes fail-closed — malformed JSON, a bad as_of and
// a non-decimal price are all ErrInvalidInput, never a partial snapshot.
func TestSeedSourceOverrideFailsClosed(t *testing.T) {
	cases := map[string]string{
		"malformed json": `{"source": "x"`,
		"bad as_of":      `{"source":"x","as_of":"yesterday","entries":[]}`,
		"non-decimal":    `{"source":"x","as_of":"2026-12-01T00:00:00Z","entries":[{"region_id":"cn-gd","model":"m","price_in_1k":"cheap","price_out_1k":"1"}]}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			src := &SeedSource{Override: []byte(raw)}
			if _, err := src.Fetch(context.Background()); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("Fetch(%s) err = %v, want ErrInvalidInput", name, err)
			}
		})
	}

	// A valid override works (an operator-updated fixture).
	src := &SeedSource{Override: []byte(`{
		"source": "custom-2027",
		"as_of": "2027-01-01T00:00:00Z",
		"entries": [
			{"region_id": "cn-gd", "model": "Model-X", "price_in_1k": "0.100000", "price_out_1k": "0.200000"}
		]
	}`)}
	snap, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch(override): %v", err)
	}
	if snap.Source != "custom-2027" || len(snap.Entries) != 1 ||
		!snap.Entries[0].PriceIn1K.Equal(decimal.RequireFromString("0.100000")) {
		t.Fatalf("snapshot = %+v, want the override fixture", snap)
	}
}

// --- import validation -----------------------------------------------------------

// TestImportValidatesFailClosed pins the snapshot gate: one bad entry fails
// the WHOLE import (no store write) — unknown region, empty model,
// negative price, missing source label, missing as_of, and a duplicate
// (region, model) pair (the store writes ONE new version per pair per
// import; a duplicate pair is a clean input error, never a mid-tx UNIQUE
// violation).
func TestImportValidatesFailClosed(t *testing.T) {
	mk := func(mut func(*Snapshot)) *Snapshot {
		s := &Snapshot{
			Source: "s",
			AsOf:   testClock,
			Entries: []Entry{{
				RegionID: "cn-gd", Model: "M",
				PriceIn1K:  decimal.RequireFromString("0.1"),
				PriceOut1K: decimal.RequireFromString("0.2"),
			}},
		}
		mut(s)
		return s
	}
	cases := map[string]func(*Snapshot){
		"unknown region":     func(s *Snapshot) { s.Entries[0].RegionID = "xx-nowhere" },
		"empty model":        func(s *Snapshot) { s.Entries[0].Model = "" },
		"negative in price":  func(s *Snapshot) { s.Entries[0].PriceIn1K = decimal.RequireFromString("-0.1") },
		"negative out price": func(s *Snapshot) { s.Entries[0].PriceOut1K = decimal.RequireFromString("-0.1") },
		"missing source":     func(s *Snapshot) { s.Source = "" },
		"missing as_of":      func(s *Snapshot) { s.AsOf = time.Time{} },
		"duplicate pair": func(s *Snapshot) {
			dup := s.Entries[0] // same (region, model), different price
			dup.PriceOut1K = decimal.RequireFromString("0.3")
			s.Entries = append(s.Entries, dup)
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			store := newFakeStore()
			svc := newTestService(t, store)
			snap := mk(mut)
			_, err := svc.Import(context.Background(), staticSource{snap: *snap})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("Import err = %v, want ErrInvalidInput", err)
			}
			if store.importCount() != 0 {
				t.Fatalf("a failed validation must not reach the store (imports=%d)", store.importCount())
			}
		})
	}
}

// TestImportNearDuplicatePairsAreNotDuplicates pins the duplicate-pair gate
// boundary: the (region, model) PAIR is the unit — the same model in a
// different region and the same region with a different model are distinct
// pairs and import normally (one store call with both entries).
func TestImportNearDuplicatePairsAreNotDuplicates(t *testing.T) {
	t.Run("different region same model", func(t *testing.T) {
		store := newFakeStore()
		svc := newTestService(t, store)
		snap := Snapshot{Source: "s", AsOf: testClock, Entries: []Entry{
			{RegionID: "cn-gd", Model: "M", PriceIn1K: decimal.RequireFromString("0.1"), PriceOut1K: decimal.RequireFromString("0.2")},
			{RegionID: "us-east", Model: "M", PriceIn1K: decimal.RequireFromString("0.1"), PriceOut1K: decimal.RequireFromString("0.2")},
		}}
		if _, err := svc.Import(context.Background(), staticSource{snap: snap}); err != nil {
			t.Fatalf("Import: %v", err)
		}
		if store.importCount() != 1 || len(store.imported[0].Entries) != 2 {
			t.Fatalf("imports=%d entries=%d, want 1 import with both entries", store.importCount(), len(store.imported[0].Entries))
		}
	})
	t.Run("same region different model", func(t *testing.T) {
		store := newFakeStore()
		svc := newTestService(t, store)
		snap := Snapshot{Source: "s", AsOf: testClock, Entries: []Entry{
			{RegionID: "cn-gd", Model: "M", PriceIn1K: decimal.RequireFromString("0.1"), PriceOut1K: decimal.RequireFromString("0.2")},
			{RegionID: "cn-gd", Model: "N", PriceIn1K: decimal.RequireFromString("0.1"), PriceOut1K: decimal.RequireFromString("0.2")},
		}}
		if _, err := svc.Import(context.Background(), staticSource{snap: snap}); err != nil {
			t.Fatalf("Import: %v", err)
		}
		if store.importCount() != 1 || len(store.imported[0].Entries) != 2 {
			t.Fatalf("imports=%d entries=%d, want 1 import with both entries", store.importCount(), len(store.imported[0].Entries))
		}
	})
}

// TestImportZeroPriceIsLegal pins: zero is a legal reference price (a free
// tier) — nonNegative, not positive.
func TestImportZeroPriceIsLegal(t *testing.T) {
	store := newFakeStore()
	svc := newTestService(t, store)
	snap := Snapshot{
		Source: "s", AsOf: testClock,
		Entries: []Entry{{RegionID: "cn-gd", Model: "Free", PriceIn1K: decimal.Zero, PriceOut1K: decimal.Zero}},
	}
	if _, err := svc.Import(context.Background(), staticSource{snap: snap}); err != nil {
		t.Fatalf("Import: %v", err)
	}
	if store.importCount() != 1 {
		t.Fatalf("imports = %d, want 1", store.importCount())
	}
}

// TestImportEmptySnapshotIsANoop pins: an empty snapshot imports nothing
// (no store call) and returns an empty, non-error result.
func TestImportEmptySnapshotIsANoop(t *testing.T) {
	store := newFakeStore()
	svc := newTestService(t, store)
	res, err := svc.Import(context.Background(), staticSource{snap: Snapshot{Source: "s", AsOf: testClock}})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Imported != 0 {
		t.Fatalf("Imported = %d, want 0", res.Imported)
	}
	if store.importCount() != 0 {
		t.Fatalf("an empty snapshot must not reach the store (imports=%d)", store.importCount())
	}
}

// TestImportWiring pins the parameter hand-off to the store: the source
// label + implementation name, the UTC as_of, the service-clock import time
// and the validated entries (the store computes versions in its
// transaction).
func TestImportWiring(t *testing.T) {
	store := newFakeStore()
	svc := newTestService(t, store)
	src := &SeedSource{Override: []byte(`{
		"source": "wiring-test",
		"as_of": "2026-07-01T12:30:00Z",
		"entries": [
			{"region_id": "cn-gd", "model": "M", "price_in_1k": "0.500000", "price_out_1k": "1.500000"}
		]
	}`)}
	res, err := svc.Import(context.Background(), src)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Imported != 1 {
		t.Fatalf("Imported = %d, want 1", res.Imported)
	}
	if store.importCount() != 1 {
		t.Fatalf("imports = %d, want 1", store.importCount())
	}
	p := store.imported[0]
	if p.SourceLabel != "wiring-test" || p.SourceName != "seed-fixture" {
		t.Fatalf("source params = %q/%q, want the label + implementation name", p.SourceLabel, p.SourceName)
	}
	if !p.AsOf.Equal(time.Date(2026, 7, 1, 12, 30, 0, 0, time.UTC)) || !p.ImportedAt.Equal(testClock) {
		t.Fatalf("clocks = as_of %s / imported_at %s, want the fixture as_of + service clock", p.AsOf, p.ImportedAt)
	}
	if len(p.Entries) != 1 || p.Entries[0].Model != "M" ||
		!p.Entries[0].PriceIn1K.Equal(decimal.RequireFromString("0.500000")) {
		t.Fatalf("entries = %+v, want the validated snapshot entries", p.Entries)
	}
}

// TestImportFetchErrorIsFailClosed pins: a source that errors (a live
// implementation's network failure) never writes.
func TestImportFetchErrorIsFailClosed(t *testing.T) {
	store := newFakeStore()
	svc := newTestService(t, store)
	_, err := svc.Import(context.Background(), errorSource{})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Import err = %v, want ErrInvalidInput", err)
	}
	if store.importCount() != 0 {
		t.Fatalf("a fetch failure must not reach the store")
	}
}

// --- public read -------------------------------------------------------------------

// TestListLatestForRegionRegionGate pins the public-read gate: an
// unregistered region is ErrUnknownRegion with NO store access (the handler
// maps it to the existing catalog 400), a registered region passes through.
func TestListLatestForRegionRegionGate(t *testing.T) {
	store := newFakeStore()
	svc := newTestService(t, store)

	if _, err := svc.ListLatestForRegion(context.Background(), "xx-nowhere"); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("ListLatestForRegion(unknown) err = %v, want ErrUnknownRegion", err)
	}

	store.latest["cn-gd"] = []PriceRef{{
		ID: "mpr_1", Version: 1, Source: "official-api-prices-2026-12",
		AsOf: testClock, RegionID: "cn-gd", Model: "Qwen3-32B",
		PriceIn1K: "0.000500", PriceOut1K: "0.001500", ImportedAt: testClock,
	}}
	got, err := svc.ListLatestForRegion(context.Background(), "cn-gd")
	if err != nil {
		t.Fatalf("ListLatestForRegion(cn-gd): %v", err)
	}
	if len(got) != 1 || got[0].Model != "Qwen3-32B" || got[0].Version != 1 ||
		got[0].PriceIn1K != "0.000500" || got[0].PriceOut1K != "0.001500" {
		t.Fatalf("entries = %+v, want the store rows (exact decimals, per-model version)", got)
	}
}

// TestNewServiceRequiresDeps pins the constructor gates.
func TestNewServiceRequiresDeps(t *testing.T) {
	if _, err := NewService(nil, newFakeStore(), nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil registry err = %v, want ErrInvalidInput", err)
	}
	if _, err := NewService(region.DefaultRegistry(), nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil store err = %v, want ErrInvalidInput", err)
	}
}

// --- static sources --------------------------------------------------------------

type staticSource struct{ snap Snapshot }

func (s staticSource) Name() string                            { return "static" }
func (s staticSource) Fetch(context.Context) (Snapshot, error) { return s.snap, nil }

type errorSource struct{}

func (errorSource) Name() string { return "error" }
func (errorSource) Fetch(context.Context) (Snapshot, error) {
	return Snapshot{}, errors.New("source down")
}
