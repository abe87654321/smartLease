// Package marketdata implements the C-7 market-data feed (B4-04, DESIGN.md
// §0.4, IMPLEMENTATION.md §6.20): versioned market PRICE REFERENCE entries
// behind the MarketDataSource interface (the B4 deployment is a stubbed
// seed import — NO live scraping, NO API keys, NO network calls in the
// default config) and the public catalog read.
//
// Money invariant: market_price_refs prices are REFERENCE DATA ONLY — the
// comparison/cost reports cite them (within MARKET_DATA_MAX_AGE_DAYS) and
// the public catalog lists them; BILLING NEVER READS THIS TABLE (billing
// reads the signed contract's pinned usage prices — the A0 invariant).
// SI-42 pins the reader set: the ONLY sql files that read market_price_refs
// are db/queries/marketdata.sql (this feed) and db/queries/comparison.sql
// (the report baseline), and the billing package never imports this
// package.
//
// Versioning: one import writes ONE new immutable version per
// (region, model) pair present in the snapshot (version = MAX+1 for that
// pair, computed inside the import transaction); existing versions are
// NEVER mutated — there is no UPDATE or DELETE query for market_price_refs
// anywhere in the repository.
package marketdata

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrInvalidInput is returned for a malformed snapshot or query (bad
	// region, non-exact-decimal price, empty model, …).
	ErrInvalidInput = errors.New("marketdata: invalid input")
	// ErrUnknownRegion is returned when a catalog read names a region that
	// is not registered (the public endpoint answers it with the existing
	// catalog 400 — A0-11 semantics).
	ErrUnknownRegion = errors.New("marketdata: unknown region")
)

// Entry is one snapshot entry: the reference per-1k prices of one model in
// one region, exact decimal strings (hard rule 1 — never float).
type Entry struct {
	RegionID   string
	Model      string
	PriceIn1K  decimal.Decimal // per 1k input tokens, >= 0
	PriceOut1K decimal.Decimal // per 1k output tokens, >= 0
}

// Snapshot is one MarketDataSource fetch result: the source label (untrusted
// text in every output — hard rule 7), the source's claimed as-of date and
// the entries.
type Snapshot struct {
	Source  string
	AsOf    time.Time
	Entries []Entry
}

// MarketDataSource is the feed interface. The B4 implementation is
// SeedSource (an embedded versioned JSON fixture); live sources (scraping,
// vendor APIs with keys) are a later task behind this same interface and
// must never be enabled in the default config (IMPLEMENTATION §6.20).
type MarketDataSource interface {
	// Name identifies the source implementation (the audit action suffix,
	// e.g. 'seed-fixture').
	Name() string
	// Fetch returns the snapshot. A live implementation would do its
	// network work here; the B4 seed returns the embedded fixture.
	Fetch(ctx context.Context) (Snapshot, error)
}

// PriceRef is one market_price_refs row (the catalog read shape). Prices
// are exact decimal strings.
type PriceRef struct {
	ID         string
	Version    int
	Source     string
	AsOf       time.Time
	RegionID   string
	Model      string
	PriceIn1K  string
	PriceOut1K string
	ImportedAt time.Time
}

// ImportParams is one validated import (the service has validated the
// snapshot; the store computes the per-pair version and writes the rows +
// event + audit in ONE transaction).
type ImportParams struct {
	SourceLabel string
	SourceName  string // the source implementation name (audit action)
	AsOf        time.Time
	ImportedAt  time.Time
	Entries     []Entry
}

// ImportResult reports what the import wrote (one new version per pair).
type ImportResult struct {
	Imported int
	Versions map[string]int // "region/model" -> the new version
}

// Store is the persistence contract (implemented by internal/db).
type Store interface {
	// ImportMarketPriceVersion writes ONE new immutable version per
	// (region, model) pair (version = MAX+1 per pair, computed in the
	// transaction), the platform-scoped market_data.updated event and the
	// audit row in ONE transaction. Existing versions are never touched.
	ImportMarketPriceVersion(ctx context.Context, p ImportParams) (ImportResult, error)
	// ListLatestForRegion returns the region's newest entry PER MODEL
	// (the public catalog read; every row carries its own
	// version/source/as_of — different models may carry different
	// versions).
	ListLatestForRegion(ctx context.Context, regionID string) ([]PriceRef, error)
}

// Service is a configured market-data feed service.
type Service struct {
	regions *region.Registry
	store   Store
	now     func() time.Time
}

// NewService builds a market-data service over the region registry (the
// snapshot region gate) and the store.
func NewService(regions *region.Registry, store Store, now func() time.Time) (*Service, error) {
	if regions == nil {
		return nil, fmt.Errorf("%w: region registry is required", ErrInvalidInput)
	}
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if now == nil {
		now = time.Now
	}
	return &Service{regions: regions, store: store, now: now}, nil
}

// Import fetches the snapshot from the source, validates it fail-closed
// (known region, non-empty model, non-negative exact decimal prices) and
// writes the new version. An empty snapshot (no entries) is a no-op with
// err == nil (nothing to import — the operator reruns when data exists).
func (s *Service) Import(ctx context.Context, src MarketDataSource) (ImportResult, error) {
	snap, err := src.Fetch(ctx)
	if err != nil {
		return ImportResult{}, fmt.Errorf("%w: fetch: %v", ErrInvalidInput, err)
	}
	if err := s.validateSnapshot(snap); err != nil {
		return ImportResult{}, err
	}
	if len(snap.Entries) == 0 {
		return ImportResult{Versions: map[string]int{}}, nil
	}
	return s.store.ImportMarketPriceVersion(ctx, ImportParams{
		SourceLabel: snap.Source,
		SourceName:  src.Name(),
		AsOf:        snap.AsOf.UTC(),
		ImportedAt:  s.now().UTC(),
		Entries:     snap.Entries,
	})
}

// validateSnapshot checks every entry fail-closed: the region must be
// registered (hard rule 10 — a snapshot entry for an unknown region fails
// the WHOLE import, never a partial write), the model non-empty, both
// prices non-negative exact decimals, and the (region, model) pair
// UNIQUE within the snapshot (the store computes ONE new version per pair
// and writes one row per pair per import — a duplicate pair would race the
// UNIQUE (version, region_id, model) constraint mid-transaction, surfacing
// as a constraint error instead of a clean input error; the whole import
// fails closed instead, B4-05 fix).
func (s *Service) validateSnapshot(snap Snapshot) error {
	if snap.Source == "" {
		return fmt.Errorf("%w: snapshot source label is required (the citation is the response shape)", ErrInvalidInput)
	}
	if snap.AsOf.IsZero() {
		return fmt.Errorf("%w: snapshot as_of is required", ErrInvalidInput)
	}
	seen := make(map[string]bool, len(snap.Entries))
	for i, e := range snap.Entries {
		if _, err := s.regions.Get(e.RegionID); err != nil {
			if errors.Is(err, region.ErrUnknownRegion) {
				return fmt.Errorf("%w: entry %d region %q is not registered", ErrInvalidInput, i, e.RegionID)
			}
			return fmt.Errorf("%w: entry %d region %q: %v", ErrInvalidInput, i, e.RegionID, err)
		}
		if e.Model == "" {
			return fmt.Errorf("%w: entry %d model is required", ErrInvalidInput, i)
		}
		if err := nonNegative(e.PriceIn1K); err != nil {
			return fmt.Errorf("%w: entry %d (%s/%s) price_in_1k: %v", ErrInvalidInput, i, e.RegionID, e.Model, err)
		}
		if err := nonNegative(e.PriceOut1K); err != nil {
			return fmt.Errorf("%w: entry %d (%s/%s) price_out_1k: %v", ErrInvalidInput, i, e.RegionID, e.Model, err)
		}
		// The pair key is NUL-separated: region ids and model names are
		// free text, so no concatenation ambiguity.
		key := e.RegionID + "\x00" + e.Model
		if seen[key] {
			return fmt.Errorf("%w: entry %d (%s/%s) duplicates an earlier entry in the snapshot (one entry per region/model pair per import)", ErrInvalidInput, i, e.RegionID, e.Model)
		}
		seen[key] = true
	}
	return nil
}

// nonNegative requires a non-negative decimal (zero is a legal reference
// price — a free tier — and never re-defaulted). Unparseable values never
// reach this check (the caller parses fail-closed with
// decimal.NewFromString first).
func nonNegative(d decimal.Decimal) error {
	if d.IsNegative() {
		return errors.New("price must not be negative")
	}
	return nil
}

// ListLatestForRegion returns the region's newest entry per model (the
// public catalog read). An unregistered region is ErrUnknownRegion (the
// handler maps it to the existing catalog 400).
func (s *Service) ListLatestForRegion(ctx context.Context, regionID string) ([]PriceRef, error) {
	if _, err := s.regions.Get(regionID); err != nil {
		if errors.Is(err, region.ErrUnknownRegion) {
			return nil, fmt.Errorf("%w: %w", ErrUnknownRegion, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return s.store.ListLatestForRegion(ctx, regionID)
}
