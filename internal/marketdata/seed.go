package marketdata

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/shopspring/decimal"
)

//go:embed seed_fixture.json
var seedFixture embed.FS

// SeedSource is the B4 MarketDataSource stub (IMPLEMENTATION §6.20,
// DECISIONS B4-01): a versioned JSON fixture embedded in the binary,
// imported by an explicit operator action (the marketdata.import worker
// tick, gated OFF by default). NO live scraping, NO live API keys, NO
// network calls — this file and its fixture make no I/O beyond decoding
// the embedded fixture (SI-42 static pin).
//
// The fixture is REFERENCE DATA: the prices are the platform's published
// catalog per-1k equivalents for the default region (the operator updates
// the fixture when the reference data changes; each import writes a NEW
// version — the fixture content is never mutated in place).
type SeedSource struct {
	// Override optionally replaces the embedded fixture (tests / an
	// operator-provided file read at the entry point — still no network).
	Override []byte
}

// NewSeedSource builds the stub source over the embedded fixture.
func NewSeedSource() *SeedSource { return &SeedSource{} }

// Name implements MarketDataSource.
func (s *SeedSource) Name() string { return "seed-fixture" }

type fixtureEntry struct {
	RegionID   string `json:"region_id"`
	Model      string `json:"model"`
	PriceIn1K  string `json:"price_in_1k"`
	PriceOut1K string `json:"price_out_1k"`
}

type fixture struct {
	Source  string         `json:"source"`
	AsOf    string         `json:"as_of"`
	Entries []fixtureEntry `json:"entries"`
}

// Fetch implements MarketDataSource: decode the (optionally overridden)
// embedded fixture fail-closed. No network, no filesystem outside the
// embed.
func (s *SeedSource) Fetch(_ context.Context) (Snapshot, error) {
	data := s.Override
	if data == nil {
		b, err := seedFixture.ReadFile("seed_fixture.json")
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: read embedded fixture: %v", ErrInvalidInput, err)
		}
		data = b
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		return Snapshot{}, fmt.Errorf("%w: decode fixture: %v", ErrInvalidInput, err)
	}
	asOf, err := time.Parse(time.RFC3339, f.AsOf)
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: fixture as_of: %v", ErrInvalidInput, err)
	}
	snap := Snapshot{Source: f.Source, AsOf: asOf, Entries: make([]Entry, 0, len(f.Entries))}
	for _, e := range f.Entries {
		in, err := decimal.NewFromString(e.PriceIn1K)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: fixture price_in_1k %q: %v", ErrInvalidInput, e.PriceIn1K, err)
		}
		out, err := decimal.NewFromString(e.PriceOut1K)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: fixture price_out_1k %q: %v", ErrInvalidInput, e.PriceOut1K, err)
		}
		snap.Entries = append(snap.Entries, Entry{
			RegionID:   e.RegionID,
			Model:      e.Model,
			PriceIn1K:  in,
			PriceOut1K: out,
		})
	}
	return snap, nil
}
