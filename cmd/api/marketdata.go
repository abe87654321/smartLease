// C-7 market-data catalog feed (B4-04, DESIGN.md §0.4, IMPLEMENTATION.md
// §6.20): the public credential-free GET /v1/catalog/market-data read of
// the versioned market PRICE REFERENCE entries (reference data only —
// BILLING NEVER READS market_price_refs; SI-42 pins the reader set).
package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/marketdata"
)

// marketDataService is the contract the API layer needs from the
// marketdata package (implemented by *marketdata.Service; an interface so
// handler tests can stub it — the same pattern as lessorService).
type marketDataService interface {
	Import(ctx context.Context, src marketdata.MarketDataSource) (marketdata.ImportResult, error)
	ListLatestForRegion(ctx context.Context, regionID string) ([]marketdata.PriceRef, error)
}

// GetMarketDataCatalog implements GET /v1/catalog/market-data (public,
// C-7): the region's newest market_price_refs version PER MODEL. The
// region is REQUIRED (the response is a single region — hard rule 10);
// an unknown region returns the existing catalog 400. Every row carries
// its own citation: version, source (external text -> Note with
// untrusted: true, hard rule 7) and as_of.
func (s *apiServer) GetMarketDataCatalog(w http.ResponseWriter, r *http.Request, params api.GetMarketDataCatalogParams) {
	regionID, err := regionQueryValue(params.Region)
	if err != nil {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	if regionID == "" {
		apierr.WriteError(w, badRequest("region is required"))
		return
	}
	if s.marketdata == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	refs, err := s.marketdata.ListLatestForRegion(r.Context(), regionID)
	if err != nil {
		if errors.Is(err, marketdata.ErrUnknownRegion) {
			apierr.WriteError(w, badRequest("unknown region: "+regionID))
			return
		}
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	out := make([]api.MarketDataEntry, 0, len(refs))
	for _, ref := range refs {
		out = append(out, api.MarketDataEntry{
			Model:      ref.Model,
			PriceIn1k:  ref.PriceIn1K,
			PriceOut1k: ref.PriceOut1K,
			Source:     api.Note{Untrusted: true, Text: ref.Source},
			AsOf:       ref.AsOf,
			Version:    ref.Version,
		})
	}
	writeJSON(w, http.StatusOK, api.MarketDataCatalogResponse{
		SpecVersion: api.N11,
		Region:      regionID,
		Entries:     out,
	})
}
