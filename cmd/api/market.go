// B5-09 read API: provider performance billboard, graph, evidence and board
// change trail (docs/PERFORMANCE-BILLBOARD-BUILD.md). Every route requires
// the normal bearer token and request signature; responses never contain
// deployment ids, node ids, owner ids or prober names.
package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/perf"
)

// marketService is the read service seam used by the HTTP handlers
// (implemented by *market.Service; a fake in handler tests).
type marketService interface {
	Board(ctx context.Context, q market.BoardQuery) (market.BoardResult, error)
	Graph(ctx context.Context, q market.GraphQuery) (market.GraphResult, error)
	Evidence(ctx context.Context, q market.EvidenceQuery) (market.EvidenceResult, error)
	Changes(ctx context.Context, q market.ChangesQuery) (market.ChangesResult, error)
}

func writeMarketError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, market.ErrUnknownModel), errors.Is(err, market.ErrNotFound):
		e := apierr.New(apierr.CodeInternal, "not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, market.ErrInvalidInput):
		apierr.WriteError(w, badRequest("invalid market request"))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}

func marketNote(p market.Provider) api.Note {
	return api.Note{Text: p.Text, Untrusted: p.Untrusted}
}

func marketRowToAPI(row market.BoardRow) api.MarketBoardRow {
	out := api.MarketBoardRow{
		OfferId:          row.OfferID,
		Provider:         marketNote(row.Provider),
		Platform:         row.Platform,
		NodeClass:        row.NodeClass,
		NodeCount:        row.NodeCount,
		NodesUp:          row.NodesUp,
		Rank:             row.Rank,
		Tied:             row.Tied,
		Recommended:      row.Recommended,
		Current:          row.Current,
		State:            api.MarketBoardRowState(row.State),
		Status:           api.MarketBoardRowStatus(row.Status),
		StatusSince:      row.StatusSince.UTC(),
		TypicalMs:        row.TypicalMS,
		SlowCaseMs:       row.SlowCaseMS,
		FirstWordMs:      row.FirstWordMS,
		WritingSpeedTokS: row.WritingSpeedTokS,
		SuccessPct:       row.SuccessPct,
		Checks:           row.Checks,
		Failures:         row.Failures,
		Rounds:           row.Rounds,
		Price:            api.Money{Amount: row.Price.Amount, Currency: row.Price.Currency},
		Switch:           api.MarketSwitch{SameContract: row.Switch.SameContract},
		Reasons:          make([]api.MarketReason, 0, len(row.Reasons)),
		LastCheckAt:      row.LastCheckAt.UTC(),
	}
	for _, r := range row.Reasons {
		out.Reasons = append(out.Reasons, api.MarketReason{
			Code: api.MarketReasonCode(r.Code), Text: r.Text, Untrusted: r.Untrusted,
		})
	}
	return out
}

func marketBoardToAPI(res market.BoardResult) api.MarketBoardResponse {
	out := api.MarketBoardResponse{
		SpecVersion: api.N11,
		Model:       res.Model,
		Region:      res.Region,
		RequestType: api.MarketRequestType(res.RequestType),
		Sort:        api.MarketSort(res.Sort),
		Variants:    make([]api.MarketBoardVariant, 0, len(res.Variants)),
	}
	for _, v := range res.Variants {
		item := api.MarketBoardVariant{
			RecipeId:        v.RecipeID,
			Quant:           v.Quant,
			ComputedAt:      v.ComputedAt,
			Stale:           v.Stale,
			SnapshotId:      v.SnapshotID,
			SettingsVersion: v.SettingsVersion,
			Rows:            make([]api.MarketBoardRow, 0, len(v.Rows)),
		}
		for _, row := range v.Rows {
			item.Rows = append(item.Rows, marketRowToAPI(row))
		}
		out.Variants = append(out.Variants, item)
	}
	return out
}

func marketGraphToAPI(res market.GraphResult) api.MarketGraphResponse {
	out := api.MarketGraphResponse{
		SpecVersion: api.N11,
		Model:       res.Model,
		Region:      res.Region,
		Variants:    make([]api.MarketGraphVariant, 0, len(res.Variants)),
	}
	for _, v := range res.Variants {
		item := api.MarketGraphVariant{
			RecipeId: v.RecipeID,
			Quant:    v.Quant,
			Offers:   make([]api.MarketGraphOffer, 0, len(v.Offers)),
			Links:    api.MarketVariantLinks{Board: v.Links.Board, Changes: v.Links.Changes},
		}
		for _, o := range v.Offers {
			item.Offers = append(item.Offers, api.MarketGraphOffer{
				OfferId:   o.OfferID,
				Provider:  marketNote(o.Provider),
				Platform:  o.Platform,
				NodeClass: o.NodeClass,
				NodeCount: o.NodeCount,
				NodesUp:   o.NodesUp,
				Links:     api.MarketOfferLinks{Board: o.Links.Board, Evidence: o.Links.Evidence},
			})
		}
		out.Variants = append(out.Variants, item)
	}
	return out
}

func marketSettingsToAPI(s perf.SettingsView) api.MarketSettings {
	return api.MarketSettings{
		Version:               s.Version,
		MinGapPct:             s.MinGapPct,
		MinRounds:             s.MinRounds,
		MaxFailureRatePct:     s.MaxFailureRatePct,
		LeaderHoldMinutes:     s.LeaderHoldMinutes,
		SlowCaseMarginPct:     s.SlowCaseMarginPct,
		ModelCheckMaxAgeHours: s.ModelCheckMaxAgeHours,
		RequireModelCheck:     s.RequireModelCheck,
	}
}

func marketEvidenceToAPI(res market.EvidenceResult) api.MarketEvidenceResponse {
	out := api.MarketEvidenceResponse{
		SpecVersion: api.N11,
		OfferId:     res.OfferID,
		Model:       res.Model,
		Region:      res.Region,
		RecipeId:    res.RecipeID,
		RequestType: api.MarketRequestType(res.RequestType),
		Provider:    marketNote(res.Provider),
		Platform:    res.Platform,
		NodeClass:   res.NodeClass,
		NodeCount:   res.NodeCount,
		NodesUp:     res.NodesUp,
		Definitions: api.MarketEvidenceDefinitions{
			RequestType:     res.Definitions.RequestType,
			TokensIn:        res.Definitions.TokensIn,
			TokensOut:       res.Definitions.TokensOut,
			IntervalSeconds: res.Definitions.IntervalSeconds,
			WindowSeconds:   res.Definitions.WindowSeconds,
			Rounds:          res.Definitions.Rounds,
			TimeoutSeconds:  res.Definitions.TimeoutSeconds,
			Metrics:         make(map[string]string, len(res.Definitions.Metrics)),
			Outcomes:        make([]api.MarketOutcomeDefinition, 0, len(res.Definitions.Outcomes)),
		},
		Settings:   marketSettingsToAPI(res.Settings),
		ComputedAt: res.ComputedAt,
		SnapshotId: res.SnapshotID,
		Stale:      res.Stale,
		Checks:     make([]api.MarketEvidenceCheck, 0, len(res.Checks)),
		NextAfter:  res.NextAfter,
		HasMore:    res.HasMore,
	}
	for k, v := range res.Definitions.Metrics {
		out.Definitions.Metrics[k] = v
	}
	for _, o := range res.Definitions.Outcomes {
		out.Definitions.Outcomes = append(out.Definitions.Outcomes, api.MarketOutcomeDefinition{
			Code: o.Code, Counted: o.Counted, Failure: o.Failure, Description: o.Description,
		})
	}
	if res.Row != nil {
		row := marketRowToAPI(*res.Row)
		out.Row = &row
	}
	for _, c := range res.Checks {
		out.Checks = append(out.Checks, api.MarketEvidenceCheck{
			Time: c.Time.UTC(), Node: c.Node, Outcome: c.Outcome,
			FirstTokenMs: c.FirstTokenMS, TotalMs: c.TotalMS,
		})
	}
	return out
}

func marketChangesToAPI(res market.ChangesResult) api.MarketChangesResponse {
	out := api.MarketChangesResponse{
		SpecVersion: api.N11,
		Model:       res.Model,
		Region:      res.Region,
		RequestType: api.MarketRequestType(res.RequestType),
		Changes:     make([]api.MarketBoardChange, 0, len(res.Changes)),
		NextBefore:  res.NextBefore,
		HasMore:     res.HasMore,
	}
	for _, c := range res.Changes {
		params := c.Reason.Params
		if params == nil {
			params = map[string]string{}
		}
		out.Changes = append(out.Changes, api.MarketBoardChange{
			Id:             "bc_" + strconv.FormatInt(c.ID, 10),
			At:             c.At.UTC(),
			RecipeId:       c.RecipeID,
			Kind:           api.MarketBoardChangeKind(c.Kind),
			OfferId:        c.OfferID,
			FromValue:      c.FromValue,
			ToValue:        c.ToValue,
			Reason:         api.MarketChangeReason{Code: c.Reason.Code, Text: c.Reason.Text, Params: params, Untrusted: c.Reason.Untrusted},
			SnapshotBefore: c.SnapshotBefore,
			SnapshotAfter:  c.SnapshotAfter,
		})
	}
	return out
}

// GetMarketBoard implements GET /v1/market/models/{model}/board.
func (s *apiServer) GetMarketBoard(w http.ResponseWriter, r *http.Request, model string, params api.GetMarketBoardParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.market == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	q := market.BoardQuery{WalletID: p.WalletID, Model: model}
	if params.RequestType != nil {
		q.RequestType = string(*params.RequestType)
	}
	if params.Sort != nil {
		q.Sort = string(*params.Sort)
	}
	if params.RecipeId != nil {
		q.RecipeID = *params.RecipeId
	}
	res, err := s.market.Board(r.Context(), q)
	if err != nil {
		writeMarketError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, marketBoardToAPI(res))
}

// GetMarketGraph implements GET /v1/market/models/{model}/graph.
func (s *apiServer) GetMarketGraph(w http.ResponseWriter, r *http.Request, model string) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.market == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	res, err := s.market.Graph(r.Context(), market.GraphQuery{WalletID: p.WalletID, Model: model})
	if err != nil {
		writeMarketError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, marketGraphToAPI(res))
}

// GetMarketOfferEvidence implements GET /v1/market/offers/{offer_id}/evidence.
func (s *apiServer) GetMarketOfferEvidence(w http.ResponseWriter, r *http.Request, offerID string, params api.GetMarketOfferEvidenceParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.market == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	q := market.EvidenceQuery{WalletID: p.WalletID, OfferID: offerID}
	if params.RequestType != nil {
		q.RequestType = string(*params.RequestType)
	}
	if params.After != nil {
		q.After = *params.After
	}
	if params.Limit != nil {
		q.Limit = *params.Limit
	}
	res, err := s.market.Evidence(r.Context(), q)
	if err != nil {
		writeMarketError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, marketEvidenceToAPI(res))
}

// GetMarketModelChanges implements GET /v1/market/models/{model}/changes.
func (s *apiServer) GetMarketModelChanges(w http.ResponseWriter, r *http.Request, model string, params api.GetMarketModelChangesParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.market == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	q := market.ChangesQuery{WalletID: p.WalletID, Model: model}
	if params.RequestType != nil {
		q.RequestType = string(*params.RequestType)
	}
	if params.Before != nil {
		q.Before = *params.Before
	}
	if params.Limit != nil {
		q.Limit = *params.Limit
	}
	res, err := s.market.Changes(r.Context(), q)
	if err != nil {
		writeMarketError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, marketChangesToAPI(res))
}
