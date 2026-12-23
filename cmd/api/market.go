// B5-09 read API: provider performance billboard, graph, evidence and board
// change trail (docs/PERFORMANCE-BILLBOARD-BUILD.md). Every route requires
// the normal bearer token and request signature; responses never contain
// deployment ids, node ids, owner ids or prober names.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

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

const (
	// B5-10 live board stream limits (docs/PERFORMANCE-BILLBOARD-BUILD.md):
	// 3 concurrent streams per agent and 100 per process.
	marketStreamMaxPerAgent = 3
	marketStreamMaxTotal    = 100
)

// marketStreamLimiter bounds concurrent market board SSE streams per agent
// and per process (one limiter per apiServer).
type marketStreamLimiter struct {
	total       chan struct{}
	maxPerAgent int
	mu          sync.Mutex
	agentCounts map[string]int
}

func newMarketStreamLimiter(maxTotal, maxPerAgent int) *marketStreamLimiter {
	if maxTotal <= 0 {
		maxTotal = marketStreamMaxTotal
	}
	if maxPerAgent <= 0 {
		maxPerAgent = marketStreamMaxPerAgent
	}
	return &marketStreamLimiter{
		total: make(chan struct{}, maxTotal), maxPerAgent: maxPerAgent,
		agentCounts: make(map[string]int),
	}
}

func (l *marketStreamLimiter) acquire(agentID string) bool {
	if l == nil {
		return false
	}
	select {
	case l.total <- struct{}{}:
	default:
		return false
	}
	l.mu.Lock()
	if l.agentCounts[agentID] >= l.maxPerAgent {
		l.mu.Unlock()
		<-l.total
		return false
	}
	l.agentCounts[agentID]++
	l.mu.Unlock()
	return true
}

func (l *marketStreamLimiter) release(agentID string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if n := l.agentCounts[agentID]; n <= 1 {
		delete(l.agentCounts, agentID)
	} else {
		l.agentCounts[agentID] = n - 1
	}
	l.mu.Unlock()
	<-l.total
}

func newestMarketSnapshotID(res market.BoardResult) int64 {
	var newest int64
	for _, v := range res.Variants {
		if v.SnapshotID > newest {
			newest = v.SnapshotID
		}
	}
	return newest
}

func writeMarketBoardSSEEvent(w io.Writer, res market.BoardResult) error {
	data, err := json.Marshal(marketBoardToAPI(res))
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "id: %d\nevent: board\n", newestMarketSnapshotID(res))
	normalized := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(data))
	for _, line := range strings.Split(normalized, "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err = io.WriteString(w, b.String())
	return err
}

// StreamMarketBoard implements GET /v1/market/models/{model}/stream as a
// Server-Sent Events stream following StreamEvents: the present board is
// sent as event `board`, the newest snapshot id is polled every 5 s and a new
// board event is sent only when it changes, keepalive comments go out every
// 15 s, the access token is re-checked every 30 s and the stream ends when
// the token expires, is revoked, or the client disconnects. Stream counts are
// capped at 3 per agent and 100 per process (429 with Retry-After).
func (s *apiServer) StreamMarketBoard(w http.ResponseWriter, r *http.Request, model string, params api.StreamMarketBoardParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.market == nil || s.marketStreams == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	var streamCtx context.Context
	var cancel context.CancelFunc
	if !p.ExpiresAt.IsZero() {
		remaining := p.ExpiresAt.Sub(s.clock())
		if remaining <= 0 {
			apierr.WriteError(w, apierr.New(apierr.CodeTokenExpired, "access token expired"))
			return
		}
		streamCtx, cancel = context.WithTimeout(r.Context(), remaining)
	} else {
		streamCtx, cancel = context.WithCancel(r.Context())
	}
	defer cancel()

	if !s.marketStreams.acquire(p.AgentID) {
		// Advisory minimum backoff: the limiter cannot know when an existing
		// stream closes, so clients should wait after this hint.
		w.Header().Set("Retry-After", "5")
		apierr.WriteError(w, apierr.New(apierr.CodeRateLimited, "too many concurrent market streams", "retry after 5 s"))
		return
	}
	defer s.marketStreams.release(p.AgentID)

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
	res, err := s.market.Board(streamCtx, q)
	if err != nil {
		writeMarketError(w, err)
		return
	}

	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && s.logger != nil {
		// The server has a 30 s WriteTimeout; failing to clear it would cut
		// long-lived streams. Surface the diagnostic without failing clients
		// whose ResponseWriter does not support deadlines (e.g. test fakes).
		s.logger.Warn("market stream: could not clear write deadline", "error", err)
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-store")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flush := func() error {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
			return nil
		}
		return rc.Flush()
	}
	if err := writeSSEComment(w, "connected"); err != nil {
		return
	}
	if err := flush(); err != nil {
		return
	}
	lastSnapshotID := newestMarketSnapshotID(res)
	if err := writeMarketBoardSSEEvent(w, res); err != nil {
		return
	}
	if err := flush(); err != nil {
		return
	}

	poll := s.marketStreamPoll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	heartbeat := s.marketStreamHeartbeat
	if heartbeat <= 0 {
		heartbeat = 15 * time.Second
	}
	reauth := s.marketStreamReauth
	if reauth <= 0 {
		reauth = 30 * time.Second
	}
	pollTicker := time.NewTicker(poll)
	defer pollTicker.Stop()
	heartbeatTicker := time.NewTicker(heartbeat)
	defer heartbeatTicker.Stop()
	reauthTicker := time.NewTicker(reauth)
	defer reauthTicker.Stop()
	authorized := func() bool {
		if s.authMW == nil {
			return true
		}
		_, err := s.authMW.CheckToken(streamCtx, r)
		return err == nil
	}

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-pollTicker.C:
			if !authorized() {
				return
			}
			next, err := s.market.Board(streamCtx, q)
			if err != nil {
				return
			}
			newest := newestMarketSnapshotID(next)
			if newest == lastSnapshotID {
				continue
			}
			lastSnapshotID = newest
			if err := writeMarketBoardSSEEvent(w, next); err != nil {
				return
			}
			if err := flush(); err != nil {
				return
			}
		case <-reauthTicker.C:
			if !authorized() {
				return
			}
		case <-heartbeatTicker.C:
			if err := writeSSEComment(w, "keepalive"); err != nil {
				return
			}
			if err := flush(); err != nil {
				return
			}
		}
	}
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
