package tokenflow

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/router"
)

const sessionBoardStaleAfter = 10 * time.Minute

// sessionBoardInfo is the fresh billboard snapshot used by B5-12 session
// routing. body/snapshotID are zero when the snapshot is missing, stale or
// unreadable (treated as no board; routing degrades, never fails a session
// for the board read). down/downSince also carry current deployment_health
// rows so pinned/requested offers can exclude down deployments.
type sessionBoardInfo struct {
	snapshotID int64
	body       *perf.Board
	offers     map[string]perf.BoardOffer
	tier       map[string]int
	down       map[string]bool
	downSince  map[string]time.Time
	busy       map[string]bool
	// providers holds offer-id -> provider display label resolved from the
	// snapshot (fresh or stale: identity is not a ranking input) and, when
	// needed, the variant's deployment providers.
	providers       map[string]RouteProviderView
	providersLoaded bool
}

func newSessionBoardInfo() *sessionBoardInfo {
	return &sessionBoardInfo{
		offers: map[string]perf.BoardOffer{}, tier: map[string]int{},
		down: map[string]bool{}, downSince: map[string]time.Time{},
		busy:      map[string]bool{},
		providers: map[string]RouteProviderView{},
	}
}

func boardProviderLabel(o perf.BoardOffer) (RouteProviderView, bool) {
	if o.Platform || o.OwnerID == "" {
		return RouteProviderView{Text: "Platform", Untrusted: false}, true
	}
	name := strings.TrimSpace(o.ProviderName)
	if name == "" {
		return RouteProviderView{}, false
	}
	return RouteProviderView{Text: name, Untrusted: true}, true
}

// loadSessionBoardInfo loads the newest board snapshot for one variant and
// request type inside the session transaction. Any read/decode/staleness
// failure degrades to no board (nil view).
func loadSessionBoardInfo(ctx context.Context, q *db.Queries, regionID, recipeID, requestType string, now time.Time) *sessionBoardInfo {
	info := newSessionBoardInfo()
	row, err := q.GetLatestBoardSnapshot(ctx, db.GetLatestBoardSnapshotParams{
		RegionID: regionID, RecipeID: recipeID, RequestType: requestType,
	})
	if err != nil {
		return info
	}
	computed := timeFrom(row.ComputedAt)
	var board perf.Board
	if err := json.Unmarshal(row.Body, &board); err != nil {
		return info
	}
	if computed.IsZero() {
		computed = board.ComputedAt
	}
	// Provider identity is stable; a stale snapshot still names providers
	// for reasons, but contributes no ranking tier/status/down signal.
	for _, o := range board.Offers {
		if label, ok := boardProviderLabel(o); ok {
			info.providers[o.OfferID] = label
		}
	}
	if computed.IsZero() || now.UTC().Sub(computed.UTC()) > sessionBoardStaleAfter {
		return info
	}
	if board.ComputedAt.IsZero() {
		board.ComputedAt = computed
	}
	info.snapshotID = row.ID
	info.body = &board
	best := make(map[string]bool, len(board.Best))
	for _, id := range board.Best {
		best[id] = true
	}
	for _, o := range board.Offers {
		info.offers[o.OfferID] = o
		if o.State == "ranked" {
			tier := 0
			if !best[o.OfferID] {
				tier = o.Ranks["answer_time"]
			}
			if tier > 0 || best[o.OfferID] {
				for _, dep := range o.Deployments {
					info.tier[dep] = tier
				}
			}
		}
		if o.Status == "down" {
			since := o.StatusSince
			if since.IsZero() {
				since = computed
			}
			for _, dep := range o.Deployments {
				info.down[dep] = true
				info.downSince[dep] = since
			}
		}
	}
	return info
}

func loadSessionDownDeployments(ctx context.Context, q *db.Queries, info *sessionBoardInfo, deploymentIDs []string) {
	if len(deploymentIDs) == 0 {
		return
	}
	rows, err := q.ListDownDeploymentsForIDs(ctx, deploymentIDs)
	if err != nil {
		return // board read is a ranking input: degrade
	}
	for _, row := range rows {
		info.down[row.DeploymentID] = true
		if t := timeFrom(row.ChangedAt); !t.IsZero() {
			info.downSince[row.DeploymentID] = t
		}
	}
}

func loadSessionBusyDeployments(ctx context.Context, q *db.Queries, info *sessionBoardInfo, deploymentIDs []string, now time.Time) {
	if len(deploymentIDs) == 0 || info.body == nil {
		return
	}
	rows, err := q.ListBusyDeploymentsForIDs(ctx, db.ListBusyDeploymentsForIDsParams{
		DeploymentIds: deploymentIDs,
		Since:         ts(now.Add(-5 * time.Minute)),
	})
	if err != nil {
		return
	}
	for _, id := range rows {
		info.busy[id] = true
	}
}

func candidateOfferID(regionID, recipeID string, c router.Candidate) string {
	return perf.OfferID(regionID, recipeID, c.OwnerID)
}

func buildSessionBoardView(info *sessionBoardInfo, regionID, recipeID, previousOffer string, cands []router.Candidate) *router.BoardView {
	if info == nil || info.body == nil {
		return nil
	}
	preferred := make(map[string]bool)
	if previousOffer != "" {
		for _, c := range cands {
			if candidateOfferID(regionID, recipeID, c) == previousOffer {
				preferred[c.DeploymentID] = true
			}
		}
		if prev, ok := info.offers[previousOffer]; ok {
			for _, dep := range prev.Deployments {
				preferred[dep] = true
			}
		}
	}
	return &router.BoardView{
		SnapshotID: info.snapshotID,
		Tier:       info.tier,
		Down:       info.down,
		Busy:       info.busy,
		Preferred:  preferred,
	}
}

// hydrateSessionProviderLabels resolves offer ids to provider labels from
// the variant's deployments when the snapshot did not name one. It is a
// best-effort naming read for reasons (never a ranking input); failures
// leave the label as "Unknown provider". It runs only when a reason needs
// a label the snapshot did not carry.
func hydrateSessionProviderLabels(ctx context.Context, q *db.Queries, info *sessionBoardInfo, regionID, recipeID string) {
	if info == nil || info.providersLoaded {
		return
	}
	info.providersLoaded = true
	labels, err := offerProviders(ctx, q, regionID, recipeID)
	if err != nil {
		return
	}
	for id, p := range labels {
		if _, ok := info.providers[id]; ok {
			continue
		}
		if p == nil || strings.TrimSpace(p.Text) == "" {
			info.providers[id] = RouteProviderView{Text: "Unknown provider", Untrusted: true}
			continue
		}
		info.providers[id] = *p
	}
}

func providerLabelForOffer(info *sessionBoardInfo, offerID string) RouteProviderView {
	if offerID == "" {
		return RouteProviderView{}
	}
	if info != nil {
		if label, ok := info.providers[offerID]; ok && label.Text != "" {
			return label
		}
		if o, ok := info.offers[offerID]; ok {
			if label, ok := boardProviderLabel(o); ok {
				return label
			}
		}
	}
	return RouteProviderView{Text: "Unknown provider", Untrusted: true}
}

// hasProviderLabel reports whether the snapshot already names the offer's
// provider (true for the empty offer id).
func hasProviderLabel(info *sessionBoardInfo, offerID string) bool {
	if info == nil || offerID == "" {
		return true
	}
	if label, ok := info.providers[offerID]; ok && label.Text != "" {
		return true
	}
	if o, ok := info.offers[offerID]; ok {
		_, named := boardProviderLabel(o)
		return named
	}
	return false
}

func providerRef(v RouteProviderView) *RouteProviderView {
	if v.Text == "" {
		return nil
	}
	cp := v
	return &cp
}

func sessionRouteView(id int64, at time.Time, spec sessionTrailSpec, text string, params map[string]string) *RouteChangeView {
	view := &RouteChangeView{
		ID:    id,
		At:    at,
		Kind:  spec.kind,
		Actor: RouteActorView{Kind: spec.actorKind, ID: spec.actorID},
		Reason: RouteReasonView{
			Code: spec.code, Text: text, Params: cloneParams(params),
			Untrusted: routeReasonUntrusted(spec.kind, spec.code),
		},
		SessionID:  spec.sessionID,
		SnapshotID: spec.snapshotID,
	}
	if spec.fromOffer != "" {
		view.From = &RouteOfferRefView{OfferID: spec.fromOffer, Provider: providerRef(spec.fromProvider)}
	}
	if spec.toOffer != "" {
		view.To = &RouteOfferRefView{OfferID: spec.toOffer, Provider: providerRef(spec.toProvider)}
	}
	if spec.before != nil {
		cp := *spec.before
		view.Before = &cp
	}
	if spec.after != nil {
		cp := *spec.after
		view.After = &cp
	}
	return view
}

func cloneParams(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// sessionTrailSpec carries the route_changes row for a session decision.
type sessionTrailSpec struct {
	kind         string
	code         string
	params       map[string]string
	fromOffer    string
	toOffer      string
	fromProvider RouteProviderView
	toProvider   RouteProviderView
	actorKind    string
	actorID      string
	before       *routelog.Preference
	after        *routelog.Preference
	sessionID    string
	snapshotID   int64
}

// writeSessionRoute renders the strict reason, appends route_changes plus its
// audit_log row in the caller's transaction, and returns the trail view.
func writeSessionRoute(ctx context.Context, q *db.Queries, contractID, walletID, regionID, agentID string, at time.Time, spec sessionTrailSpec) (*RouteChangeView, error) {
	text, err := routelog.RenderReason(spec.kind, spec.code, spec.params)
	if err != nil {
		return nil, fmt.Errorf("tokenflow: session route reason: %w", err)
	}
	entry := routelog.Entry{
		ContractID: contractID, WalletID: walletID, RegionID: regionID,
		Kind: spec.kind, ActorKind: spec.actorKind, ActorID: spec.actorID,
		AuditAgentID: agentID,
		FromOfferID:  spec.fromOffer, ToOfferID: spec.toOffer,
		Before: spec.before, After: spec.after,
		Code: spec.code, Params: spec.params,
		SessionID: spec.sessionID, SnapshotID: spec.snapshotID, At: at,
	}
	id, err := routelog.Record(ctx, q, entry)
	if err != nil {
		return nil, err
	}
	return sessionRouteView(id, at, spec, text, spec.params), nil
}

// buildSessionTrailSpec chooses provider_selected/provider_changed codes in
// the 8.4 priority order. It returns nil when the provider is unchanged.
type sessionTrailInput struct {
	boardInfo          *sessionBoardInfo
	requestType        string
	strategy           string
	previousOfferID    string
	previousDeployment string
	prevOfferAdmitted  bool
	selectedOfferID    string
	selectedProvider   RouteProviderView
	requestedOffer     string
	pinnedSource       string // "request" | "saved" | ""
	requestHasStrategy bool
	snapshotID         int64
	agentID            string
}

func buildSessionTrailSpec(in sessionTrailInput) *sessionTrailSpec {
	toProvider := in.selectedProvider
	if toProvider.Text == "" {
		toProvider = RouteProviderView{Text: "Unknown provider", Untrusted: true}
	}
	if in.previousOfferID == "" {
		actorKind, actorID := "system", ""
		explicitOfferSelected := in.requestedOffer != "" && in.requestedOffer == in.selectedOfferID
		if explicitOfferSelected || (in.requestedOffer == "" && in.requestHasStrategy) {
			actorKind, actorID = "agent", in.agentID
		}
		return &sessionTrailSpec{
			kind: "provider_selected", code: "first_session",
			params:  map[string]string{"to": toProvider.Text, "strategy": in.strategy},
			toOffer: in.selectedOfferID, toProvider: toProvider,
			actorKind: actorKind, actorID: actorID,
			snapshotID: in.snapshotID,
		}
	}
	if in.previousOfferID == in.selectedOfferID {
		return nil
	}
	fromProvider := providerLabelForOffer(in.boardInfo, in.previousOfferID)
	fromName, toName := fromProvider.Text, toProvider.Text
	base := map[string]string{"from": fromName, "to": toName}
	spec := &sessionTrailSpec{
		kind: "provider_changed", fromOffer: in.previousOfferID, toOffer: in.selectedOfferID,
		fromProvider: fromProvider, toProvider: toProvider,
		actorKind: "system", snapshotID: in.snapshotID,
	}
	offers := in.boardInfo.offers
	prevOffer, hasPrev := offers[in.previousOfferID]
	selOffer, hasSel := offers[in.selectedOfferID]
	prevDown := false
	var prevDownSince time.Time
	if in.previousDeployment != "" && in.boardInfo.down[in.previousDeployment] {
		prevDown = true
		prevDownSince = in.boardInfo.downSince[in.previousDeployment]
	}
	if hasPrev && prevOffer.Status == "down" {
		prevDown = true
		if prevDownSince.IsZero() {
			prevDownSince = prevOffer.StatusSince
		}
	}
	prevFailing := hasPrev && prevOffer.State == "failing_checks"

	switch {
	case in.requestedOffer != "" && in.selectedOfferID == in.requestedOffer:
		spec.code = "requested"
		spec.params = base
		spec.actorKind = "agent"
		spec.actorID = in.agentID
	case in.pinnedSource == "saved":
		spec.code = "choice_applied"
		spec.params = base
	case prevDown:
		spec.code = "previous_down"
		spec.params = map[string]string{"from": fromName, "to": toName, "since": formatSessionSince(prevDownSince)}
	case !in.prevOfferAdmitted:
		spec.code = "previous_unavailable"
		spec.params = base
	case prevFailing:
		spec.code = "previous_failing"
		spec.params = map[string]string{
			"from": fromName, "to": toName,
			"failures": strconv.Itoa(prevOffer.Failures), "checks": strconv.Itoa(prevOffer.Checks),
		}
	default:
		better, tieBreak, rounds := sessionBetterProvider(in.boardInfo, in.previousOfferID, in.selectedOfferID)
		if better && hasPrev && hasSel && prevOffer.TypicalMS != nil && selOffer.TypicalMS != nil {
			spec.code = "better_provider"
			spec.params = map[string]string{
				"from": fromName, "to": toName,
				"request_type": in.requestType,
				"to_seconds":   sessionSeconds(selOffer.TypicalMS),
				"from_seconds": sessionSeconds(prevOffer.TypicalMS),
				"rounds":       strconv.Itoa(rounds),
			}
		} else if tieBreak != "" {
			spec.code = "better_tie_break"
			spec.params = map[string]string{"from": fromName, "to": toName, "tie_break": tieBreak}
		} else {
			spec.code = "strategy_order"
			spec.params = map[string]string{"from": fromName, "to": toName, "strategy": in.strategy}
		}
	}
	return spec
}

func sessionBetterProvider(info *sessionBoardInfo, fromOffer, toOffer string) (bool, string, int) {
	prev, ok1 := info.offers[fromOffer]
	cur, ok2 := info.offers[toOffer]
	if !ok1 || !ok2 {
		return false, "", 0
	}
	prevRank := prev.Ranks["answer_time"]
	curRank := cur.Ranks["answer_time"]
	prevBest := sessionContains(info.body.Best, fromOffer)
	curBest := sessionContains(info.body.Best, toOffer)
	if cur.State == "ranked" && prev.State == "ranked" {
		if curRank > 0 && prevRank > 0 && curRank < prevRank {
			rounds := sessionSharedRounds(info.body, fromOffer, toOffer)
			return true, "", rounds
		}
		if curRank > 0 && prevRank > 0 && curRank == prevRank && curBest && !prevBest {
			curPrice, prevPrice := cur.Ranks["price"], prev.Ranks["price"]
			if curPrice > 0 && prevPrice > 0 && curPrice < prevPrice {
				return false, "lower price", 0
			}
			return false, "better slow case", 0
		}
	}
	return false, "", 0
}

func sessionSharedRounds(board *perf.Board, fromOffer, toOffer string) int {
	if board != nil {
		for _, p := range board.Pairs {
			if (p.A == fromOffer && p.B == toOffer) || (p.A == toOffer && p.B == fromOffer) {
				return p.Rounds
			}
		}
	}
	return 0
}

func sessionContains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func sessionSeconds(ms *int64) string {
	if ms == nil || *ms < 0 {
		return "0.0"
	}
	tenths := (*ms + 50) / 100
	return strconv.FormatInt(tenths/10, 10) + "." + strconv.Itoa(int(tenths%10))
}

func formatSessionSince(t time.Time) string {
	if t.IsZero() {
		return "00:00 UTC"
	}
	return t.UTC().Format("15:04") + " UTC"
}

// recordSessionRefusal writes a switch_refused trail row in a new short
// transaction after the main session transaction rolled back. A failure here
// is returned as an error (500), never as the refusal.
func (s *Service) recordSessionRefusal(ctx context.Context, contractID, walletID, regionID, agentID string, at time.Time, spec sessionTrailSpec) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	if _, err := writeSessionRoute(ctx, q, contractID, walletID, regionID, agentID, at, spec); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func nullableInt8(v int64) pgtype.Int8 {
	if v <= 0 {
		return pgtype.Int8{}
	}
	return pgtype.Int8{Int64: v, Valid: true}
}
