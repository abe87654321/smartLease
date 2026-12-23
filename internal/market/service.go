package market

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/routelog"
)

// Service builds the read-only billboard views from stored snapshots,
// deployments and probe samples.
type Service struct {
	store   Store
	catalog *pricing.Catalog
	now     func() time.Time
}

// NewService validates dependencies and builds the market read service.
func NewService(store Store, catalog *pricing.Catalog, now func() time.Time) (*Service, error) {
	if store == nil {
		return nil, errors.New("market: store is required")
	}
	if catalog == nil {
		return nil, errors.New("market: pricing catalog is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, catalog: catalog, now: now}, nil
}

type callerContext struct {
	contracts map[string]bool   // recipe_id -> the caller has a signed contract
	current   map[string]string // recipe_id -> the caller's current offer id
}

func buildCallerContext(contracts []WalletContract) callerContext {
	ctx := callerContext{contracts: map[string]bool{}, current: map[string]string{}}
	latest := map[string]time.Time{}
	consider := func(recipe, offer string, at *time.Time) {
		if recipe == "" || offer == "" {
			return
		}
		ts := time.Time{}
		if at != nil {
			ts = at.UTC()
		}
		cur, ok := latest[recipe]
		if !ok || ts.After(cur) {
			latest[recipe] = ts
			ctx.current[recipe] = offer
		}
	}
	for _, c := range contracts {
		if c.RecipeID == "" {
			continue
		}
		ctx.contracts[c.RecipeID] = true
		consider(c.RecipeID, c.PreferenceOfferID, c.PreferenceUpdatedAt)
		consider(c.RecipeID, c.SessionOfferID, c.SessionCreatedAt)
	}
	return ctx
}

func (s *Service) knownModel(model string) bool {
	if model == "" {
		return false
	}
	for _, m := range s.catalog.Models() {
		if m.Model == model {
			return true
		}
	}
	return false
}

func (s *Service) modelRecipes(regionID, model, recipeID string) ([]pricing.Recipe, error) {
	recipes, err := s.catalog.Recipes(regionID)
	if err != nil {
		if errors.Is(err, pricing.ErrNotFound) {
			return nil, ErrUnknownModel
		}
		return nil, err
	}
	out := make([]pricing.Recipe, 0)
	for _, r := range recipes {
		if r.Model != model {
			continue
		}
		if recipeID != "" && r.RecipeID != recipeID {
			continue
		}
		out = append(out, r)
	}
	if recipeID != "" && len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}

func normalizeRequestType(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = perf.RequestChat
	}
	if _, ok := perf.RequestType(raw); !ok {
		return "", ErrInvalidInput
	}
	return raw, nil
}

func normalizeSort(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = SortAnswerTime
	}
	switch raw {
	case SortAnswerTime, SortFirstWord, SortWritingSpeed, SortSlowCase, SortPrice:
		return raw, nil
	default:
		return "", ErrInvalidInput
	}
}

func normalizeLimit(limit int) (int, error) {
	if limit == 0 {
		return defaultLimit, nil
	}
	if limit < 1 || limit > maxLimit {
		return 0, ErrInvalidInput
	}
	return limit, nil
}

func isStale(computedAt, now time.Time) bool {
	if computedAt.IsZero() {
		return true
	}
	return now.UTC().Sub(computedAt.UTC()) > StaleAfter
}

func providerView(platform bool, name string) Provider {
	if platform {
		return Provider{Text: "Platform", Untrusted: false}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Unknown provider"
	}
	return Provider{Text: name, Untrusted: true}
}

func providerForBoardOffer(o perf.BoardOffer) Provider {
	return providerView(o.Platform || o.OwnerID == "", o.ProviderName)
}

func providerForOffer(o perf.Offer) Provider {
	return providerView(o.Platform || o.OwnerID == "", o.ProviderName)
}

func filterOffers(deployments []perf.OfferDeployment, regionID, model string) []perf.Offer {
	filtered := make([]perf.OfferDeployment, 0, len(deployments))
	for _, d := range deployments {
		if d.RegionID == regionID && d.Model == model {
			filtered = append(filtered, d)
		}
	}
	return perf.GroupOffers(filtered)
}

func filterRegionDeployments(deployments []perf.OfferDeployment, regionID string) []perf.OfferDeployment {
	out := make([]perf.OfferDeployment, 0, len(deployments))
	for _, d := range deployments {
		if d.RegionID == regionID {
			out = append(out, d)
		}
	}
	return out
}

// Board implements GET /v1/market/models/{model}/board.
func (s *Service) Board(ctx context.Context, q BoardQuery) (BoardResult, error) {
	model := strings.TrimSpace(q.Model)
	if !s.knownModel(model) {
		return BoardResult{}, ErrUnknownModel
	}
	requestType, err := normalizeRequestType(q.RequestType)
	if err != nil {
		return BoardResult{}, err
	}
	sortKey, err := normalizeSort(q.Sort)
	if err != nil {
		return BoardResult{}, err
	}
	regionID, err := s.store.WalletRegion(ctx, q.WalletID)
	if err != nil {
		return BoardResult{}, err
	}
	recipeID := strings.TrimSpace(q.RecipeID)
	recipes, err := s.modelRecipes(regionID, model, recipeID)
	if err != nil {
		return BoardResult{}, err
	}
	now := s.now().UTC()

	snapshots, err := s.store.LatestSnapshots(ctx, SnapshotQuery{
		RegionID: regionID, Model: model, RequestType: requestType, RecipeID: recipeID,
	})
	if err != nil {
		return BoardResult{}, err
	}
	snapByRecipe := make(map[string]Snapshot, len(snapshots))
	for _, snap := range snapshots {
		snapByRecipe[snap.RecipeID] = snap
	}

	contracts, err := s.store.WalletContracts(ctx, WalletContractsQuery{
		WalletID: q.WalletID, RegionID: regionID, Model: model,
	})
	if err != nil {
		return BoardResult{}, err
	}
	caller := buildCallerContext(contracts)

	// Only load deployments when a recipe has no snapshot yet (empty
	// measuring board) or for the graph. One call serves all variants.
	var activeDeployments []perf.OfferDeployment
	needDeployments := false
	for _, r := range recipes {
		if _, ok := snapByRecipe[r.RecipeID]; !ok {
			needDeployments = true
			break
		}
	}
	if needDeployments {
		activeDeployments, err = s.store.ActiveDeployments(ctx, now)
		if err != nil {
			return BoardResult{}, err
		}
	}

	priceAmount, priceCurrency, err := s.requestTypePrice(regionID, model, requestType)
	if err != nil {
		return BoardResult{}, err
	}

	variants := make([]BoardVariant, 0, len(recipes))
	for _, recipe := range recipes {
		if snap, ok := snapByRecipe[recipe.RecipeID]; ok {
			computedAt := snap.Board.ComputedAt
			if computedAt.IsZero() {
				computedAt = snap.ComputedAt
			}
			settingsVersion := snap.Board.SettingsVersion
			if settingsVersion == "" {
				settingsVersion = snap.SettingsVersion
			}
			if settingsVersion == "" {
				settingsVersion = perf.DefaultSettings.Version
			}
			stale := isStale(computedAt, now)
			computedPtr := computedAt.UTC()
			v, err := buildBoardVariant(recipe, snap.Board, snap.ID, &computedPtr, settingsVersion, stale, caller, sortKey)
			if err != nil {
				return BoardResult{}, err
			}
			variants = append(variants, v)
			continue
		}
		// No snapshot yet: synthesize the empty board from active deployments
		// so "no probe data" still returns rows in the measuring state.
		offers := offersForRecipe(filterOffers(activeDeployments, regionID, model), recipe.RecipeID, model, regionID)
		board := buildEmptyBoard(regionID, model, recipe.RecipeID, requestType, now, priceAmount, priceCurrency, offers)
		v, err := buildBoardVariant(recipe, board, 0, nil, perf.DefaultSettings.Version, true, caller, sortKey)
		if err != nil {
			return BoardResult{}, err
		}
		variants = append(variants, v)
	}
	return BoardResult{
		Model: model, Region: regionID, RequestType: requestType, Sort: sortKey, Variants: variants,
	}, nil
}

func offersForRecipe(offers []perf.Offer, recipeID, model, regionID string) []perf.Offer {
	out := make([]perf.Offer, 0)
	for _, o := range offers {
		if o.RegionID == regionID && o.RecipeID == recipeID && o.Model == model {
			out = append(out, o)
		}
	}
	return out
}

func buildEmptyBoard(regionID, model, recipeID, requestType string, now time.Time, priceAmount, priceCurrency string, offers []perf.Offer) perf.Board {
	inputs := make([]perf.BoardInputOffer, 0, len(offers))
	for _, o := range offers {
		io := perf.BoardInputOffer{
			OfferID: o.OfferID, RegionID: o.RegionID, RecipeID: o.RecipeID, Model: o.Model,
			OwnerID: o.OwnerID, ProviderName: o.ProviderName, Platform: o.Platform,
			PriceAmount: priceAmount,
		}
		for _, d := range o.Deployments {
			io.Deployments = append(io.Deployments, perf.BoardInputDeployment{
				DeploymentID: d.DeploymentID, NodeClass: d.NodeClass,
				HealthKnown: d.HealthKnown, Up: d.HealthUp, StatusSince: d.HealthChangedAt,
				Sellable: d.Sellable, Samples: nil,
			})
		}
		inputs = append(inputs, io)
	}
	return perf.BuildBoard(perf.BoardInput{
		Region: regionID, RecipeID: recipeID, Model: model, RequestType: requestType,
		Now: now, Settings: perf.DefaultSettings,
		PriceAmount: priceAmount, PriceCurrency: priceCurrency, Offers: inputs,
	})
}

func (s *Service) requestTypePrice(regionID, model, requestType string) (string, string, error) {
	spec, ok := perf.RequestType(requestType)
	if !ok {
		return "", "", ErrInvalidInput
	}
	prices, err := s.catalog.TokenMarket(regionID)
	if err != nil {
		return "", "", err
	}
	var chosen *pricing.UsagePrice
	for i := range prices {
		if prices[i].Model == model {
			chosen = &prices[i]
			break
		}
	}
	currency := ""
	for _, reg := range s.catalog.Regions() {
		if reg.ID == regionID {
			currency = string(reg.Currency)
			break
		}
	}
	if chosen == nil {
		return "0", currency, nil
	}
	inFactor := decimal.NewFromInt(int64(spec.TokensIn)).Div(decimal.NewFromInt(1_000_000))
	outFactor := decimal.NewFromInt(int64(spec.TokensOut)).Div(decimal.NewFromInt(1_000_000))
	a, err := chosen.Per1MIn.MulDecimal(inFactor)
	if err != nil {
		return "", "", err
	}
	b, err := chosen.Per1MOut.MulDecimal(outFactor)
	if err != nil {
		return "", "", err
	}
	total, err := a.Add(b)
	if err != nil {
		return "", "", err
	}
	return total.ValueString(), string(total.Currency()), nil
}

func buildBoardVariant(recipe pricing.Recipe, board perf.Board, snapshotID int64, computedAt *time.Time, settingsVersion string, stale bool, caller callerContext, sortKey string) (BoardVariant, error) {
	settings := board.Settings
	if settings.Version == "" {
		settings = perf.DefaultSettings
	}
	currentOffer := caller.current[recipe.RecipeID]
	sameContract := caller.contracts[recipe.RecipeID]
	recommendedOffer := ""
	if !stale {
		if currentOffer != "" && containsString(board.Best, currentOffer) {
			recommendedOffer = currentOffer
		} else if board.Leader != "" {
			recommendedOffer = board.Leader
		}
	}
	rows := make([]BoardRow, 0, len(board.Offers))
	for _, o := range board.Offers {
		row, err := buildBoardRow(o, board, settings, sortKey, currentOffer, sameContract, recommendedOffer)
		if err != nil {
			return BoardVariant{}, err
		}
		rows = append(rows, row)
	}
	stateOrder := func(s string) int {
		switch s {
		case "ranked":
			return 0
		case "measuring":
			return 1
		case "failing_checks":
			return 2
		case "model_check_failed":
			return 3
		default:
			return 4
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		ao, bo := stateOrder(a.State), stateOrder(b.State)
		if ao != bo {
			return ao < bo
		}
		if a.State == "ranked" {
			ar, br := 1<<30, 1<<30
			if a.Rank != nil {
				ar = *a.Rank
			}
			if b.Rank != nil {
				br = *b.Rank
			}
			if ar != br {
				return ar < br
			}
		}
		return a.OfferID < b.OfferID
	})
	return BoardVariant{
		RecipeID: recipe.RecipeID, Quant: recipe.Quant, ComputedAt: computedAt, Stale: stale,
		SnapshotID: snapshotID, SettingsVersion: settingsVersion, Rows: rows,
	}, nil
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func buildBoardRow(o perf.BoardOffer, board perf.Board, settings perf.Settings, sortKey, currentOffer string, sameContract bool, recommendedOffer string) (BoardRow, error) {
	var rank *int
	if o.State == "ranked" {
		if r, ok := o.Ranks[sortKey]; ok && r > 0 {
			rr := r
			rank = &rr
		}
	}
	tied := false
	if rank != nil {
		count := 0
		for _, other := range board.Offers {
			if other.State != "ranked" {
				continue
			}
			if other.Ranks[sortKey] == *rank {
				count++
			}
		}
		tied = count > 1
	}
	reasons, err := buildBoardReasons(o, board, settings, sortKey, rank, tied)
	if err != nil {
		return BoardRow{}, err
	}
	return BoardRow{
		OfferID:          o.OfferID,
		Provider:         providerForBoardOffer(o),
		Platform:         o.Platform || o.OwnerID == "",
		NodeClass:        o.NodeClasses,
		NodeCount:        o.NodeCount,
		NodesUp:          o.NodesUp,
		Rank:             rank,
		Tied:             tied,
		Recommended:      recommendedOffer != "" && o.OfferID == recommendedOffer,
		Current:          currentOffer != "" && o.OfferID == currentOffer,
		State:            o.State,
		Status:           o.Status,
		StatusSince:      o.StatusSince,
		TypicalMS:        o.TypicalMS,
		SlowCaseMS:       o.SlowCaseMS,
		FirstWordMS:      o.FirstWordMS,
		WritingSpeedTokS: o.SpeedTokS,
		SuccessPct:       o.SuccessPct,
		Checks:           o.Checks,
		Failures:         o.Failures,
		Rounds:           o.Rounds,
		Price:            Price{Amount: board.Price.Amount, Currency: board.Price.Currency},
		Switch:           SwitchView{SameContract: sameContract},
		Reasons:          reasons,
		LastCheckAt:      o.LastCheckAt,
	}, nil
}

func boardOfferByID(board perf.Board, id string) (perf.BoardOffer, bool) {
	for _, o := range board.Offers {
		if o.OfferID == id {
			return o, true
		}
	}
	return perf.BoardOffer{}, false
}

func buildBoardReasons(o perf.BoardOffer, board perf.Board, settings perf.Settings, sortKey string, rank *int, tied bool) ([]Reason, error) {
	add := func(dst []Reason, code string, params map[string]string, untrusted bool) ([]Reason, error) {
		text, err := routelog.RenderReason(routelog.OfferReasonKind, code, params)
		if err != nil {
			return nil, fmt.Errorf("render offer reason %s: %w", code, err)
		}
		return append(dst, Reason{Code: code, Text: text, Untrusted: untrusted}), nil
	}
	var out []Reason
	var err error
	requestType := board.RequestType
	if requestType == "" {
		requestType = perf.RequestChat
	}
	minRounds := settings.MinRounds
	if minRounds <= 0 {
		minRounds = perf.DefaultSettings.MinRounds
	}
	switch o.State {
	case "unavailable":
		switch o.Status {
		case "down":
			out, err = add(out, "down", map[string]string{"since": formatSince(o.StatusSince)}, false)
		case "draining":
			out, err = add(out, "draining", nil, false)
		}
	case "measuring":
		out, err = add(out, "measuring", map[string]string{
			"rounds": strconv.Itoa(o.Rounds), "min_rounds": strconv.Itoa(minRounds),
		}, false)
	case "failing_checks":
		out, err = add(out, "failing_checks", map[string]string{
			"failures": strconv.Itoa(o.Failures), "checks": strconv.Itoa(o.Checks),
		}, false)
	case "model_check_failed":
		out, err = add(out, "not_model_checked", nil, false)
	case "ranked":
		if o.Status == "slow" {
			out, err = add(out, "slower_than_usual", map[string]string{"since": formatSince(o.StatusSince)}, false)
			if err != nil {
				return nil, err
			}
		}
		if rank != nil {
			switch {
			case tied:
				other, ok := tiedOther(board, o.OfferID, sortKey, *rank)
				if ok {
					otherProv := providerForBoardOffer(other)
					gap := tiedGap(board, o, other)
					out, err = add(out, "tied", map[string]string{
						"other": otherProv.Text, "gap": gap,
					}, otherProv.Untrusted)
				}
			case *rank == 1:
				next, ok := nextRankedOffer(board, o.OfferID, sortKey, *rank)
				if ok && o.TypicalMS != nil && next.TypicalMS != nil && *next.TypicalMS > 0 {
					nextProv := providerForBoardOffer(next)
					gap := gapFromMS(*next.TypicalMS-*o.TypicalMS, *next.TypicalMS)
					out, err = add(out, "leads", map[string]string{
						"request_type": requestType,
						"seconds":      secondsFromMS(*o.TypicalMS),
						"gap":          gap,
						"next":         nextProv.Text,
						"rounds":       strconv.Itoa(o.Rounds),
					}, nextProv.Untrusted)
				}
			default:
				leader := board.Leader
				leadOffer, ok := boardOfferByID(board, leader)
				if !ok || leader == o.OfferID {
					_, leadOffer, ok = rankedLeaderOffer(board)
				}
				if ok && o.TypicalMS != nil && leadOffer.TypicalMS != nil && *leadOffer.TypicalMS > 0 {
					leadProv := providerForBoardOffer(leadOffer)
					gap := gapFromMS(*o.TypicalMS-*leadOffer.TypicalMS, *leadOffer.TypicalMS)
					out, err = add(out, "behind", map[string]string{
						"request_type": requestType,
						"seconds":      secondsFromMS(*o.TypicalMS),
						"gap":          gap,
						"leader":       leadProv.Text,
					}, leadProv.Untrusted)
				}
			}
		}
	default:
		if o.Status == "slow" {
			out, err = add(out, "slower_than_usual", map[string]string{"since": formatSince(o.StatusSince)}, false)
		}
	}
	if err != nil {
		return nil, err
	}
	// Status is independent of a gate state (a failing or still-measuring
	// offer can also be slow); always include the status reason when slow.
	if o.Status == "slow" && o.State != "ranked" && o.State != "unavailable" &&
		(len(out) == 0 || out[len(out)-1].Code != "slower_than_usual") {
		out, err = add(out, "slower_than_usual", map[string]string{"since": formatSince(o.StatusSince)}, false)
		if err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []Reason{}
	}
	return out, nil
}

func tiedOther(board perf.Board, offerID, sortKey string, rank int) (perf.BoardOffer, bool) {
	var candidates []perf.BoardOffer
	for _, o := range board.Offers {
		if o.OfferID == offerID || o.State != "ranked" || o.Ranks[sortKey] != rank {
			continue
		}
		candidates = append(candidates, o)
	}
	if len(candidates) == 0 {
		return perf.BoardOffer{}, false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].OfferID < candidates[j].OfferID })
	return candidates[0], true
}

func nextRankedOffer(board perf.Board, offerID, sortKey string, rank int) (perf.BoardOffer, bool) {
	var candidates []perf.BoardOffer
	for _, o := range board.Offers {
		if o.OfferID == offerID || o.State != "ranked" {
			continue
		}
		r, ok := o.Ranks[sortKey]
		if !ok || r <= rank {
			continue
		}
		candidates = append(candidates, o)
	}
	if len(candidates) == 0 {
		return perf.BoardOffer{}, false
	}
	sort.Slice(candidates, func(i, j int) bool {
		ri, rj := candidates[i].Ranks[sortKey], candidates[j].Ranks[sortKey]
		if ri != rj {
			return ri < rj
		}
		return candidates[i].OfferID < candidates[j].OfferID
	})
	return candidates[0], true
}

func rankedLeaderOffer(board perf.Board) (string, perf.BoardOffer, bool) {
	var candidates []perf.BoardOffer
	for _, o := range board.Offers {
		if o.State != "ranked" {
			continue
		}
		if o.Ranks[SortAnswerTime] == 1 {
			candidates = append(candidates, o)
		}
	}
	if len(candidates) == 0 {
		return "", perf.BoardOffer{}, false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].OfferID < candidates[j].OfferID })
	return candidates[0].OfferID, candidates[0], true
}

func tiedGap(board perf.Board, a, b perf.BoardOffer) string {
	for _, p := range board.Pairs {
		if (p.A == a.OfferID && p.B == b.OfferID) || (p.A == b.OfferID && p.B == a.OfferID) {
			if g := normalizePctString(p.GapPct); g != "" {
				return g
			}
		}
	}
	if a.TypicalMS != nil && b.TypicalMS != nil {
		hi := *a.TypicalMS
		if *b.TypicalMS > hi {
			hi = *b.TypicalMS
		}
		diff := *a.TypicalMS - *b.TypicalMS
		if diff < 0 {
			diff = -diff
		}
		return gapFromMS(diff, hi)
	}
	return "0"
}

func formatSince(t time.Time) string {
	if t.IsZero() {
		return "00:00 UTC"
	}
	return t.UTC().Format("15:04") + " UTC"
}

func secondsFromMS(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	tenths := (ms + 50) / 100
	return strconv.FormatInt(tenths/10, 10) + "." + strconv.Itoa(int(tenths%10))
}

func gapFromMS(diff, denom int64) string {
	if denom <= 0 {
		return "0"
	}
	if diff < 0 {
		diff = -diff
	}
	// Percentage with one decimal: diff/denom*1000 tenths, rounded.
	tenths := (diff*1000 + denom/2) / denom
	return formatTenths(tenths)
}

func formatTenths(t int64) string {
	if t < 0 {
		t = -t
	}
	whole := t / 10
	frac := t % 10
	if frac == 0 {
		return strconv.FormatInt(whole, 10)
	}
	return strconv.FormatInt(whole, 10) + "." + strconv.Itoa(int(frac))
}

func normalizePctString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "-")
	s = strings.TrimPrefix(s, "+")
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	if s == "" {
		return "0"
	}
	if _, err := decimal.NewFromString(s); err != nil {
		return ""
	}
	return s
}

// Graph implements GET /v1/market/models/{model}/graph.
func (s *Service) Graph(ctx context.Context, q GraphQuery) (GraphResult, error) {
	model := strings.TrimSpace(q.Model)
	if !s.knownModel(model) {
		return GraphResult{}, ErrUnknownModel
	}
	regionID, err := s.store.WalletRegion(ctx, q.WalletID)
	if err != nil {
		return GraphResult{}, err
	}
	recipes, err := s.modelRecipes(regionID, model, "")
	if err != nil {
		return GraphResult{}, err
	}
	now := s.now().UTC()
	deployments, err := s.store.ActiveDeployments(ctx, now)
	if err != nil {
		return GraphResult{}, err
	}
	offers := filterOffers(deployments, regionID, model)
	byRecipe := map[string][]perf.Offer{}
	for _, o := range offers {
		byRecipe[o.RecipeID] = append(byRecipe[o.RecipeID], o)
	}
	variants := make([]GraphVariant, 0, len(recipes))
	for _, recipe := range recipes {
		gv := GraphVariant{
			RecipeID: recipe.RecipeID, Quant: recipe.Quant,
			Offers: make([]GraphOffer, 0),
			Links: VariantLinks{
				Board:   variantBoardLink(model, recipe.RecipeID, perf.RequestChat),
				Changes: changesLink(model, perf.RequestChat),
			},
		}
		list := byRecipe[recipe.RecipeID]
		sort.Slice(list, func(i, j int) bool { return list[i].OfferID < list[j].OfferID })
		for _, o := range list {
			classes := map[string]struct{}{}
			nodesUp := 0
			for _, d := range o.Deployments {
				if d.NodeClass != "" {
					classes[d.NodeClass] = struct{}{}
				}
				if !(d.HealthKnown && !d.HealthUp) {
					nodesUp++
				}
			}
			classList := make([]string, 0, len(classes))
			for c := range classes {
				classList = append(classList, c)
			}
			sort.Strings(classList)
			gv.Offers = append(gv.Offers, GraphOffer{
				OfferID: o.OfferID, Provider: providerForOffer(o), Platform: o.Platform,
				NodeClass: strings.Join(classList, ","), NodeCount: len(o.Deployments), NodesUp: nodesUp,
				Links: OfferLinks{
					Board:    variantBoardLink(model, recipe.RecipeID, perf.RequestChat),
					Evidence: evidenceLink(o.OfferID),
				},
			})
		}
		variants = append(variants, gv)
	}
	return GraphResult{Model: model, Region: regionID, Variants: variants}, nil
}

func variantBoardLink(model, recipeID, requestType string) string {
	return "/v1/market/models/" + url.PathEscape(model) + "/board?recipe_id=" + url.QueryEscape(recipeID) +
		"&request_type=" + url.QueryEscape(requestType)
}

func changesLink(model, requestType string) string {
	return "/v1/market/models/" + url.PathEscape(model) + "/changes?request_type=" + url.QueryEscape(requestType)
}

func evidenceLink(offerID string) string {
	return "/v1/market/offers/" + url.PathEscape(offerID) + "/evidence"
}

type offerResolution struct {
	OfferID   string
	RecipeID  string
	Model     string
	Provider  Provider
	Platform  bool
	NodeClass string
	NodeCount int
	NodesUp   int
	Deploys   []string
}

func (s *Service) resolveOffer(ctx context.Context, regionID, offerID string, deployments []perf.OfferDeployment) (*offerResolution, error) {
	if deployments == nil {
		var err error
		deployments, err = s.store.ActiveDeployments(ctx, s.now().UTC())
		if err != nil {
			return nil, err
		}
	}
	regional := filterRegionDeployments(deployments, regionID)
	grouped := perf.GroupOffers(regional)
	for _, o := range grouped {
		if o.OfferID != offerID {
			continue
		}
		classes := map[string]struct{}{}
		nodesUp := 0
		deps := make([]string, 0, len(o.Deployments))
		for _, d := range o.Deployments {
			deps = append(deps, d.DeploymentID)
			if d.NodeClass != "" {
				classes[d.NodeClass] = struct{}{}
			}
			if !(d.HealthKnown && !d.HealthUp) {
				nodesUp++
			}
		}
		sort.Strings(deps)
		classList := make([]string, 0, len(classes))
		for c := range classes {
			classList = append(classList, c)
		}
		sort.Strings(classList)
		return &offerResolution{
			OfferID: o.OfferID, RecipeID: o.RecipeID, Model: o.Model,
			Provider: providerForOffer(o), Platform: o.Platform,
			NodeClass: strings.Join(classList, ","), NodeCount: len(o.Deployments), NodesUp: nodesUp,
			Deploys: deps,
		}, nil
	}
	meta, err := s.store.ResolveOfferFromSamples(ctx, regionID, offerID)
	if err != nil {
		return nil, err
	}
	if meta == nil || meta.OfferID != offerID {
		return nil, ErrNotFound
	}
	return &offerResolution{
		OfferID: meta.OfferID, RecipeID: meta.RecipeID, Model: meta.Model,
		Provider: providerView(meta.Platform, meta.ProviderName), Platform: meta.Platform,
	}, nil
}

// Evidence implements GET /v1/market/offers/{offer_id}/evidence.
func (s *Service) Evidence(ctx context.Context, q EvidenceQuery) (EvidenceResult, error) {
	requestType, err := normalizeRequestType(q.RequestType)
	if err != nil {
		return EvidenceResult{}, err
	}
	limit, err := normalizeLimit(q.Limit)
	if err != nil {
		return EvidenceResult{}, err
	}
	if q.After < 0 {
		return EvidenceResult{}, ErrInvalidInput
	}
	offerID := strings.TrimSpace(q.OfferID)
	if offerID == "" {
		return EvidenceResult{}, ErrNotFound
	}
	regionID, err := s.store.WalletRegion(ctx, q.WalletID)
	if err != nil {
		return EvidenceResult{}, err
	}
	now := s.now().UTC()
	deployments, err := s.store.ActiveDeployments(ctx, now)
	if err != nil {
		return EvidenceResult{}, err
	}
	offer, err := s.resolveOffer(ctx, regionID, offerID, deployments)
	if err != nil {
		return EvidenceResult{}, err
	}
	if !s.knownModel(offer.Model) {
		return EvidenceResult{}, ErrNotFound
	}
	defs, err := evidenceDefinitions(requestType)
	if err != nil {
		return EvidenceResult{}, err
	}

	snaps, err := s.store.LatestSnapshots(ctx, SnapshotQuery{
		RegionID: regionID, Model: offer.Model, RequestType: requestType, RecipeID: offer.RecipeID,
	})
	if err != nil {
		return EvidenceResult{}, err
	}
	var snap *Snapshot
	for i := range snaps {
		if snaps[i].RecipeID == offer.RecipeID {
			snap = &snaps[i]
			break
		}
	}
	var computedAt *time.Time
	var snapshotID int64
	stale := true
	settings := perf.DefaultSettings
	var row *BoardRow
	var since, until time.Time
	spec, _ := perf.RequestType(requestType)
	since = now.Add(-spec.Window)
	until = now
	if snap != nil {
		boardComputed := snap.Board.ComputedAt
		if boardComputed.IsZero() {
			boardComputed = snap.ComputedAt
		}
		ct := boardComputed.UTC()
		computedAt = &ct
		snapshotID = snap.ID
		stale = isStale(boardComputed, now)
		if snap.Board.Settings.Version != "" {
			settings = snap.Board.Settings
		}
		if !snap.Board.WindowStart.IsZero() {
			since = snap.Board.WindowStart.UTC()
		}
		if !boardComputed.IsZero() {
			until = boardComputed.UTC()
		}
		contracts, err := s.store.WalletContracts(ctx, WalletContractsQuery{
			WalletID: q.WalletID, RegionID: regionID, Model: offer.Model,
		})
		if err != nil {
			return EvidenceResult{}, err
		}
		caller := buildCallerContext(contracts)
		if bo, ok := boardOfferByID(snap.Board, offerID); ok {
			rowView, err := buildBoardRow(bo, snap.Board, settings, SortAnswerTime,
				caller.current[offer.RecipeID], caller.contracts[offer.RecipeID],
				recommendedOffer(snap.Board, caller, offer.RecipeID, stale))
			if err != nil {
				return EvidenceResult{}, err
			}
			row = &rowView
		}
	}

	samples, err := s.store.OfferSamples(ctx, OfferSamplesQuery{
		OfferID: offerID, RegionID: regionID, RecipeID: offer.RecipeID,
		RequestType: requestType, Since: since, Until: until, AfterID: q.After, FetchLimit: limit + 1,
	})
	if err != nil {
		return EvidenceResult{}, err
	}
	hasMore := len(samples) > limit
	if hasMore {
		samples = samples[:limit]
	}
	nodeMap := map[string]string{}
	for i, dep := range offer.Deploys {
		nodeMap[dep] = "node " + strconv.Itoa(i+1)
	}
	extra := map[string]struct{}{}
	for _, smp := range samples {
		if _, ok := nodeMap[smp.DeploymentID]; !ok {
			extra[smp.DeploymentID] = struct{}{}
		}
	}
	extraIDs := make([]string, 0, len(extra))
	for id := range extra {
		extraIDs = append(extraIDs, id)
	}
	sort.Strings(extraIDs)
	nextNode := len(offer.Deploys) + 1
	for _, id := range extraIDs {
		nodeMap[id] = "node " + strconv.Itoa(nextNode)
		nextNode++
	}
	checks := make([]EvidenceCheck, 0, len(samples))
	nextAfter := q.After
	for _, smp := range samples {
		at := smp.StartedAt
		if at.IsZero() {
			at = smp.RoundAt
		}
		checks = append(checks, EvidenceCheck{
			Time: at.UTC(), Node: nodeMap[smp.DeploymentID], Outcome: smp.Outcome,
			FirstTokenMS: smp.FirstTokenMS, TotalMS: smp.TotalMS,
		})
		nextAfter = smp.ID
	}
	return EvidenceResult{
		OfferID: offerID, Model: offer.Model, Region: regionID, RecipeID: offer.RecipeID,
		RequestType: requestType, Provider: offer.Provider, Platform: offer.Platform,
		NodeClass: offer.NodeClass, NodeCount: offer.NodeCount, NodesUp: offer.NodesUp,
		Row: row, Definitions: defs, Settings: settings.View(),
		ComputedAt: computedAt, SnapshotID: snapshotID, Stale: stale,
		Checks: checks, NextAfter: nextAfter, HasMore: hasMore,
	}, nil
}

// changesReasonUntrusted marks a board change reason untrusted when it names
// a known lessor in its text or params, or when a non-settings template
// carries a provider-name parameter that is not a platform label or offer
// id. The fallback keeps a departed lessor's old trail text marked untrusted
// even after its node/deployments no longer appear in the provider list.
func changesReasonUntrusted(kind, text string, params map[string]string, lessorNames []string) bool {
	for _, name := range lessorNames {
		if name == "" {
			continue
		}
		if strings.Contains(text, name) {
			return true
		}
		for _, v := range params {
			if strings.Contains(v, name) {
				return true
			}
		}
	}
	if kind == "settings_changed" {
		return false
	}
	for _, key := range []string{"from", "to", "offer"} {
		v := strings.TrimSpace(params[key])
		if v == "" || v == "Platform" || strings.HasPrefix(v, "of_") {
			continue
		}
		return true
	}
	return false
}

func recommendedOffer(board perf.Board, caller callerContext, recipeID string, stale bool) string {
	if stale {
		return ""
	}
	if cur := caller.current[recipeID]; cur != "" && containsString(board.Best, cur) {
		return cur
	}
	return board.Leader
}

// Changes implements GET /v1/market/models/{model}/changes.
func (s *Service) Changes(ctx context.Context, q ChangesQuery) (ChangesResult, error) {
	model := strings.TrimSpace(q.Model)
	if !s.knownModel(model) {
		return ChangesResult{}, ErrUnknownModel
	}
	requestType, err := normalizeRequestType(q.RequestType)
	if err != nil {
		return ChangesResult{}, err
	}
	limit, err := normalizeLimit(q.Limit)
	if err != nil {
		return ChangesResult{}, err
	}
	if q.Before < 0 {
		return ChangesResult{}, ErrInvalidInput
	}
	regionID, err := s.store.WalletRegion(ctx, q.WalletID)
	if err != nil {
		return ChangesResult{}, err
	}
	rows, err := s.store.BoardChanges(ctx, BoardChangesQuery{
		RegionID: regionID, Model: model, RequestType: requestType,
		BeforeID: q.Before, FetchLimit: limit + 1,
	})
	if err != nil {
		return ChangesResult{}, err
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	providers, err := s.store.OfferProviders(ctx, OfferProvidersQuery{RegionID: regionID, Model: model})
	if err != nil {
		return ChangesResult{}, err
	}
	lessorNames := make([]string, 0)
	seenName := map[string]struct{}{}
	for _, p := range providers {
		if p.Platform {
			continue
		}
		name := strings.TrimSpace(p.DisplayName)
		if name == "" {
			continue
		}
		if _, ok := seenName[name]; ok {
			continue
		}
		seenName[name] = struct{}{}
		lessorNames = append(lessorNames, name)
	}
	changes := make([]BoardChange, 0, len(rows))
	for _, r := range rows {
		params := r.ReasonParams
		if params == nil {
			params = map[string]string{}
		}
		untrusted := changesReasonUntrusted(r.Kind, r.ReasonText, params, lessorNames)
		changes = append(changes, BoardChange{
			ID: r.ID, At: r.At.UTC(), RecipeID: r.RecipeID, Kind: r.Kind,
			OfferID: r.OfferID, FromValue: r.FromValue, ToValue: r.ToValue,
			Reason:         ChangeReason{Code: r.ReasonCode, Text: r.ReasonText, Params: params, Untrusted: untrusted},
			SnapshotBefore: r.SnapshotBefore, SnapshotAfter: r.SnapshotAfter,
		})
	}
	nextBefore := int64(0)
	if hasMore && len(changes) > 0 {
		nextBefore = changes[len(changes)-1].ID
	}
	return ChangesResult{
		Model: model, Region: regionID, RequestType: requestType,
		Changes: changes, NextBefore: nextBefore, HasMore: hasMore,
	}, nil
}
