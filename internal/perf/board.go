package perf

import (
	"math"
	"math/big"
	randv2 "math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"time"
)

// InputSample is one probe check used to build a board.
type InputSample struct {
	RoundAt      time.Time
	StartedAt    time.Time
	RequestType  string
	DeploymentID string
	Outcome      string
	FirstTokenMS *int64
	TotalMS      *int64
	TokensOut    *int64
}

// BoardInputDeployment is one deployment of an offer on a board.
type BoardInputDeployment struct {
	DeploymentID   string
	NodeClass      string
	HealthKnown    bool
	Up             bool
	StatusSince    time.Time
	Sellable       bool
	ModelCheckDone bool
	ModelCheckPass bool
	ModelCheckAt   time.Time
	Samples        []InputSample
}

// BoardInputOffer is one provider offer on a board.
type BoardInputOffer struct {
	OfferID      string
	RegionID     string
	RecipeID     string
	Model        string
	OwnerID      string
	ProviderName string
	Platform     bool
	PriceAmount  string
	Deployments  []BoardInputDeployment
}

// BoardInput is everything BuildBoard needs. All times are UTC and no input
// is mutated.
type BoardInput struct {
	Region        string
	RecipeID      string
	Model         string
	RequestType   string
	Now           time.Time
	Settings      Settings
	PriceAmount   string
	PriceCurrency string
	Offers        []BoardInputOffer
	PrevLeader    LeaderState
}

// PriceView is the board-level request price (exact decimal string).
type PriceView struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

// BoardOffer is one offer row in a board snapshot.
type BoardOffer struct {
	OfferID       string         `json:"offer_id"`
	NodeClasses   string         `json:"node_classes"`
	Platform      bool           `json:"platform"`
	OwnerID       string         `json:"owner_id"`
	ProviderName  string         `json:"provider_name,omitempty"`
	Deployments   []string       `json:"deployments"`
	NodeCount     int            `json:"node_count"`
	NodesUp       int            `json:"nodes_up"`
	State         string         `json:"state"`
	Status        string         `json:"status"`
	StatusSince   time.Time      `json:"status_since"`
	Ranks         map[string]int `json:"ranks"`
	Rounds        int            `json:"rounds"`
	Checks        int            `json:"checks"`
	Failures      int            `json:"failures"`
	TypicalMS     *int64         `json:"typical_ms"`
	SlowCaseMS    *int64         `json:"slow_case_ms"`
	FirstWordMS   *int64         `json:"first_word_ms"`
	SpeedTokS     string         `json:"speed_tok_s"`
	SuccessPct    string         `json:"success_pct"`
	FastestNodeMS *int64         `json:"fastest_node_ms"`
	SlowestNodeMS *int64         `json:"slowest_node_ms"`
	LastCheckAt   time.Time      `json:"last_check_at"`

	statusReason    string
	statusMisses    int
	statusFailedN   int
	slowThresholdMS int64
}

// PairView is one pairwise comparison in a snapshot.
type PairView struct {
	A      string `json:"a"`
	B      string `json:"b"`
	Rounds int    `json:"rounds"`
	GapPct string `json:"gap_pct"`
	LoPct  string `json:"lo_pct"`
	HiPct  string `json:"hi_pct"`
}

// Board is the snapshot body of one ranking board.
type Board struct {
	Region          string       `json:"region"`
	RecipeID        string       `json:"recipe_id"`
	Model           string       `json:"model"`
	RequestType     string       `json:"request_type"`
	ComputedAt      time.Time    `json:"computed_at"`
	WindowStart     time.Time    `json:"window_start"`
	SettingsVersion string       `json:"settings_version"`
	Settings        Settings     `json:"settings"`
	Seed            int64        `json:"seed"`
	Leader          string       `json:"leader"`
	Best            []string     `json:"best"`
	Price           PriceView    `json:"price"`
	Offers          []BoardOffer `json:"offers"`
	Pairs           []PairView   `json:"pairs"`

	// NextLeader is the board_state to persist after this run (not part of the
	// snapshot body).
	NextLeader LeaderState `json:"-"`
}

// BoardChange is one change produced by DiffBoards.
type BoardChange struct {
	Kind      string
	Code      string
	OfferID   string
	FromValue string
	ToValue   string
	Params    map[string]string
}

var countedOutcomes = map[string]bool{
	"ok": true, "short_output": true, "http_5xx": true, "too_busy": true,
	"timeout": true, "broken_stream": true, "connect_error": true,
}

var failedOutcomes = map[string]bool{
	"http_5xx": true, "too_busy": true, "timeout": true,
	"broken_stream": true, "connect_error": true,
}

func isCountedOutcome(outcome string) bool { return countedOutcomes[outcome] }
func isFailedOutcome(outcome string) bool  { return failedOutcomes[outcome] }

// BuildBoard computes one board snapshot from stored samples and settings
// (docs/PERFORMANCE-BILLBOARD-BUILD.md §5.4, §5.5, §6).
func BuildBoard(in BoardInput) Board {
	spec, ok := RequestType(in.RequestType)
	if !ok {
		spec, _ = RequestType(RequestChat)
	}
	settings := in.Settings
	if settings.Version == "" {
		settings = DefaultSettings
	}
	computedAt := in.Now.UTC()
	windowStart := computedAt.Add(-spec.Window)
	seed := computedAt.Unix()
	blockSeconds := int64(spec.Block / time.Second)

	offerInputs := append([]BoardInputOffer(nil), in.Offers...)
	sort.Slice(offerInputs, func(i, j int) bool { return offerInputs[i].OfferID < offerInputs[j].OfferID })

	offers := make([]BoardOffer, len(offerInputs))
	data := make([]offerData, len(offerInputs))
	for i := range offerInputs {
		offers[i], data[i] = buildOffer(offerInputs[i], in.RequestType, computedAt, windowStart, settings, in.PriceAmount)
	}

	// Ranked offers, sorted by offer id (already sorted).
	var rankedIdx []int
	for i := range offers {
		if offers[i].State == "ranked" {
			offers[i].Ranks = map[string]int{}
			rankedIdx = append(rankedIdx, i)
		}
	}

	// answer_time ranks + pair views.
	answerSeries := make([]Series, len(rankedIdx))
	for k, oi := range rankedIdx {
		answerSeries[k] = data[oi].answer
	}
	answerRanks, pairs := Ranks(answerSeries, blockSeconds, settings.MinGap, uint64(seed))
	for k, oi := range rankedIdx {
		offers[oi].Ranks["answer_time"] = answerRanks[k]
	}
	var pairViews []PairView
	for i := range rankedIdx {
		for j := i + 1; j < len(rankedIdx); j++ {
			p := pairs[[2]int{i, j}]
			pairViews = append(pairViews, PairView{
				A: offers[rankedIdx[i]].OfferID, B: offers[rankedIdx[j]].OfferID,
				Rounds: p.Rounds,
				GapPct: formatPct(p.Gap), LoPct: formatPct(p.Lo), HiPct: formatPct(p.Hi),
			})
		}
	}
	sort.Slice(pairViews, func(i, j int) bool {
		if pairViews[i].A != pairViews[j].A {
			return pairViews[i].A < pairViews[j].A
		}
		return pairViews[i].B < pairViews[j].B
	})

	// first_word and writing_speed ranks.
	firstSeries := make([]Series, len(rankedIdx))
	speedSeries := make([]Series, len(rankedIdx))
	slowSeries := make([]Series, len(rankedIdx))
	for k, oi := range rankedIdx {
		firstSeries[k] = data[oi].firstWord
		speedSeries[k] = data[oi].speed
		slowSeries[k] = data[oi].answer
	}
	if len(rankedIdx) > 0 {
		firstRanks, _ := Ranks(firstSeries, blockSeconds, settings.MinGap, uint64(seed))
		speedRanks, _ := Ranks(speedSeries, blockSeconds, settings.MinGap, uint64(seed))
		slowRanks, _ := ranksQuantile(slowSeries, blockSeconds, settings.MinGap, uint64(seed), 0.95)
		for k, oi := range rankedIdx {
			offers[oi].Ranks["first_word"] = firstRanks[k]
			offers[oi].Ranks["writing_speed"] = speedRanks[k]
			offers[oi].Ranks["slow_case"] = slowRanks[k]
		}
		// price ranks: strict lower price counts, equal prices tie.
		prices := make([]*big.Rat, len(rankedIdx))
		for k, oi := range rankedIdx {
			prices[k] = parseRat(offerInputs[oi].PriceAmount, in.PriceAmount)
		}
		for i := range rankedIdx {
			rank := 1
			for j := range rankedIdx {
				if prices[j] != nil && prices[i] != nil && prices[j].Cmp(prices[i]) < 0 {
					rank++
				}
			}
			offers[rankedIdx[i]].Ranks["price"] = rank
		}
	}

	// Best set from answer_time rank 1: lowest price, then slow case within
	// Settings.SlowCaseMargin of the lowest slow case.
	var rank1 []int
	for _, oi := range rankedIdx {
		if offers[oi].Ranks["answer_time"] == 1 {
			rank1 = append(rank1, oi)
		}
	}
	best := make([]string, 0)
	if len(rank1) > 0 {
		lowestPrice := parseRat(offerInputs[rank1[0]].PriceAmount, in.PriceAmount)
		for _, oi := range rank1[1:] {
			p := parseRat(offerInputs[oi].PriceAmount, in.PriceAmount)
			if p != nil && (lowestPrice == nil || p.Cmp(lowestPrice) < 0) {
				lowestPrice = p
			}
		}
		var priceKept []int
		for _, oi := range rank1 {
			p := parseRat(offerInputs[oi].PriceAmount, in.PriceAmount)
			if sameRat(p, lowestPrice) {
				priceKept = append(priceKept, oi)
			}
		}
		if len(priceKept) == 0 {
			priceKept = rank1
		}
		lowestSlow := math.Inf(1)
		for _, oi := range priceKept {
			if !math.IsNaN(data[oi].slowCase) && data[oi].slowCase < lowestSlow {
				lowestSlow = data[oi].slowCase
			}
		}
		for _, oi := range priceKept {
			sv := data[oi].slowCase
			if lowestSlow == math.Inf(1) || (!math.IsInf(sv, 1) && !math.IsNaN(sv) && sv <= lowestSlow*settings.SlowCaseMargin) {
				best = append(best, offers[oi].OfferID)
			}
		}
		sort.Strings(best)
	}

	// 15-minute hold.
	prevOffer := -1
	for i := range offers {
		if offers[i].OfferID == in.PrevLeader.Leader {
			prevOffer = i
			break
		}
	}
	leaderUsable := prevOffer >= 0 && offers[prevOffer].State == "ranked"
	nextState, _ := NextLeader(in.PrevLeader, best, leaderUsable, computedAt, settings.LeaderHold)

	return Board{
		Region: in.Region, RecipeID: in.RecipeID, Model: in.Model, RequestType: in.RequestType,
		ComputedAt: computedAt, WindowStart: windowStart,
		SettingsVersion: settings.Version, Settings: settings, Seed: seed,
		Leader: nextState.Leader, Best: best,
		Price:  PriceView{Amount: in.PriceAmount, Currency: in.PriceCurrency},
		Offers: offers, Pairs: pairViews, NextLeader: nextState,
	}
}

type offerData struct {
	answer    Series
	firstWord Series
	speed     Series
	slowCase  float64
}

func buildOffer(in BoardInputOffer, requestType string, computedAt, windowStart time.Time, settings Settings, boardPrice string) (BoardOffer, offerData) {
	seriesAnswer := Series{}
	seriesFirst := Series{}
	seriesSpeed := Series{}
	depVals := map[string][]float64{} // deployment -> answer values for fastest/slowest
	checkSlowVals := []float64{}
	checkSpeeds := []float64{}
	roundsSet := map[int64]struct{}{}
	checks, failures := 0, 0
	var lastCheck time.Time
	downCount := 0
	downByChat := false
	allSellable := true
	allKnown := true
	modelOK := true
	nodeClasses := map[string]struct{}{}
	deploymentIDs := make([]string, 0, len(in.Deployments))

	answerPoints := map[int64]map[string]float64{}
	firstPoints := map[int64]map[string]float64{}
	speedPoints := map[int64]map[string]float64{}

	for _, dep := range in.Deployments {
		deploymentIDs = append(deploymentIDs, dep.DeploymentID)
		if dep.NodeClass != "" {
			nodeClasses[dep.NodeClass] = struct{}{}
		}
		if !dep.HealthKnown {
			allKnown = false
		}
		down := dep.HealthKnown && !dep.Up
		if down {
			downCount++
			if lastTwoChatFailed(dep.Samples) {
				downByChat = true
			}
		}
		if !dep.Sellable {
			allSellable = false
		}
		if settings.RequireModelCheck {
			if !dep.ModelCheckDone || !dep.ModelCheckPass || dep.ModelCheckAt.IsZero() || dep.ModelCheckAt.Before(computedAt.Add(-settings.ModelCheckMaxAge)) {
				modelOK = false
			}
		}
		for _, s := range dep.Samples {
			if s.RequestType != requestType {
				continue
			}
			if s.RoundAt.Before(windowStart) || s.RoundAt.After(computedAt) {
				continue
			}
			t := s.StartedAt
			if t.IsZero() {
				t = s.RoundAt
			}
			if t.After(lastCheck) {
				lastCheck = t
			}
			if !isCountedOutcome(s.Outcome) {
				continue
			}
			checks++
			if isFailedOutcome(s.Outcome) {
				failures++
			}
			roundKey := s.RoundAt.Unix()
			roundsSet[roundKey] = struct{}{}
			if s.Outcome == "ok" && s.TotalMS != nil {
				v := float64(*s.TotalMS)
				checkSlowVals = append(checkSlowVals, v)
				depVals[dep.DeploymentID] = append(depVals[dep.DeploymentID], v)
				addDepPoint(answerPoints, roundKey, dep.DeploymentID, v)
				if s.FirstTokenMS != nil {
					fv := float64(*s.FirstTokenMS)
					addDepPoint(firstPoints, roundKey, dep.DeploymentID, fv)
				}
				if s.TokensOut != nil && *s.TokensOut >= 2 && s.TotalMS != nil && s.FirstTokenMS != nil && *s.TotalMS > *s.FirstTokenMS {
					speed := float64(*s.TokensOut-1) / (float64(*s.TotalMS-*s.FirstTokenMS) / 1000.0)
					if speed > 0 {
						checkSpeeds = append(checkSpeeds, speed)
						addDepPoint(speedPoints, roundKey, dep.DeploymentID, 1.0/speed)
					}
				}
			} else if isFailedOutcome(s.Outcome) {
				checkSlowVals = append(checkSlowVals, Failed)
				depVals[dep.DeploymentID] = append(depVals[dep.DeploymentID], Failed)
				addDepPoint(answerPoints, roundKey, dep.DeploymentID, Failed)
				addDepPoint(firstPoints, roundKey, dep.DeploymentID, Failed)
				addDepPoint(speedPoints, roundKey, dep.DeploymentID, Failed)
			}
		}
	}

	// Per-round offer values: median across the offer's deployments.
	for round, vals := range answerPoints {
		if v, ok := medianMap(vals); ok {
			seriesAnswer[round] = v
		}
	}
	for round, vals := range firstPoints {
		if v, ok := medianMap(vals); ok {
			seriesFirst[round] = v
		}
	}
	for round, vals := range speedPoints {
		if v, ok := medianMap(vals); ok {
			seriesSpeed[round] = v
		}
	}

	// Typical, slow case, first word, speed.
	typicalVal := Quantile(mapValues(seriesAnswer), 0.5)
	slowCaseVal := Quantile(checkSlowVals, 0.95)
	firstVal := Quantile(mapValues(seriesFirst), 0.5)
	speedVal := Quantile(checkSpeeds, 0.5)

	typ := finitePtr(typicalVal)
	slowPtr := finitePtr(slowCaseVal)
	firstPtr := finitePtr(firstVal)
	speedStr := ""
	if !math.IsNaN(speedVal) && !math.IsInf(speedVal, 0) {
		speedStr = strconv.FormatFloat(speedVal, 'f', 1, 64)
	}

	// Fastest / slowest deployment medians (only with 2+ deployments).
	var fastest, slowest *int64
	if len(in.Deployments) >= 2 {
		var medians []float64
		for _, dep := range in.Deployments {
			vals := depVals[dep.DeploymentID]
			if len(vals) == 0 {
				continue
			}
			m := Quantile(vals, 0.5)
			if math.IsNaN(m) || math.IsInf(m, 0) {
				continue
			}
			medians = append(medians, m)
		}
		if len(medians) > 0 {
			lo, hi := medians[0], medians[0]
			for _, v := range medians {
				if v < lo {
					lo = v
				}
				if v > hi {
					hi = v
				}
			}
			l := int64(math.Round(lo))
			h := int64(math.Round(hi))
			fastest, slowest = &l, &h
		}
	}

	successPct := "0.0"
	if checks > 0 {
		tenths := int64(checks-failures) * 1000 / int64(checks)
		successPct = strconv.FormatInt(tenths/10, 10) + "." + strconv.Itoa(int(tenths%10))
	}

	// Status (5.5).
	status := "up"
	statusReason := ""
	statusMisses, statusFailedN := 0, 0
	var statusSince time.Time
	var slowThreshold int64
	drainingBySamples := len(in.Deployments) > 0
	for _, dep := range in.Deployments {
		if dep.HealthKnown && !dep.Up {
			continue // down deployments are not "remaining"
		}
		latestOutcome := ""
		var latestRound time.Time
		for _, s := range dep.Samples {
			if s.RequestType != requestType {
				continue
			}
			if s.RoundAt.After(latestRound) {
				latestRound = s.RoundAt
				latestOutcome = s.Outcome
			}
		}
		if latestOutcome != "draining" {
			drainingBySamples = false
		}
	}
	switch {
	case len(in.Deployments) > 0 && downCount == len(in.Deployments):
		status = "down"
		if downByChat {
			statusReason = "checks_failed"
			statusFailedN = 2
		} else {
			statusReason = "health_missed"
			statusMisses = 2
		}
		statusSince = latestStatusSince(in.Deployments, computedAt)
	case !allSellable || drainingBySamples:
		status = "draining"
		statusSince = latestStatusSince(in.Deployments, computedAt)
	default:
		if slow, since, threshold := offerSlowStatus(in.Deployments, computedAt); slow {
			status = "slow"
			statusSince = since
			slowThreshold = threshold
		} else {
			statusSince = computedAt
		}
	}

	// Gate state (6 step 2).
	rounds := len(roundsSet)
	state := "ranked"
	switch {
	case status == "down" || status == "draining":
		state = "unavailable"
	case !allKnown || rounds < settings.MinRounds:
		state = "measuring"
	case FailureLowerBound(failures, checks) > settings.MaxFailureRate:
		state = "failing_checks"
	case settings.RequireModelCheck && !modelOK:
		state = "model_check_failed"
	}

	classes := make([]string, 0, len(nodeClasses))
	for c := range nodeClasses {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	sort.Strings(deploymentIDs)
	_ = boardPrice

	out := BoardOffer{
		OfferID: in.OfferID, NodeClasses: strings.Join(classes, ","), Platform: in.Platform,
		OwnerID: in.OwnerID, ProviderName: in.ProviderName, Deployments: deploymentIDs,
		NodeCount: len(in.Deployments), NodesUp: len(in.Deployments) - downCount,
		State: state, Status: status, StatusSince: statusSince,
		Rounds: rounds, Checks: checks, Failures: failures,
		TypicalMS: typ, SlowCaseMS: slowPtr, FirstWordMS: firstPtr,
		SpeedTokS: speedStr, SuccessPct: successPct,
		FastestNodeMS: fastest, SlowestNodeMS: slowest, LastCheckAt: lastCheck,
		statusReason: statusReason, statusMisses: statusMisses,
		statusFailedN: statusFailedN, slowThresholdMS: slowThreshold,
	}
	return out, offerData{answer: seriesAnswer, firstWord: seriesFirst, speed: seriesSpeed, slowCase: slowCaseVal}
}

func addDepPoint(m map[int64]map[string]float64, round int64, dep string, v float64) {
	inner := m[round]
	if inner == nil {
		inner = map[string]float64{}
		m[round] = inner
	}
	inner[dep] = v
}

func medianMap(values map[string]float64) (float64, bool) {
	if len(values) == 0 {
		return 0, false
	}
	vals := make([]float64, 0, len(values))
	for _, v := range values {
		vals = append(vals, v)
	}
	return Quantile(vals, 0.5), true
}

func mapValues(s Series) []float64 {
	out := make([]float64, 0, len(s))
	for _, v := range s {
		out = append(out, v)
	}
	return out
}

func finitePtr(v float64) *int64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	i := int64(math.Round(v))
	return &i
}

func latestStatusSince(deps []BoardInputDeployment, fallback time.Time) time.Time {
	var latest time.Time
	for _, dep := range deps {
		if dep.StatusSince.After(latest) {
			latest = dep.StatusSince
		}
	}
	if latest.IsZero() {
		return fallback
	}
	return latest
}

func lastTwoChatFailed(samples []InputSample) bool {
	type chatSample struct {
		at      time.Time
		outcome string
	}
	var chats []chatSample
	for _, s := range samples {
		if s.RequestType == RequestChat {
			chats = append(chats, chatSample{at: s.RoundAt, outcome: s.Outcome})
		}
	}
	sort.Slice(chats, func(i, j int) bool { return chats[i].at.After(chats[j].at) })
	if len(chats) < 2 {
		return false
	}
	return isFailedOutcome(chats[0].outcome) && isFailedOutcome(chats[1].outcome)
}

// offerSlowStatus checks §5.5 slow status: the last three chat rounds were
// each slower than the offer's own slow case over the 24 h before those three
// rounds, with at least 72 rounds in that 24 h.
func offerSlowStatus(deps []BoardInputDeployment, now time.Time) (bool, time.Time, int64) {
	points := map[int64]map[string]float64{}
	for _, dep := range deps {
		for _, s := range dep.Samples {
			if s.RequestType != RequestChat {
				continue
			}
			if !isCountedOutcome(s.Outcome) {
				continue
			}
			var v float64
			switch {
			case s.Outcome == "ok" && s.TotalMS != nil:
				v = float64(*s.TotalMS)
			case isFailedOutcome(s.Outcome):
				v = Failed
			default:
				continue
			}
			addDepPoint(points, s.RoundAt.Unix(), dep.DeploymentID, v)
		}
	}
	if len(points) < 4 {
		return false, time.Time{}, 0
	}
	rounds := make([]int64, 0, len(points))
	for r := range points {
		rounds = append(rounds, r)
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] < rounds[j] })
	if len(rounds) < 4 {
		return false, time.Time{}, 0
	}
	last3 := rounds[len(rounds)-3:]
	cutoff := time.Unix(last3[0], 0).UTC()
	beforeStart := cutoff.Add(-24 * time.Hour)
	var baseline []float64
	for _, r := range rounds[:len(rounds)-3] {
		at := time.Unix(r, 0).UTC()
		if at.Before(beforeStart) || !at.Before(cutoff) {
			continue
		}
		if v, ok := medianMap(points[r]); ok {
			baseline = append(baseline, v)
		}
	}
	if len(baseline) < 72 {
		return false, time.Time{}, 0
	}
	slow := Quantile(baseline, 0.95)
	if math.IsInf(slow, 1) || math.IsNaN(slow) {
		return false, time.Time{}, 0
	}
	for _, r := range last3 {
		v, ok := medianMap(points[r])
		if !ok || !(v > slow) {
			return false, time.Time{}, 0
		}
	}
	return true, cutoff, int64(math.Round(slow))
}

// ranksQuantile is Ranks with block-resampled quantile q instead of the
// median (used for slow_case).
func ranksQuantile(series []Series, blockSeconds int64, minGap float64, seed uint64, q float64) ([]int, map[[2]int]Pair) {
	n := len(series)
	ranks := make([]int, n)
	for i := range ranks {
		ranks[i] = 1
	}
	pairs := map[[2]int]Pair{}
	if n < 2 {
		return ranks, pairs
	}
	alpha := 0.05 / float64(n*(n-1)/2)
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			p := comparePairQuantile(series[i], series[j], blockSeconds, alpha, seed, uint64(i*n+j), q)
			pairs[[2]int{i, j}] = p
			if p.Beats(minGap) {
				ranks[j]++
			} else if p.Reverse().Beats(minGap) {
				ranks[i]++
			}
		}
	}
	return ranks, pairs
}

func comparePairQuantile(a, b Series, blockSeconds int64, alpha float64, seed1, seed2 uint64, q float64) Pair {
	type point struct {
		diff  float64
		block int
	}
	rounds := make([]int64, 0, len(a))
	for r := range a {
		if _, ok := b[r]; ok {
			rounds = append(rounds, r)
		}
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] < rounds[j] })
	if len(rounds) == 0 {
		return Pair{Lo: math.Inf(-1), Hi: math.Inf(1)}
	}
	blockOf := map[int64]int{}
	points := make([]point, 0, len(rounds))
	for _, r := range rounds {
		key := r / blockSeconds
		if _, ok := blockOf[key]; !ok {
			blockOf[key] = len(blockOf)
		}
		points = append(points, point{logRatio(a[r], b[r]), blockOf[key]})
	}
	sort.SliceStable(points, func(i, j int) bool { return points[i].diff < points[j].diff })
	sizes := make([]int, len(blockOf))
	for _, p := range points {
		sizes[p.block]++
	}
	rng := randv2.New(randv2.NewPCG(seed1, seed2))
	draws := make([]float64, bootstrapDraws)
	weight := make([]int, len(blockOf))
	for d := range draws {
		clear(weight)
		total := 0
		for range weight {
			k := int(rng.IntN(len(weight)))
			weight[k]++
			total += sizes[k]
		}
		need := int(math.Ceil(q * float64(total)))
		if need < 1 {
			need = 1
		}
		seen := 0
		for _, p := range points {
			seen += weight[p.block]
			if seen >= need {
				draws[d] = p.diff
				break
			}
		}
	}
	diffs := make([]float64, len(points))
	for i, p := range points {
		diffs[i] = p.diff
	}
	return Pair{
		Rounds: len(points),
		Gap:    Quantile(diffs, q),
		Lo:     Quantile(draws, alpha/2),
		Hi:     Quantile(draws, 1-alpha/2),
	}
}

func parseRat(value, fallback string) *big.Rat {
	if strings.TrimSpace(value) == "" {
		value = fallback
	}
	if strings.TrimSpace(value) == "" {
		return nil
	}
	r, ok := new(big.Rat).SetString(strings.TrimSpace(value))
	if !ok {
		return nil
	}
	return r
}

func sameRat(a, b *big.Rat) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Cmp(b) == 0
}

func formatPct(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return ""
	}
	return strconv.FormatFloat(v*100, 'f', 2, 64)
}

// DiffBoards compares two boards and returns the board_changes rows in 7.5.
func DiffBoards(prev *Board, next Board) []BoardChange {
	providerName := func(b *Board, offerID string) string {
		if b == nil {
			return offerID
		}
		for _, o := range b.Offers {
			if o.OfferID == offerID {
				if o.ProviderName != "" {
					return o.ProviderName
				}
				return o.OfferID
			}
		}
		return offerID
	}
	if prev == nil {
		if next.Leader == "" {
			return nil
		}
		return []BoardChange{{
			Kind: "leader_changed", Code: "first_leader",
			OfferID: next.Leader, ToValue: next.Leader,
			Params: map[string]string{"to": providerName(&next, next.Leader)},
		}}
	}
	nextByID := map[string]BoardOffer{}
	for _, o := range next.Offers {
		nextByID[o.OfferID] = o
	}
	prevByID := map[string]BoardOffer{}
	for _, o := range prev.Offers {
		prevByID[o.OfferID] = o
	}
	var out []BoardChange
	if prev.SettingsVersion != next.SettingsVersion {
		out = append(out, BoardChange{
			Kind: "settings_changed", Code: "new_settings",
			FromValue: prev.SettingsVersion, ToValue: next.SettingsVersion,
			Params: map[string]string{"from": prev.SettingsVersion, "to": next.SettingsVersion},
		})
	}
	if prev.Leader != next.Leader {
		switch {
		case next.Leader == "":
			statusText := "not ranked"
			if o, ok := nextByID[prev.Leader]; ok {
				statusText = o.Status
			} else if o, ok := prevByID[prev.Leader]; ok {
				statusText = o.Status
			}
			out = append(out, BoardChange{
				Kind: "leader_changed", Code: "no_ranked_offer",
				FromValue: prev.Leader,
				Params:    map[string]string{"from": providerName(prev, prev.Leader), "status_text": statusText},
			})
		case prev.Leader == "":
			out = append(out, BoardChange{
				Kind: "leader_changed", Code: "first_leader",
				OfferID: next.Leader, ToValue: next.Leader,
				Params: map[string]string{"to": providerName(&next, next.Leader)},
			})
		default:
			toName := providerName(&next, next.Leader)
			fromName := providerName(prev, prev.Leader)
			nextLeader := nextByID[next.Leader]
			if old, ok := prevByID[prev.Leader]; ok && old.State == "ranked" {
				if oldNext, ok2 := nextByID[prev.Leader]; ok2 && oldNext.State == "ranked" {
					holdMin := int(next.Settings.LeaderHold / time.Minute)
					out = append(out, BoardChange{
						Kind: "leader_changed", Code: "overtaken",
						OfferID: next.Leader, FromValue: prev.Leader, ToValue: next.Leader,
						Params: map[string]string{
							"to": toName, "from": fromName,
							"hold_minutes": strconv.Itoa(holdMin),
							"to_seconds":   msSeconds(nextLeader.TypicalMS),
							"from_seconds": msSeconds(old.TypicalMS),
						},
					})
					break
				}
			}
			statusText := "not ranked"
			if o, ok := nextByID[prev.Leader]; ok {
				statusText = o.Status
			} else if old, ok := prevByID[prev.Leader]; ok {
				statusText = old.Status
			}
			out = append(out, BoardChange{
				Kind: "leader_changed", Code: "leader_unavailable",
				OfferID: next.Leader, FromValue: prev.Leader, ToValue: next.Leader,
				Params: map[string]string{"to": toName, "from": fromName, "status_text": statusText},
			})
		}
	}

	ids := map[string]struct{}{}
	for id := range prevByID {
		ids[id] = struct{}{}
	}
	for id := range nextByID {
		ids[id] = struct{}{}
	}
	sortedIDs := make([]string, 0, len(ids))
	for id := range ids {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	for _, id := range sortedIDs {
		old, inPrev := prevByID[id]
		cur, inNext := nextByID[id]
		if !inPrev && inNext {
			out = append(out, BoardChange{
				Kind: "offer_added", Code: "new_offer", OfferID: id, ToValue: id,
				Params: map[string]string{"offer": offerLabel(cur), "min_rounds": strconv.Itoa(next.Settings.MinRounds)},
			})
			continue
		}
		if inPrev && !inNext {
			out = append(out, BoardChange{
				Kind: "offer_removed", Code: "no_deployment", OfferID: id, FromValue: id,
				Params: map[string]string{"offer": offerLabel(old)},
			})
			continue
		}
		if !inPrev || !inNext {
			continue
		}
		if old.State == "ranked" && cur.State != "ranked" {
			switch cur.State {
			case "failing_checks":
				out = append(out, BoardChange{Kind: "offer_gated", Code: "failing_checks", OfferID: id,
					Params: map[string]string{"offer": offerLabel(cur), "failures": strconv.Itoa(cur.Failures), "checks": strconv.Itoa(cur.Checks)}})
			case "model_check_failed":
				out = append(out, BoardChange{Kind: "offer_gated", Code: "model_check_failed", OfferID: id,
					Params: map[string]string{"offer": offerLabel(cur)}})
			case "measuring":
				out = append(out, BoardChange{Kind: "offer_gated", Code: "too_few_checks", OfferID: id,
					Params: map[string]string{"offer": offerLabel(cur), "rounds": strconv.Itoa(cur.Rounds), "min_rounds": strconv.Itoa(next.Settings.MinRounds)}})
			}
		} else if old.State != "ranked" && cur.State == "ranked" {
			out = append(out, BoardChange{Kind: "offer_ungated", Code: "gate_passed", OfferID: id,
				Params: map[string]string{"offer": offerLabel(cur)}})
		}
		if old.Status != cur.Status {
			switch cur.Status {
			case "down":
				if cur.statusReason == "checks_failed" {
					n := cur.statusFailedN
					if n == 0 {
						n = 2
					}
					out = append(out, BoardChange{Kind: "status_changed", Code: "checks_failed", OfferID: id,
						Params: map[string]string{"offer": offerLabel(cur), "n": strconv.Itoa(n)}})
				} else {
					misses := cur.statusMisses
					if misses == 0 {
						misses = 2
					}
					out = append(out, BoardChange{Kind: "status_changed", Code: "health_missed", OfferID: id,
						Params: map[string]string{"offer": offerLabel(cur), "misses": strconv.Itoa(misses)}})
				}
			case "draining":
				out = append(out, BoardChange{Kind: "status_changed", Code: "draining", OfferID: id,
					Params: map[string]string{"offer": offerLabel(cur)}})
			case "slow":
				out = append(out, BoardChange{Kind: "status_changed", Code: "slower_than_usual", OfferID: id,
					Params: map[string]string{"offer": offerLabel(cur), "seconds": msSeconds(cur.SlowCaseMS)}})
			case "up":
				out = append(out, BoardChange{Kind: "status_changed", Code: "recovered", OfferID: id,
					Params: map[string]string{"offer": offerLabel(cur)}})
			}
		}
		if oldRank, ok1 := old.Ranks["answer_time"]; ok1 {
			if newRank, ok2 := cur.Ranks["answer_time"]; ok2 && oldRank != newRank {
				out = append(out, BoardChange{Kind: "rank_changed", Code: "measured_gap", OfferID: id,
					Params: map[string]string{
						"offer": offerLabel(cur), "from": strconv.Itoa(oldRank), "to": strconv.Itoa(newRank),
						"seconds": msSeconds(cur.TypicalMS), "rounds": strconv.Itoa(cur.Rounds),
					}})
			}
		}
	}
	return out
}

func offerLabel(o BoardOffer) string {
	if o.ProviderName != "" {
		return o.ProviderName
	}
	return o.OfferID
}

func msSeconds(ms *int64) string {
	if ms == nil {
		return "0.0"
	}
	return strconv.FormatFloat(float64(*ms)/1000.0, 'f', 1, 64)
}
