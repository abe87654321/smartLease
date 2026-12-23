package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strconv"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

// best_value term order (mirrors Config.Weights and
// ROUTER_BEST_VALUE_WEIGHTS).
const (
	termPrice = iota
	termDecode
	termReputation
	termUptime
	termCount
)

// compositeDisplayPlaces is the display precision of the rendered best_value
// composite (display only — the ranking decision already happened on the
// exact rational).
const compositeDisplayPlaces = 10

// priceDisplayPlaces is the rounding of the TOU-adjusted per-1k output price
// (§6.18: rounded 6 places).
const priceDisplayPlaces = 6

// candidateScore is one admitted candidate with its resolved ranking inputs.
// A missing input is a MISSING TERM (has*=false) — its weight is
// redistributed, never zeroed, and it never disqualifies.
type candidateScore struct {
	cand      Candidate
	price     decimal.Decimal
	hasPrice  bool
	decode    decimal.Decimal
	ttft      decimal.Decimal
	hasBench  bool
	rep       decimal.Decimal
	up        decimal.Decimal
	hasRep    bool
	hasUp     bool
	profile   *LessorProfile
	spread    string   // equal-candidate load-spreading order
	composite *big.Rat // best_value only
}

// spreadHash gives equal candidates a repeatable but key-dependent order, so
// equal offers share the load. An empty key keeps the deployment-id order.
func spreadHash(key, deploymentID string) string {
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key + "\x00" + deploymentID))
	return hex.EncodeToString(sum[:])
}

// rank resolves the ranking inputs of every admitted candidate (degrading
// missing data per strategy) and applies the strategy's comparator with the
// deterministic deployment-id tie-break. profileCache is the per-Select
// owner-profile memo shared with the B4-03 admission gate: an admitted
// owner's profile was already read (and found active) during admission, so
// the ranking terms reuse it without a second store call.
func (s *Service) rank(ctx context.Context, in SelectInput, admitted []Candidate, profileCache map[string]*LessorProfile) (SelectResult, error) {
	price, priceOK, err := s.requestPrice(ctx, in)
	if err != nil {
		return SelectResult{}, err
	}

	// Per-node-class / per-owner lookups are cached: the inputs are shared
	// by same-class candidates and the reads are ranking-only (degraded,
	// never fatal).
	benchCache := make(map[string]*Benchmark)
	freshBench := func(nodeClass string) *Benchmark {
		if b, ok := benchCache[nodeClass]; ok {
			return b
		}
		b := s.freshBenchmark(ctx, in, nodeClass)
		benchCache[nodeClass] = b
		return b
	}
	lessorData := func(ownerID string) *LessorProfile {
		if ownerID == "" {
			return nil // platform node: no profile, never a store call
		}
		if p, ok := profileCache[ownerID]; ok {
			return p
		}
		p := s.lessorProfile(ctx, ownerID)
		profileCache[ownerID] = p
		return p
	}

	admittedIDs := make([]string, 0, len(admitted))
	scored := make([]candidateScore, 0, len(admitted))
	for i := range admitted {
		admittedIDs = append(admittedIDs, admitted[i].DeploymentID)
		c := &admitted[i]
		sc := candidateScore{cand: *c, price: price, hasPrice: priceOK, spread: spreadHash(in.SpreadKey, c.DeploymentID)}
		if b := freshBench(c.NodeClass); b != nil {
			sc.decode, sc.ttft, sc.hasBench = b.DecodeTokS, b.TtftMs, true
		}
		if p := lessorData(c.OwnerID); p != nil {
			sc.profile = p
			if p.Reputation != nil {
				sc.rep, sc.hasRep = *p.Reputation, true
			}
			if p.Uptime != nil {
				sc.up, sc.hasUp = *p.Uptime, true
			}
		}
		scored = append(scored, sc)
	}

	// decode_max is the MAX decode over the ADMITTED set (relative within
	// the admitted set — no cross-region/recipe comparison).
	var decodeMax decimal.Decimal
	// price_min is the LOWEST POSITIVE price over the admitted set, so the
	// best_value price term (price_min/price) lies in (0, 1].
	var priceMin decimal.Decimal
	for i := range scored {
		if scored[i].hasBench && scored[i].decode.Cmp(decodeMax) > 0 {
			decodeMax = scored[i].decode
		}
		if scored[i].hasPrice && scored[i].price.IsPositive() &&
			(priceMin.IsZero() || scored[i].price.Cmp(priceMin) < 0) {
			priceMin = scored[i].price
		}
	}

	switch in.Strategy {
	case StrategyCheapest:
		sort.SliceStable(scored, func(i, j int) bool { return lessCheapest(&scored[i], &scored[j]) })
	case StrategyStrongest:
		sort.SliceStable(scored, func(i, j int) bool { return lessStrongest(&scored[i], &scored[j]) })
	case StrategyBestValue:
		for i := range scored {
			scored[i].composite = s.composite(scored[i], priceMin, decodeMax)
		}
		sort.SliceStable(scored, func(i, j int) bool {
			// HIGHER value wins (the terms are "goodness": price_min/price,
			// relative decode, normalized reputation/uptime).
			if c := scored[i].composite.Cmp(scored[j].composite); c != 0 {
				return c > 0
			}
			if scored[i].spread != scored[j].spread {
				return scored[i].spread < scored[j].spread
			}
			return scored[i].cand.DeploymentID < scored[j].cand.DeploymentID
		})
	case StrategyFastest, StrategyPinned:
		sort.SliceStable(scored, func(i, j int) bool {
			return lessFastest(&scored[i], &scored[j], in.Board)
		})
	default:
		return SelectResult{}, fmt.Errorf("%w: unknown strategy %q", ErrInvalidInput, in.Strategy)
	}

	top := scored
	if len(top) > 3 {
		top = top[:3]
	}
	components := make([]ScoreComponent, 0, len(top))
	for i := range top {
		sc := &top[i]
		comp := ScoreComponent{DeploymentID: sc.cand.DeploymentID}
		switch in.Strategy {
		case StrategyCheapest:
			if sc.hasPrice {
				comp.Score = sc.price.StringFixed(priceDisplayPlaces)
			}
		case StrategyStrongest:
			if sc.hasBench {
				comp.Score = sc.decode.String()
				comp.Terms = map[string]string{
					"decode_tok_s": sc.decode.String(),
					"ttft_ms":      sc.ttft.String(),
				}
			}
		case StrategyBestValue:
			comp.Score = ratString(sc.composite)
			terms := make(map[string]string, 4)
			if sc.hasPrice {
				terms["price"] = sc.price.StringFixed(priceDisplayPlaces)
			}
			if sc.hasBench {
				terms["decode_tok_s"] = sc.decode.String()
				terms["ttft_ms"] = sc.ttft.String()
			}
			if sc.hasRep {
				terms["reputation"] = sc.rep.String()
			}
			if sc.hasUp {
				terms["uptime"] = sc.up.String()
			}
			if len(terms) > 0 {
				comp.Terms = terms
			}
		case StrategyFastest, StrategyPinned:
			if in.Board != nil {
				if tier, ok := in.Board.Tier[sc.cand.DeploymentID]; ok {
					comp.Score = strconv.Itoa(tier)
					comp.Terms = map[string]string{"tier": strconv.Itoa(tier)}
				}
			}
		}
		components = append(components, comp)
	}

	winner := &scored[0]
	reasons := selectionReasons(in, winner)
	if reasons == nil {
		reasons = []Reason{} // JSON invariant: the snapshot is "[]", never null
	}
	providerName := "Platform"
	providerUntrusted := false
	if winner.cand.OwnerID != "" {
		providerName = "Unknown provider"
		providerUntrusted = true
		if winner.profile != nil && winner.profile.DisplayName != "" {
			providerName = winner.profile.DisplayName
		}
	}
	return SelectResult{
		DeploymentID:          winner.cand.DeploymentID,
		Strategy:              in.Strategy,
		ScoreComponents:       components,
		Reasons:               reasons,
		ProviderName:          providerName,
		ProviderUntrusted:     providerUntrusted,
		AdmittedDeploymentIDs: admittedIDs,
	}, nil
}

// lessFastest is the B5-12 billboard order: not down, ranked before
// unranked, lower tier, Preferred first within tier 0, not busy, spread,
// deployment id. With no snapshot the order is spread then deployment id.
func lessFastest(a, b *candidateScore, board *BoardView) bool {
	if board == nil {
		if a.spread != b.spread {
			return a.spread < b.spread
		}
		return a.cand.DeploymentID < b.cand.DeploymentID
	}
	aID, bID := a.cand.DeploymentID, b.cand.DeploymentID
	if aDown, bDown := board.Down[aID], board.Down[bID]; aDown != bDown {
		return !aDown
	}
	aTier, aRanked := board.Tier[aID]
	bTier, bRanked := board.Tier[bID]
	if aRanked != bRanked {
		return aRanked
	}
	if aRanked && aTier != bTier {
		return aTier < bTier
	}
	if aRanked && aTier == 0 {
		if ap, bp := board.Preferred[aID], board.Preferred[bID]; ap != bp {
			return ap
		}
	}
	if aBusy, bBusy := board.Busy[aID], board.Busy[bID]; aBusy != bBusy {
		return !aBusy
	}
	if a.spread != b.spread {
		return a.spread < b.spread
	}
	return aID < bID
}

// lessCheapest: the lowest TOU-adjusted per-1k price wins. A candidate with
// a price always ranks above one without (an unpriced candidate has no price
// evidence — it degrades below the priced ones, ties inside each group break
// on the deployment id). A missing price never disqualifies.
func lessCheapest(a, b *candidateScore) bool {
	if a.hasPrice != b.hasPrice {
		return a.hasPrice
	}
	if a.hasPrice {
		if c := a.price.Cmp(b.price); c != 0 {
			return c < 0
		}
	}
	if a.spread != b.spread {
		return a.spread < b.spread
	}
	return a.cand.DeploymentID < b.cand.DeploymentID
}

// lessStrongest: lexicographic (−decode_tok_s, ttft_ms) — higher decode
// wins, then lower ttft, then the deployment id. A candidate with NO fresh
// benchmark degrades to the END of the ranking (never above a benchmarked
// candidate; the reasons say so).
func lessStrongest(a, b *candidateScore) bool {
	if a.hasBench != b.hasBench {
		return a.hasBench
	}
	if a.hasBench {
		if c := a.decode.Cmp(b.decode); c != 0 {
			return c > 0
		}
		if c := a.ttft.Cmp(b.ttft); c != 0 {
			return c < 0
		}
	}
	if a.spread != b.spread {
		return a.spread < b.spread
	}
	return a.cand.DeploymentID < b.cand.DeploymentID
}

// requestPrice resolves the contract's pinned usage price, TOU-adjusted with
// the region's current schedule multiplier (the billing.HourlyCharge
// multiplier math: the local hour of Now in the region zone; a nil schedule
// is multiplier 1), divided to per-1k and rounded to 6 places. Missing
// pricing data degrades (hasPrice=false) — it never fails an admitted
// session; a TOU multiplier outside (0,1] is corrupt server data and fails
// closed.
func (s *Service) requestPrice(ctx context.Context, in SelectInput) (decimal.Decimal, bool, error) {
	if in.UsagePriceRef == "" {
		return decimal.Zero, false, nil
	}
	up, err := s.store.UsagePrice(ctx, in.UsagePriceRef)
	if err != nil || !up.Per1MOut.Valid() || !up.Per1MOut.IsPositive() {
		return decimal.Zero, false, nil
	}
	multiplier := decimal.NewFromInt(1)
	sched, err := s.store.TOUSchedule(ctx, in.Region, in.Now)
	if err == nil && sched != nil {
		multiplier = sched.Hours[in.Now.In(in.RegionLocation).Hour()]
		if !multiplier.IsPositive() || multiplier.GreaterThan(decimal.NewFromInt(1)) {
			return decimal.Zero, false, fmt.Errorf("%w: TOU multiplier %s must be in (0,1]", ErrInvalidInput, multiplier)
		}
	}
	per1k := up.Per1MOut.Decimal().Mul(multiplier).Div(decimal.NewFromInt(1000)).Round(priceDisplayPlaces)
	if _, err := money.FromDecimal(per1k, up.Per1MOut.Currency()); err != nil {
		return decimal.Zero, false, nil // unrepresentable: degrade
	}
	return per1k, true, nil
}

// freshBenchmark picks the FRESHEST record for (node class, recipe) that
// fits the contract's context (ctx_in <= in.CtxIn) and the server's
// freshness bound (measured_at >= now - BenchmarkFreshness); ties on
// measured_at break on the benchmark id. No admitted record is nil (a
// missing term — the strategy degrades, never fails the session).
func (s *Service) freshBenchmark(ctx context.Context, in SelectInput, nodeClass string) *Benchmark {
	list, err := s.store.Benchmarks(ctx, nodeClass, in.RecipeID)
	if err != nil {
		return nil
	}
	cutoff := in.Now.Add(-s.cfg.BenchmarkFreshness)
	var pick *Benchmark
	for i := range list {
		b := &list[i]
		if b.CtxIn > in.CtxIn || b.MeasuredAt.Before(cutoff) {
			continue
		}
		if !b.DecodeTokS.IsPositive() || !b.TtftMs.IsPositive() {
			continue
		}
		if pick == nil || b.MeasuredAt.After(pick.MeasuredAt) || (b.MeasuredAt.Equal(pick.MeasuredAt) && b.ID < pick.ID) {
			pick = b
		}
	}
	return pick
}

// lessorProfile resolves the owner's lessor profile (ranking terms + the
// B4-03 admission Status). A store error or a missing profile is NO DATA
// (nil) — for admission that EXCLUDES the owner's nodes (fail closed); for
// the ranking terms of a surviving owner it is a missing weight, never a
// session failure.
func (s *Service) lessorProfile(ctx context.Context, ownerID string) *LessorProfile {
	p, err := s.store.LessorProfile(ctx, ownerID)
	if err != nil {
		return nil
	}
	return p
}

// composite computes the exact best_value score: each PRESENT term
// (price_min/price, decode/decode_max, reputation/100, uptime/100) weighted
// by its config weight, with the MISSING terms' weights redistributed
// proportionally over the present ones — an exact rational (the
// redistribution fractions are repeating decimals and never touch a float).
// A candidate with no present term scores 0 (a pure tie-break). Reputation
// and uptime never disqualify (DECISIONS B4-01(3)).
func (s *Service) composite(sc candidateScore, priceMin, decodeMax decimal.Decimal) *big.Rat {
	terms := [termCount]*big.Rat{}
	if sc.hasPrice && sc.price.IsPositive() && priceMin.IsPositive() {
		terms[termPrice] = new(big.Rat).Quo(priceMin.Rat(), sc.price.Rat())
	}
	if sc.hasBench && decodeMax.IsPositive() {
		terms[termDecode] = new(big.Rat).Quo(sc.decode.Rat(), decodeMax.Rat())
	}
	hundred := big.NewRat(100, 1)
	if sc.hasRep {
		terms[termReputation] = new(big.Rat).Quo(sc.rep.Rat(), hundred)
	}
	if sc.hasUp {
		terms[termUptime] = new(big.Rat).Quo(sc.up.Rat(), hundred)
	}

	var sum, val = new(big.Rat), new(big.Rat)
	for i := 0; i < termCount; i++ {
		if terms[i] == nil {
			continue // missing term: its weight is redistributed
		}
		w := s.cfg.Weights[i].Rat()
		sum.Add(sum, w)
		val.Add(val, new(big.Rat).Mul(w, terms[i]))
	}
	if sum.Sign() == 0 {
		return new(big.Rat) // nothing scored: pure tie-break
	}
	return val.Quo(val, sum)
}

// ratString renders the exact rational at compositeDisplayPlaces places
// (half-away-from-zero; display only — the ranking decision already happened
// on the exact value, so the rendering can never change the winner).
func ratString(r *big.Rat) string {
	shift := big.NewInt(1)
	for i := 0; i < compositeDisplayPlaces; i++ {
		shift.Mul(shift, big.NewInt(10))
	}
	num := new(big.Int).Mul(r.Num(), shift)
	den := r.Denom()
	q := new(big.Int).Quo(num, den)
	rem := new(big.Int).Mod(num, den)
	if rem.Sign() > 0 && new(big.Int).Lsh(rem, 1).Cmp(den) >= 0 {
		q.Add(q, big.NewInt(1))
	}
	intPart := new(big.Int).Quo(q, shift)
	fracPart := new(big.Int).Mod(q, shift).String()
	for len(fracPart) < compositeDisplayPlaces {
		fracPart = "0" + fracPart
	}
	return intPart.String() + "." + fracPart
}

// selectionReasons builds the server-built notes on the winner's degradations
// (hard rule 7: templates only, no instructions; the lessor display name is
// agent-supplied and always carries Untrusted). Only the degradations that
// AFFECT the selected strategy are reported.
func selectionReasons(in SelectInput, w *candidateScore) []Reason {
	var out []Reason
	if !w.hasPrice && (in.Strategy == StrategyCheapest || in.Strategy == StrategyBestValue) {
		out = append(out, Reason{Text: "no pricing data for the contract's pinned usage price"})
	}
	switch in.Strategy {
	case StrategyFastest, StrategyPinned:
		if in.Board == nil {
			out = append(out, Reason{Text: "live ranking unavailable"})
		}
	case StrategyStrongest:
		if !w.hasBench {
			out = append(out, Reason{Text: "no fresh benchmark for the selected deployment; ranked by deployment id"})
		}
	case StrategyBestValue:
		if !w.hasBench {
			out = append(out, Reason{Text: "no fresh benchmark for the selected deployment; the decode term was omitted"})
		}
		if w.cand.OwnerID != "" {
			if !w.hasRep {
				out = append(out, Reason{Text: "no lessor reputation data for the selected node's owner; the reputation term was omitted"})
			}
			if !w.hasUp {
				out = append(out, Reason{Text: "no uptime data for the selected node's owner; the uptime term was omitted"})
			}
		}
		if w.profile != nil && (w.hasRep || w.hasUp) {
			out = append(out, Reason{
				Text:       "reputation and uptime terms come from the node owner's lessor profile",
				LessorName: w.profile.DisplayName,
				Untrusted:  true,
			})
		}
	}
	return out
}
