package pricing

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrInvalidQuote is returned when a quote request is malformed or
	// references unknown catalog identifiers.
	ErrInvalidQuote = errors.New("invalid quote request")
	// ErrNoBenchmark is returned when a node class/recipe combination has no
	// measured benchmark, so no performance claim can be quoted (DESIGN.md §4.5).
	ErrNoBenchmark = errors.New("no benchmark")
	// ErrWorkloadDoesNotFit is returned when the requested workload exceeds
	// node memory or the recipe's context limits.
	ErrWorkloadDoesNotFit = errors.New("workload does not fit")
)

// tpCandidates are the tensor-parallel degrees the fit check considers, in
// preference order (DESIGN.md §4.5, C-2). Mixed or non-power-of-two card
// classes are never fitted on summed VRAM alone — they fail closed when no
// candidate degree fits.
var tpCandidates = []int{1, 2, 4, 8, 16, 32}

// FitError carries the memory/context fit failure details and remediation
// options (API code WORKLOAD_DOES_NOT_FIT).
type FitError struct {
	NodeClass            string
	RecipeID             string
	RequiredMemoryGB     decimal.Decimal
	AvailableMemoryGB    int
	TensorParallelDegree int
	Reason               string
	RemediationOptions   []string
}

func (e *FitError) Error() string { return e.Reason }

// Unwrap makes errors.Is(err, ErrWorkloadDoesNotFit) true.
func (e *FitError) Unwrap() error { return ErrWorkloadDoesNotFit }

// FitResult is the successful memory-fit evaluation (fits is true; fit
// failures are returned as *FitError).
type FitResult struct {
	Fits                 bool
	RequiredMemoryGB     decimal.Decimal
	AvailableMemoryGB    int
	TensorParallelDegree int
	PerCardMemoryGB      decimal.Decimal
	Remediation          string
}

// BenchmarkRef cites the benchmark backing every performance figure in a quote.
type BenchmarkRef struct {
	BenchmarkID string
	DecodeTokS  decimal.Decimal
	TtftMs      decimal.Decimal
}

// QuoteLeaseRequest is the input to QuoteLease.
type QuoteLeaseRequest struct {
	Region     string
	NodeClass  string
	RecipeID   string
	PeriodDays int
	CtxIn      int // 0 = recipe default
	CtxOut     int // 0 = recipe default
}

// LeaseQuote is the result of QuoteLease.
type LeaseQuote struct {
	Region         string
	Currency       money.Currency
	NodeClass      string
	RecipeID       string
	PeriodDays     int
	ListRatePerDay money.Amount
	TOUScheduleRef string
	UsagePriceRef  string
	PrepayHold     money.Amount
	Fit            FitResult
	Benchmark      BenchmarkRef
	GeneratedAt    time.Time
}

// QuoteDeployRequest is the input to QuoteDeploy. NodeClass and RecipeID are
// optional; when omitted the first fitting, benchmarked option in
// deterministic catalog order is chosen.
type QuoteDeployRequest struct {
	Region     string
	Model      string
	NodeClass  string
	RecipeID   string
	PeriodDays int
	CtxIn      int // 0 = recipe default
	CtxOut     int // 0 = recipe default
}

// DeployQuote is the result of QuoteDeploy.
type DeployQuote struct {
	Region              string
	Currency            money.Currency
	NodeClass           string
	Model               string
	RecipeID            string
	PeriodDays          int
	EstimatedCostPerDay money.Amount
	PrepayHold          money.Amount
	TOUScheduleRef      string
	Fit                 FitResult
	Benchmark           BenchmarkRef
}

func resolveContext(recipe Recipe, ctxIn, ctxOut int) (int, int, error) {
	if ctxIn == 0 {
		ctxIn = recipe.CtxIn
	}
	if ctxOut == 0 {
		ctxOut = recipe.CtxOut
	}
	if ctxIn < 0 || ctxOut < 0 {
		return 0, 0, fmt.Errorf("%w: ctx_in and ctx_out must be positive", ErrInvalidQuote)
	}
	return ctxIn, ctxOut, nil
}

func (c *Catalog) machineOfferedInRegion(regionID, nodeClass string) bool {
	for _, m := range c.nodeCatalog.Machines(regionID) {
		if m.NodeClass == nodeClass {
			return true
		}
	}
	return false
}

// tpDegreeFor returns the smallest tensor-parallel candidate that holds
// required memory (smallest tp with tp <= totalCards and
// required <= perCardVRAM * tp), or 0 when none fits.
func tpDegreeFor(totalCards int, perCard decimal.Decimal, required decimal.Decimal) int {
	for _, tp := range tpCandidates {
		if tp > totalCards {
			continue
		}
		if required.LessThanOrEqual(perCard.Mul(decimal.NewFromInt(int64(tp)))) {
			return tp
		}
	}
	return 0
}

// maxTPCandidate returns the largest tensor-parallel candidate usable by a
// class with totalCards cards (0 when none), i.e. the degree the failure
// context and ctx-reduction remediation are computed at.
func maxTPCandidate(totalCards int) int {
	max := 0
	for _, tp := range tpCandidates {
		if tp > totalCards {
			break
		}
		max = tp
	}
	return max
}

// classFitsMemory reports whether required memory fits the node class under
// the same TP rule as evaluateFit (smallest candidate tp with
// required <= per-card VRAM * tp). It is the check remediation alternatives
// must use, so they never suggest a class that would fail the fit check.
func classFitsMemory(nc nodes.NodeClass, required decimal.Decimal) bool {
	return tpDegreeFor(nc.TotalAcceleratorCount(), decimal.NewFromInt(int64(nc.MaxVRAMPerCardGB())), required) != 0
}

func (c *Catalog) evaluateFit(regionID string, nc nodes.NodeClass, recipe Recipe, ctxIn, ctxOut int) (FitResult, *FitError) {
	required := recipe.RequiredMemoryAt(ctxIn)
	totalCards := nc.TotalAcceleratorCount()
	perCard := decimal.NewFromInt(int64(nc.MaxVRAMPerCardGB()))
	fit := FitResult{
		Fits:                 true,
		RequiredMemoryGB:     required,
		AvailableMemoryGB:    nc.MemoryGB,
		PerCardMemoryGB:      perCard,
		TensorParallelDegree: 0,
	}
	var reasons []string
	if ctxIn > recipe.CtxIn {
		reasons = append(reasons, fmt.Sprintf("ctx_in %d exceeds recipe %s maximum %d", ctxIn, recipe.RecipeID, recipe.CtxIn))
	}
	if ctxOut > recipe.CtxOut {
		reasons = append(reasons, fmt.Sprintf("ctx_out %d exceeds recipe %s maximum %d", ctxOut, recipe.RecipeID, recipe.CtxOut))
	}
	// TP-aware fit (DESIGN.md §4.5): the workload is sized per card across
	// tensor-parallel degrees, never on summed VRAM alone.
	fit.TensorParallelDegree = tpDegreeFor(totalCards, perCard, required)
	memoryShort := fit.TensorParallelDegree == 0
	if memoryShort {
		reasons = append(reasons, fmt.Sprintf("recipe %s requires %s GB at ctx_in %d but node class %s has %d GB total (%d cards, up to %s GB per card, tensor-parallel degrees up to %d) with no degree fitting",
			recipe.RecipeID, required.String(), ctxIn, nc.ID, nc.MemoryGB, totalCards, perCard.String(), maxTPCandidate(totalCards)))
	}
	if len(reasons) == 0 {
		return fit, nil
	}
	fit.Fits = false
	options := c.remediationOptions(regionID, nc, recipe, ctxIn, ctxOut, required, memoryShort)
	fit.Remediation = strings.Join(options, "; ")
	return fit, &FitError{
		NodeClass:            nc.ID,
		RecipeID:             recipe.RecipeID,
		RequiredMemoryGB:     required,
		AvailableMemoryGB:    nc.MemoryGB,
		TensorParallelDegree: maxTPCandidate(totalCards),
		Reason:               strings.Join(reasons, "; "),
		RemediationOptions:   options,
	}
}

func (c *Catalog) remediationOptions(regionID string, nc nodes.NodeClass, recipe Recipe, ctxIn, ctxOut int, required decimal.Decimal, memoryShort bool) []string {
	var opts []string
	minCtx := recipe.CtxIn
	needsCtxReduction := ctxIn > recipe.CtxIn

	if memoryShort {
		needsCtxReduction = true
		// Chosen capacity = per-card VRAM at the largest TP degree the class
		// can actually run: a non-power-of-two or mixed class cannot use all
		// of its cards (fail closed, DESIGN.md §4.5).
		totalCards := nc.TotalAcceleratorCount()
		perCard := decimal.NewFromInt(int64(nc.MaxVRAMPerCardGB()))
		capacity := perCard.Mul(decimal.NewFromInt(int64(maxTPCandidate(totalCards))))
		if capacity.GreaterThan(recipe.WeightsGB) {
			maxCtx := capacity.Sub(recipe.WeightsGB).Div(recipe.KVPerTokenGB).Floor().IntPart()
			if maxCtx < int64(minCtx) {
				minCtx = int(maxCtx)
			}
		} else {
			minCtx = 0 // weights alone exceed the class's TP capacity
		}
	}
	if needsCtxReduction && minCtx >= 1 && minCtx < ctxIn {
		opts = append(opts, fmt.Sprintf("reduce ctx_in to <= %d", minCtx))
	}
	if ctxOut > recipe.CtxOut {
		opts = append(opts, fmt.Sprintf("reduce ctx_out to <= %d", recipe.CtxOut))
	}
	if memoryShort {
		addedAlternative := false
		// Machines are sorted by region then node class, so alternatives are
		// deterministic. Only classes that pass the same TP fit check and are
		// benchmarked are offered: no benchmark means no performance claim in
		// a quote, and an unfitted class must not be suggested.
		for _, m := range c.nodeCatalog.Machines(regionID) {
			if m.NodeClass == nc.ID {
				continue
			}
			alt, err := c.nodeCatalog.NodeClass(m.NodeClass)
			if err != nil {
				continue
			}
			if !classFitsMemory(alt, required) {
				continue
			}
			if _, ok := c.benchmarkFor(alt.ID, recipe.RecipeID); !ok {
				continue
			}
			opts = append(opts, fmt.Sprintf("use node class %s (%d GB)", alt.ID, alt.MemoryGB))
			addedAlternative = true
		}
		if !addedAlternative && len(opts) == 0 {
			opts = append(opts, fmt.Sprintf("use a node class with at least %s GB or a different region than %s",
				required.String(), regionID))
		}
	}
	if len(opts) == 0 {
		opts = append(opts, "adjust the quote request")
	}
	return opts
}

func (c *Catalog) touEstimatedCostPerDay(reg region.Region, rate ListRate, sched TOUSchedule) (money.Amount, error) {
	scaled, err := rate.RatePerDay.MulDecimal(sched.AverageMultiplier())
	if err != nil {
		return money.Amount{}, err
	}
	places, err := reg.Currency.Decimals()
	if err != nil {
		return money.Amount{}, err
	}
	return scaled.Round(places)
}

// QuoteLease prices a concrete node class + recipe lease in a region. It
// returns list rate, prepay hold, memory/context fit, TOU schedule reference
// and the benchmark backing the performance figures. A fit failure returns a
// *FitError wrapping ErrWorkloadDoesNotFit. No benchmark returns ErrNoBenchmark.
func (c *Catalog) QuoteLease(req QuoteLeaseRequest, now time.Time) (LeaseQuote, error) {
	if c == nil {
		return LeaseQuote{}, fmt.Errorf("%w: catalog is nil", ErrInvalidQuote)
	}
	if req.PeriodDays < 1 {
		return LeaseQuote{}, fmt.Errorf("%w: period_days must be at least 1", ErrInvalidQuote)
	}
	reg, err := c.regions.Get(req.Region)
	if err != nil {
		return LeaseQuote{}, err
	}
	if req.NodeClass == "" || req.RecipeID == "" {
		return LeaseQuote{}, fmt.Errorf("%w: node_class and recipe_id are required", ErrInvalidQuote)
	}
	recipe, err := c.Recipe(req.RecipeID)
	if err != nil {
		return LeaseQuote{}, fmt.Errorf("%w: unknown recipe %q", ErrInvalidQuote, req.RecipeID)
	}
	nc, err := c.NodeClass(req.NodeClass)
	if err != nil {
		return LeaseQuote{}, fmt.Errorf("%w: unknown node class %q", ErrInvalidQuote, req.NodeClass)
	}
	if !c.machineOfferedInRegion(req.Region, req.NodeClass) {
		return LeaseQuote{}, fmt.Errorf("%w: node class %q is not offered in region %q", ErrInvalidQuote, req.NodeClass, req.Region)
	}
	ctxIn, ctxOut, err := resolveContext(recipe, req.CtxIn, req.CtxOut)
	if err != nil {
		return LeaseQuote{}, err
	}
	fit, fitErr := c.evaluateFit(req.Region, nc, recipe, ctxIn, ctxOut)
	if fitErr != nil {
		return LeaseQuote{}, fitErr
	}
	bench, ok := c.benchmarkFor(req.NodeClass, req.RecipeID)
	if !ok {
		return LeaseQuote{}, fmt.Errorf("%w: no benchmark for node class %q and recipe %q", ErrNoBenchmark, req.NodeClass, req.RecipeID)
	}
	rate, err := c.ListRate(req.Region, req.NodeClass)
	if err != nil {
		return LeaseQuote{}, err
	}
	sched, err := c.TOUSchedule(req.Region, now)
	if err != nil {
		return LeaseQuote{}, err
	}
	prepay, err := rate.RatePerDay.MulInt(int64(req.PeriodDays))
	if err != nil {
		return LeaseQuote{}, err
	}
	out := LeaseQuote{
		Region:         req.Region,
		Currency:       reg.Currency,
		NodeClass:      req.NodeClass,
		RecipeID:       req.RecipeID,
		PeriodDays:     req.PeriodDays,
		ListRatePerDay: rate.RatePerDay,
		TOUScheduleRef: sched.ID,
		PrepayHold:     prepay,
		Fit:            fit,
		Benchmark: BenchmarkRef{
			BenchmarkID: bench.ID,
			DecodeTokS:  bench.DecodeTokS,
			TtftMs:      bench.TtftMs,
		},
	}
	if usage, ok := c.usageFor(req.Region, recipe.Model); ok {
		out.UsagePriceRef = usage.ID
	}
	if !now.IsZero() {
		out.GeneratedAt = now.UTC()
	}
	return out, nil
}

// QuoteDeploy prices a deployment for a model in a region. When node_class or
// recipe_id is omitted, the first fitting, benchmarked candidate in
// deterministic catalog order (recipe_id, then node_class) is selected. Every
// performance figure cites a benchmark_id; a fit failure returns a *FitError
// wrapping ErrWorkloadDoesNotFit.
func (c *Catalog) QuoteDeploy(req QuoteDeployRequest, now time.Time) (DeployQuote, error) {
	if c == nil {
		return DeployQuote{}, fmt.Errorf("%w: catalog is nil", ErrInvalidQuote)
	}
	if req.PeriodDays < 1 {
		return DeployQuote{}, fmt.Errorf("%w: period_days must be at least 1", ErrInvalidQuote)
	}
	reg, err := c.regions.Get(req.Region)
	if err != nil {
		return DeployQuote{}, err
	}
	if req.Model == "" {
		return DeployQuote{}, fmt.Errorf("%w: model is required", ErrInvalidQuote)
	}
	if _, ok := c.models[req.Model]; !ok {
		return DeployQuote{}, fmt.Errorf("%w: unknown model %q", ErrInvalidQuote, req.Model)
	}

	var recipes []Recipe
	if req.RecipeID != "" {
		r, ok := c.recipes[req.RecipeID]
		if !ok {
			return DeployQuote{}, fmt.Errorf("%w: unknown recipe %q", ErrInvalidQuote, req.RecipeID)
		}
		if r.Model != req.Model {
			return DeployQuote{}, fmt.Errorf("%w: recipe %q is for model %q, not %q", ErrInvalidQuote, r.RecipeID, r.Model, req.Model)
		}
		recipes = []Recipe{r}
	} else {
		all, err := c.Recipes("")
		if err != nil {
			return DeployQuote{}, err
		}
		for _, r := range all {
			if r.Model == req.Model {
				recipes = append(recipes, r)
			}
		}
		if len(recipes) == 0 {
			return DeployQuote{}, fmt.Errorf("%w: no recipe for model %q", ErrInvalidQuote, req.Model)
		}
	}

	var nodeClasses []nodes.NodeClass
	if req.NodeClass != "" {
		nc, err := c.NodeClass(req.NodeClass)
		if err != nil {
			return DeployQuote{}, fmt.Errorf("%w: unknown node class %q", ErrInvalidQuote, req.NodeClass)
		}
		if !c.machineOfferedInRegion(req.Region, req.NodeClass) {
			return DeployQuote{}, fmt.Errorf("%w: node class %q is not offered in region %q", ErrInvalidQuote, req.NodeClass, req.Region)
		}
		nodeClasses = []nodes.NodeClass{nc}
	} else {
		for _, m := range c.nodeCatalog.Machines(req.Region) {
			nc, err := c.NodeClass(m.NodeClass)
			if err != nil {
				continue
			}
			nodeClasses = append(nodeClasses, nc)
		}
	}

	explicitCombo := req.NodeClass != "" && req.RecipeID != ""
	var firstFitErr *FitError
	var firstOtherErr error
	for _, recipe := range recipes {
		ctxIn, ctxOut, err := resolveContext(recipe, req.CtxIn, req.CtxOut)
		if err != nil {
			return DeployQuote{}, err
		}
		for _, nc := range nodeClasses {
			fit, fitErr := c.evaluateFit(req.Region, nc, recipe, ctxIn, ctxOut)
			if fitErr != nil {
				if firstFitErr == nil {
					firstFitErr = fitErr
				}
				continue
			}
			bench, ok := c.benchmarkFor(nc.ID, recipe.RecipeID)
			if !ok {
				err := fmt.Errorf("%w: no benchmark for node class %q and recipe %q", ErrNoBenchmark, nc.ID, recipe.RecipeID)
				if explicitCombo {
					return DeployQuote{}, err
				}
				if firstOtherErr == nil {
					firstOtherErr = err
				}
				continue
			}
			rate, err := c.ListRate(req.Region, nc.ID)
			if err != nil {
				return DeployQuote{}, err
			}
			sched, err := c.TOUSchedule(req.Region, now)
			if err != nil {
				return DeployQuote{}, err
			}
			estimate, err := c.touEstimatedCostPerDay(reg, rate, sched)
			if err != nil {
				return DeployQuote{}, err
			}
			prepay, err := rate.RatePerDay.MulInt(int64(req.PeriodDays))
			if err != nil {
				return DeployQuote{}, err
			}
			return DeployQuote{
				Region:              req.Region,
				Currency:            reg.Currency,
				NodeClass:           nc.ID,
				Model:               req.Model,
				RecipeID:            recipe.RecipeID,
				PeriodDays:          req.PeriodDays,
				EstimatedCostPerDay: estimate,
				PrepayHold:          prepay,
				TOUScheduleRef:      sched.ID,
				Fit:                 fit,
				Benchmark: BenchmarkRef{
					BenchmarkID: bench.ID,
					DecodeTokS:  bench.DecodeTokS,
					TtftMs:      bench.TtftMs,
				},
			}, nil
		}
	}
	// A fitting candidate that lacks a benchmark is the real blocker (no
	// performance claim can be made); report it ahead of fit failures from
	// other candidates.
	if firstOtherErr != nil {
		return DeployQuote{}, firstOtherErr
	}
	if firstFitErr != nil {
		return DeployQuote{}, firstFitErr
	}
	return DeployQuote{}, fmt.Errorf("%w: no node class offered in region %q", ErrInvalidQuote, req.Region)
}
