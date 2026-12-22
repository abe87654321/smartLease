package perf

import (
	"math"
	"math/rand/v2"
	"sort"
)

// Failed is the time recorded for a failed check: it never finished.
var Failed = math.Inf(1)

// Series is one offer's value per probe round. The key is the round start in
// unix seconds. Lower is better (for writing speed, pass 1/speed).
type Series map[int64]float64

// Pair is the comparison of two offers over the rounds they share.
type Pair struct {
	Rounds int     // shared rounds
	Gap    float64 // median of ln(a/b); negative means a is faster
	Lo, Hi float64 // confidence interval of Gap
}

const bootstrapDraws = 4000

// Quantile is the nearest-rank quantile: the smallest value with at least
// q*n values at or below it. It never averages, so a Failed value is safe.
func Quantile(values []float64, q float64) float64 {
	if len(values) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	i := int(math.Ceil(q*float64(len(s)))) - 1
	return s[min(max(i, 0), len(s)-1)]
}

// FailureLowerBound is the Wilson 95% lower bound of the true failure rate.
func FailureLowerBound(failures, checks int) float64 {
	if checks <= 0 {
		return 0
	}
	const z = 1.959964
	n := float64(checks)
	p := float64(failures) / n
	mid := p + z*z/(2*n)
	half := z * math.Sqrt(p*(1-p)/n+z*z/(4*n*n))
	return max(0, (mid-half)/(1+z*z/n))
}

// ComparePair resamples whole time blocks, so slow hours stay together.
// alpha is the error rate for this one pair (0.05 divided by the number of
// pairs). The same seed and data always give the same answer.
func ComparePair(a, b Series, blockSeconds int64, alpha float64, seed1, seed2 uint64) Pair {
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
	rng := rand.New(rand.NewPCG(seed1, seed2))
	medians := make([]float64, bootstrapDraws)
	weight := make([]int, len(blockOf))
	for d := range medians {
		clear(weight)
		total := 0
		for range weight {
			k := rng.IntN(len(weight))
			weight[k]++
			total += sizes[k]
		}
		need, seen := (total+1)/2, 0
		for _, p := range points {
			seen += weight[p.block]
			if seen >= need {
				medians[d] = p.diff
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
		Gap:    Quantile(diffs, 0.5),
		Lo:     Quantile(medians, alpha/2),
		Hi:     Quantile(medians, 1-alpha/2),
	}
}

func logRatio(a, b float64) float64 {
	if a == b { // also both Failed
		return 0
	}
	return math.Log(a / b)
}

// Beats reports whether a is really ahead of b: the gap is at least minGap
// (0.05 means 5%) and the interval excludes zero.
func (p Pair) Beats(minGap float64) bool {
	return p.Hi < 0 && p.Gap <= math.Log(1-minGap)
}

// Reverse is the same comparison seen from b.
func (p Pair) Reverse() Pair {
	return Pair{Rounds: p.Rounds, Gap: -p.Gap, Lo: -p.Hi, Hi: -p.Lo}
}

// Ranks gives each offer 1 + the number of offers that beat it. Offers that
// nobody beats all get rank 1: they are tied for the lead.
func Ranks(series []Series, blockSeconds int64, minGap float64, seed uint64) ([]int, map[[2]int]Pair) {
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
			p := ComparePair(series[i], series[j], blockSeconds, alpha, seed, uint64(i*n+j))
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
