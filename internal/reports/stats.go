package reports

import (
	"sort"

	"github.com/shopspring/decimal"
)

// percentile95 returns the nearest-rank 95th percentile of vals as an exact
// decimal string, or "" when there are no values. Sorting uses the decimal
// comparator (no binary floating point).
func percentile95(vals []decimal.Decimal) string {
	if len(vals) == 0 {
		return ""
	}
	sorted := append([]decimal.Decimal(nil), vals...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].LessThan(sorted[j]) })
	rank := (95*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1].String()
}
