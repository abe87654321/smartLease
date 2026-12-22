// Package reports builds wallet-scoped, source-referenced reports from the
// control-plane billing, usage, lease and SLA data (DESIGN.md §6.1).
package reports

import (
	"errors"
	"fmt"
	"time"
)

// Type is one of the report endpoints in DESIGN.md §6.1.
type Type string

const (
	TypeSummary     Type = "summary"
	TypeUsage       Type = "usage"
	TypeCost        Type = "cost"
	TypePerformance Type = "performance"
	TypeSLA         Type = "sla"
	TypeAnomalies   Type = "anomalies"
	// TypeComparison is the v1.2 Tier 4 (B4-03) cost comparison report:
	// the wallet's cost_per_1k_tokens (C-3) for one model against the
	// official-API baseline (C-7 market data) and the region's alternative
	// offerings (IMPLEMENTATION.md §6.19).
	TypeComparison Type = "comparison"
)

var (
	// ErrInvalidInput is returned for malformed service inputs.
	ErrInvalidInput = errors.New("reports: invalid input")
	// ErrInvalidWindow is returned when from/to cannot be parsed or form an
	// empty or reversed reporting window.
	ErrInvalidWindow = errors.New("reports: invalid window")
	// ErrUnsupportedType is returned for an unknown report type.
	ErrUnsupportedType = errors.New("reports: unsupported report type")
	// ErrWalletNotFound is returned when the principal's wallet does not exist.
	ErrWalletNotFound = errors.New("reports: wallet not found")
	// ErrRegionMismatch is returned when a region-scoped report query names
	// a region different from the wallet's region (hard rule 10: the
	// comparison report's wallet figures are wallet-scoped, and the wallet,
	// the region and the model comparison share one region). The handler
	// maps it to 422 REGION_MISMATCH with a generic (no-oracle) detail.
	ErrRegionMismatch = errors.New("reports: region does not match the wallet's region")
)

// ParseType parses and validates a report type name.
func ParseType(s string) (Type, error) {
	t := Type(s)
	if !t.Valid() {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedType, s)
	}
	return t, nil
}

// Valid reports whether t is a supported report type.
func (t Type) Valid() bool {
	switch t {
	case TypeSummary, TypeUsage, TypeCost, TypePerformance, TypeSLA, TypeAnomalies, TypeComparison:
		return true
	default:
		return false
	}
}

// GroupBy selects an additive report grouping (v1.2 Tier 3, B3-08, DESIGN
// §6.1). Only the usage and cost reports support a value; empty means no
// grouping (today's output plus the additive per-owner lines on
// owner-attributed rows).
const GroupByLessor = "lessor"

// Query selects the report to generate for one wallet.
type Query struct {
	WalletID string
	Type     Type
	From     string
	To       string
	// GroupBy is an optional additive grouping (GroupByLessor); "" = none.
	GroupBy string
	// Region (TypeComparison only, B4-03): the region to compare in. When
	// empty the wallet's own region is used; when set it MUST equal the
	// wallet's region (hard rule 10 — a mismatch is ErrRegionMismatch, never
	// a cross-region figure). The window params are ignored for the
	// comparison report (it always reports the current local month).
	Region string
	// Model (TypeComparison only, B4-03): the model to compare; required.
	Model string
}

// Report is the generated report content rendered as JSON or Markdown. Data and
// SourceRefs map onto api.ReportResponse; every number in Data has a matching
// SourceRefs entry keyed by its dot-separated data path.
type Report struct {
	Type        Type
	Region      string
	Currency    string
	Timezone    string
	GeneratedAt time.Time
	Data        map[string]any
	SourceRefs  map[string]string

	// clockBounds are the window bounds that were derived from the clock
	// rather than given by the caller. They move on every request, so ETag
	// leaves them out like GeneratedAt.
	clockBounds clockBounds
}
