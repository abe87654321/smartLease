// Package sla implements SLA probes, status evaluation, maintenance notices
// and period-end credits (DESIGN.md §4.4, IMPLEMENTATION.md §4.2).
package sla

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// DefaultUptimeTarget is the standard uptime SLA target (0.99).
	DefaultUptimeTarget = "0.99"
	// DefaultMaintenanceNoticeHours is the minimum advance notice for
	// maintenance announcements (DESIGN.md §4.4).
	DefaultMaintenanceNoticeHours = 72
	// DefaultMaxMaintenanceHoursPerMonth caps maintenance per local month.
	DefaultMaxMaintenanceHoursPerMonth = 4
	// ClientProbeMaxSkew bounds how far a client probe timestamp may be from
	// server time to prevent backfilled probe fabrication.
	ClientProbeMaxSkew = 5 * time.Minute
	// MaxRTTMillis bounds accepted probe latency values.
	MaxRTTMillis = "3600000"
)

var (
	// ErrInvalidInput is returned for malformed SLA inputs.
	ErrInvalidInput = errors.New("sla: invalid input")
	// ErrLeaseNotFound is returned when a lease is missing or not owned by the caller.
	ErrLeaseNotFound = errors.New("sla: not found")
	// ErrLeaseNotProbeable is returned when a lease is not active or expiring.
	ErrLeaseNotProbeable = errors.New("sla: lease is not probeable")
	// ErrContractInvalid is returned when a stored contract is corrupt or mismatched.
	ErrContractInvalid = errors.New("sla: contract invalid")
	// ErrContractNotFound is returned when a lease has no linked contract.
	ErrContractNotFound = errors.New("sla: contract not found")
	// ErrWalletNotFound is returned when the lease wallet is missing.
	ErrWalletNotFound = errors.New("sla: wallet not found")
	// ErrMaintenanceConstraint is returned when a maintenance window violates
	// valley-hours, holiday blackout, or monthly-budget rules.
	ErrMaintenanceConstraint = errors.New("sla: maintenance window violates SLA constraints")
	// ErrMaintenanceNoticeTooShort is returned when maintenance would be
	// announced with less than the required notice period.
	ErrMaintenanceNoticeTooShort = errors.New("sla: maintenance notice too short")
	// ErrProbeClockSkew is returned when a client probe timestamp is outside
	// the allowed skew window.
	ErrProbeClockSkew = errors.New("sla: probe timestamp outside allowed clock skew")
	// ErrInvalidRTT is returned when a probe RTT is missing or out of bounds.
	ErrInvalidRTT = errors.New("sla: invalid rtt")
)

// StatusRank orders SLA statuses from best to worst.
func StatusRank(status string) int {
	switch status {
	case "degraded":
		return 1
	case "breached":
		return 2
	default:
		return 0
	}
}

// ValidStatus reports whether status is one of ok/degraded/breached.
func ValidStatus(status string) bool {
	switch status {
	case "ok", "degraded", "breached":
		return true
	default:
		return false
	}
}

func ratio(up, total int64) decimal.Decimal {
	return decimal.NewFromInt(up).DivRound(decimal.NewFromInt(total), 12)
}

// EffectiveUptime applies the DESIGN.md §4.4 dual-measurement dispute rule:
// platform probes are authoritative unless platform and client probes disagree
// by more than 1 percentage point, in which case the more favourable (higher)
// uptime applies for the period. When one source has no samples the other is
// used. (ok=false means no samples at all.)
func EffectiveUptime(platformUp, platformN, clientUp, clientN int64) (decimal.Decimal, bool) {
	hasP := platformN > 0
	hasC := clientN > 0
	if !hasP && !hasC {
		return decimal.Zero, false
	}
	if hasP && hasC {
		p := ratio(platformUp, platformN)
		c := ratio(clientUp, clientN)
		// |p-c| > 0.01 compared exactly with cross-multiplication.
		diff := decimal.NewFromInt(platformUp).Mul(decimal.NewFromInt(clientN)).
			Sub(decimal.NewFromInt(clientUp).Mul(decimal.NewFromInt(platformN))).Abs()
		threshold := decimal.NewFromInt(platformN).Mul(decimal.NewFromInt(clientN)).Mul(decimal.NewFromInt(1)).Div(decimal.NewFromInt(100))
		if diff.GreaterThan(threshold) {
			cBetter := decimal.NewFromInt(clientUp).Mul(decimal.NewFromInt(platformN)).
				GreaterThan(decimal.NewFromInt(platformUp).Mul(decimal.NewFromInt(clientN)))
			if cBetter {
				return c, true
			}
			return p, true
		}
		return p, true
	}
	if hasP {
		return ratio(platformUp, platformN), true
	}
	return ratio(clientUp, clientN), true
}

// Percentile95 returns the nearest-rank 95th percentile as an exact decimal
// string, or "" for an empty slice.
func Percentile95(vals []decimal.Decimal) string {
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

// StatusInput is the pure input for EvaluateStatus.
type StatusInput struct {
	PlatformUp      int64
	PlatformSamples int64
	ClientUp        int64
	ClientSamples   int64
	PlatformRTTs    []decimal.Decimal
	ClientRTTs      []decimal.Decimal
	UptimeTarget    decimal.Decimal
	LatencyTarget   *decimal.Decimal
}

// StatusResult is the evaluated SLA status for a period.
type StatusResult struct {
	Status             string
	Uptime             decimal.Decimal
	HasUptime          bool
	UptimeBelowTarget  bool
	LatencyP95         decimal.Decimal
	HasLatency         bool
	LatencyAboveTarget bool
}

func (r StatusResult) String() string {
	return fmt.Sprintf("status=%s uptime=%s has_uptime=%t below_target=%t p95=%s has_latency=%t latency_above=%t",
		r.Status, r.Uptime.StringFixed(6), r.HasUptime, r.UptimeBelowTarget,
		r.LatencyP95.String(), r.HasLatency, r.LatencyAboveTarget)
}

// EvaluateStatus derives ok/degraded/breached from probe counts and latency
// samples. Breached takes precedence over degraded; no samples yields ok with
// HasUptime=false.
func EvaluateStatus(in StatusInput) StatusResult {
	target := in.UptimeTarget
	if !target.IsPositive() {
		target = decimal.RequireFromString(DefaultUptimeTarget)
	}
	var out StatusResult
	out.Uptime, out.HasUptime = EffectiveUptime(in.PlatformUp, in.PlatformSamples, in.ClientUp, in.ClientSamples)
	if out.HasUptime && out.Uptime.LessThan(target) {
		out.UptimeBelowTarget = true
	}

	// Latency measurement only applies when a latency target exists (remote
	// placements have no latency SLA). Platform probe RTTs are used when
	// available, else client probes.
	if in.LatencyTarget != nil {
		rtts := in.PlatformRTTs
		if len(rtts) == 0 {
			rtts = in.ClientRTTs
		}
		if len(rtts) > 0 {
			if p95, err := decimal.NewFromString(Percentile95(rtts)); err == nil {
				out.LatencyP95 = p95
				out.HasLatency = true
				if p95.GreaterThan(*in.LatencyTarget) {
					out.LatencyAboveTarget = true
				}
			}
		}
	}

	switch {
	case out.UptimeBelowTarget:
		out.Status = "breached"
	case out.LatencyAboveTarget:
		out.Status = "degraded"
	default:
		out.Status = "ok"
	}
	return out
}

// CreditTier returns the largest credit percentage whose below-threshold is
// met by uptime, plus the threshold that matched. ok is false when uptime is
// at or above every threshold (no credit).
func CreditTier(uptime decimal.Decimal, tiers []contract.CreditTier) (percent decimal.Decimal, matchedBelow decimal.Decimal, ok bool) {
	for _, tier := range tiers {
		below := tier.Below.Decimal()
		credit := tier.Credit.Decimal()
		if uptime.LessThan(below) {
			if !ok || credit.GreaterThan(percent) {
				percent = credit
				matchedBelow = below
				ok = true
			}
		}
	}
	if !ok {
		return decimal.Zero, decimal.Zero, false
	}
	return percent, matchedBelow, true
}

// CreditAmount computes rental * percent rounded half-away-from-zero to the
// currency's minor units. percent must be in [0,1].
func CreditAmount(rental money.Amount, percent decimal.Decimal) (money.Amount, error) {
	if !rental.Valid() || rental.IsNegative() {
		return money.Amount{}, fmt.Errorf("%w: rental must be a non-negative amount", ErrInvalidInput)
	}
	if percent.IsNegative() || percent.GreaterThan(decimal.NewFromInt(1)) {
		return money.Amount{}, fmt.Errorf("%w: credit percent must be in [0,1]", ErrInvalidInput)
	}
	places, err := rental.Currency().Decimals()
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	value := rental.Decimal().Mul(percent).Round(places)
	return money.Parse(value.StringFixed(places), string(rental.Currency()))
}

// MaintenanceWindow is an announced maintenance interval. Samples inside the
// window are excluded from uptime only when Announcement happened at least the
// contract's notice hours before Start.
type MaintenanceWindow struct {
	ID          string
	Start       time.Time
	End         time.Time
	AnnouncedAt time.Time
}

// Sample is one stored SLA probe sample.
type Sample struct {
	At     time.Time
	Source string
	Up     bool
	RTT    decimal.Decimal
	HasRTT bool
}

// PeriodStats is the aggregated probe result for a period after maintenance
// exclusion.
type PeriodStats struct {
	PlatformUp      int64
	PlatformSamples int64
	ClientUp        int64
	ClientSamples   int64
	Uptime          decimal.Decimal
	HasUptime       bool
	PlatformRTTs    []decimal.Decimal
	ClientRTTs      []decimal.Decimal
}

func excludedByMaintenance(at time.Time, windows []MaintenanceWindow, noticeHours int) bool {
	if noticeHours <= 0 {
		noticeHours = DefaultMaintenanceNoticeHours
	}
	notice := time.Duration(noticeHours) * time.Hour
	for _, w := range windows {
		if w.Start.IsZero() || w.End.IsZero() || !w.End.After(w.Start) {
			continue
		}
		if at.Before(w.Start) || !at.Before(w.End) {
			continue
		}
		// Announced at least noticeHours ahead: maintenance is announced.
		if !w.AnnouncedAt.Add(notice).After(w.Start) {
			return true
		}
	}
	return false
}

// ComputePeriodStats aggregates samples in a period, excluding samples inside
// fully announced maintenance windows. Unannounced (or late-announced)
// maintenance stays in the denominator and counts as downtime.
func ComputePeriodStats(samples []Sample, windows []MaintenanceWindow, noticeHours int) PeriodStats {
	var out PeriodStats
	for _, s := range samples {
		if excludedByMaintenance(s.At, windows, noticeHours) {
			continue
		}
		switch s.Source {
		case "platform":
			out.PlatformSamples++
			if s.Up {
				out.PlatformUp++
			}
			if s.HasRTT {
				out.PlatformRTTs = append(out.PlatformRTTs, s.RTT)
			}
		case "client":
			out.ClientSamples++
			if s.Up {
				out.ClientUp++
			}
			if s.HasRTT {
				out.ClientRTTs = append(out.ClientRTTs, s.RTT)
			}
		}
	}
	out.Uptime, out.HasUptime = EffectiveUptime(out.PlatformUp, out.PlatformSamples, out.ClientUp, out.ClientSamples)
	return out
}

// ValidateProbe validates a client probe before storing it. at may be zero to
// use now.
func ValidateProbe(at, now time.Time, up bool, rtt *decimal.Decimal) error {
	if at.IsZero() {
		at = now
	}
	diff := at.Sub(now)
	if diff < 0 {
		diff = -diff
	}
	if diff > ClientProbeMaxSkew {
		return fmt.Errorf("%w: timestamp must be within %s of server time", ErrProbeClockSkew, ClientProbeMaxSkew)
	}
	if rtt == nil {
		if up {
			return fmt.Errorf("%w: rtt_ms is required when up is true", ErrInvalidRTT)
		}
		return nil
	}
	max := decimal.RequireFromString(MaxRTTMillis)
	if rtt.IsNegative() || rtt.GreaterThan(max) {
		return fmt.Errorf("%w: rtt_ms must be between 0 and %s", ErrInvalidRTT, MaxRTTMillis)
	}
	return nil
}

// ValidateMaintenanceWindow enforces DESIGN.md §4.4 maintenance rules:
// local valley hours 02:00-05:00, announced at least noticeHours ahead, no
// local-holiday blackout date, and at most maxHoursPerMonth per local month.
func ValidateMaintenanceWindow(reg region.Region, startsAt, endsAt, now time.Time, existing []MaintenanceWindow, blackoutDates map[string]bool, noticeHours, maxHoursPerMonth int) error {
	if startsAt.IsZero() || endsAt.IsZero() || !endsAt.After(startsAt) {
		return fmt.Errorf("%w: maintenance window must have ends_at after starts_at", ErrInvalidInput)
	}
	if noticeHours <= 0 {
		noticeHours = DefaultMaintenanceNoticeHours
	}
	if maxHoursPerMonth <= 0 {
		maxHoursPerMonth = DefaultMaxMaintenanceHoursPerMonth
	}
	loc, err := reg.Location()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if startsAt.Sub(now) < time.Duration(noticeHours)*time.Hour {
		return fmt.Errorf("%w: maintenance must be announced at least %dh ahead", ErrMaintenanceNoticeTooShort, noticeHours)
	}
	localStart := startsAt.In(loc)
	localEnd := endsAt.In(loc)
	if localStart.Year() != localEnd.Year() || localStart.YearDay() != localEnd.YearDay() {
		return fmt.Errorf("%w: maintenance must stay within one local day", ErrMaintenanceConstraint)
	}
	dayStart := time.Date(localStart.Year(), localStart.Month(), localStart.Day(), 0, 0, 0, 0, loc)
	valleyStart := dayStart.Add(2 * time.Hour)
	valleyEnd := dayStart.Add(5 * time.Hour)
	if localStart.Before(valleyStart) || localEnd.After(valleyEnd) {
		return fmt.Errorf("%w: maintenance must be inside local valley hours 02:00-05:00", ErrMaintenanceConstraint)
	}
	dateKey := localStart.Format("2006-01-02")
	if blackoutDates[dateKey] {
		return fmt.Errorf("%w: local date %s is a maintenance blackout date", ErrMaintenanceConstraint, dateKey)
	}
	budget := time.Duration(maxHoursPerMonth) * time.Hour
	total := endsAt.Sub(startsAt)
	if total > budget {
		return fmt.Errorf("%w: maintenance exceeds %dh per local month", ErrMaintenanceConstraint, maxHoursPerMonth)
	}
	for _, w := range existing {
		if w.Start.IsZero() || w.End.IsZero() || !w.End.After(w.Start) {
			continue
		}
		wl := w.Start.In(loc)
		if wl.Year() == localStart.Year() && wl.Month() == localStart.Month() {
			total += w.End.Sub(w.Start)
		}
	}
	if total > budget {
		return fmt.Errorf("%w: maintenance exceeds %dh per local month", ErrMaintenanceConstraint, maxHoursPerMonth)
	}
	return nil
}
