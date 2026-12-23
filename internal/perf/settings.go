package perf

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// Settings holds every ranking setting (docs/PERFORMANCE-BILLBOARD-BUILD.md
// §6). Any change to a setting needs a new Version string.
type Settings struct {
	Version           string        `json:"version"`
	MinGap            float64       `json:"min_gap"`
	MinRounds         int           `json:"min_rounds"`
	MaxFailureRate    float64       `json:"max_failure_rate"`
	LeaderHold        time.Duration `json:"leader_hold"`
	SlowCaseMargin    float64       `json:"slow_case_margin"`
	ModelCheckMaxAge  time.Duration `json:"model_check_max_age"`
	RequireModelCheck bool          `json:"require_model_check"`
}

// VersionModelCheckRequired is the new settings version for enabling the
// model-check gate (B5-15 step 6). Any change to a setting needs a new
// version string.
const VersionModelCheckRequired = "2026-12-2"

// DefaultSettings is the agreed v1 ranking configuration. RequireModelCheck
// stays false until the owner approves step 6 after 7 days of results
// without an unexplained fail.
var DefaultSettings = Settings{
	Version:           "2026-12-1",
	MinGap:            0.05,
	MinRounds:         72,
	MaxFailureRate:    0.01,
	LeaderHold:        15 * time.Minute,
	SlowCaseMargin:    1.10,
	ModelCheckMaxAge:  48 * time.Hour,
	RequireModelCheck: false,
}

// WithModelCheckRequired returns a copy of s with the model-check gate on
// and the new settings version (B5-15 step 6; call only after owner
// approval).
func WithModelCheckRequired(s Settings) Settings {
	s.RequireModelCheck = true
	if s.Version == "" || s.Version == DefaultSettings.Version {
		s.Version = VersionModelCheckRequired
	}
	return s
}

// SettingsView is the wire-safe view of Settings: percentages are decimal
// strings (no floats leave internal/perf) and durations are whole minutes or
// hours.
type SettingsView struct {
	Version               string `json:"version"`
	MinGapPct             string `json:"min_gap_pct"`
	MinRounds             int    `json:"min_rounds"`
	MaxFailureRatePct     string `json:"max_failure_rate_pct"`
	LeaderHoldMinutes     int    `json:"leader_hold_minutes"`
	SlowCaseMarginPct     string `json:"slow_case_margin_pct"`
	ModelCheckMaxAgeHours int    `json:"model_check_max_age_hours"`
	RequireModelCheck     bool   `json:"require_model_check"`
}

// View returns the wire-safe view of s.
func (s Settings) View() SettingsView {
	return SettingsView{
		Version:               s.Version,
		MinGapPct:             formatSettingsPct(s.MinGap * 100),
		MinRounds:             s.MinRounds,
		MaxFailureRatePct:     formatSettingsPct(s.MaxFailureRate * 100),
		LeaderHoldMinutes:     int(s.LeaderHold / time.Minute),
		SlowCaseMarginPct:     formatSettingsPct((s.SlowCaseMargin - 1) * 100),
		ModelCheckMaxAgeHours: int(s.ModelCheckMaxAge / time.Hour),
		RequireModelCheck:     s.RequireModelCheck,
	}
}

// formatSettingsPct formats a percentage with at most two decimals and no
// trailing zeros (5.00 -> "5", 2.50 -> "2.5").
func formatSettingsPct(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return ""
	}
	s := strconv.FormatFloat(math.Round(v*100)/100, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if s == "" || s == "-0" {
		return "0"
	}
	return s
}
