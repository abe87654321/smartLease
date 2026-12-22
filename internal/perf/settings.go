package perf

import "time"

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

// DefaultSettings is the agreed v1 ranking configuration.
var DefaultSettings = Settings{
	Version:           "2026-12-1",
	MinGap:            0.05,
	MinRounds:         72,
	MaxFailureRate:    0.01,
	LeaderHold:        15 * time.Minute,
	SlowCaseMargin:    1.10,
	ModelCheckMaxAge:  48 * time.Hour,
	RequireModelCheck: false, // true in B5-15
}
