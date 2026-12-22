package perf

import "time"

// Settings holds every ranking setting (docs/PERFORMANCE-BILLBOARD-BUILD.md
// §6). Any change to a setting needs a new Version string.
type Settings struct {
	Version           string
	MinGap            float64
	MinRounds         int
	MaxFailureRate    float64
	LeaderHold        time.Duration
	SlowCaseMargin    float64
	ModelCheckMaxAge  time.Duration
	RequireModelCheck bool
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
