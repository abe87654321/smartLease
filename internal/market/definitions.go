package market

import (
	"time"

	"github.com/ql/compute-lease/internal/perf"
)

// evidenceDefinitions returns the server-fixed request, metric and outcome
// definitions shown on the evidence endpoint (section 5 of the billboard
// build file). Nothing here comes from a caller or third party.
func evidenceDefinitions(requestType string) (Definitions, error) {
	spec, ok := perf.RequestType(requestType)
	if !ok {
		return Definitions{}, ErrInvalidInput
	}
	return Definitions{
		RequestType:     requestType,
		TokensIn:        spec.TokensIn,
		TokensOut:       spec.TokensOut,
		IntervalSeconds: int64(spec.Interval / time.Second),
		WindowSeconds:   int64(spec.Window / time.Second),
		Rounds:          spec.Rounds,
		TimeoutSeconds:  int64(spec.Timeout / time.Second),
		Metrics: map[string]string{
			"total_ms":            "From sending the request on an already open connection to receiving the last content token.",
			"first_token_ms":      "From sending to the first non-empty content or reasoning_content delta; a role-only event does not count.",
			"typical_ms":          "Median total_ms over ok checks in the window.",
			"slow_case_ms":        "95th percentile of total_ms over ok and failed checks, nearest rank.",
			"writing_speed_tok_s": "(tokens_out - 1) / ((total_ms - first_token_ms) / 1000), median in tokens per second.",
			"success_pct":         "100 * (checks - failures) / checks, rounded down to one decimal; 99% required to rank.",
		},
		Outcomes: []OutcomeDefinition{
			{Code: "ok", Counted: true, Failure: false, Description: "Finished with reason length."},
			{Code: "short_output", Counted: true, Failure: false, Description: "Finished with reason stop before the token limit; times are not used."},
			{Code: "http_5xx", Counted: true, Failure: true, Description: "Upstream 5xx except draining."},
			{Code: "too_busy", Counted: true, Failure: true, Description: "429 with code RATE_LIMITED."},
			{Code: "timeout", Counted: true, Failure: true, Description: "No finish within the request timeout."},
			{Code: "broken_stream", Counted: true, Failure: true, Description: "The stream ended without a finish reason or usage."},
			{Code: "connect_error", Counted: true, Failure: true, Description: "DNS, TCP or TLS failure."},
			{Code: "draining", Counted: false, Failure: false, Description: "503 with code NODE_DRAINING."},
			{Code: "cap_reached", Counted: false, Failure: false, Description: "429 with code CAP_REACHED."},
			{Code: "client_error", Counted: false, Failure: false, Description: "Other 4xx."},
			{Code: "platform_error", Counted: false, Failure: false, Description: "Our side failed before or during the check."},
		},
	}, nil
}
