package perf

import "time"

// Standard request type names (perf_samples.request_type vocabulary, §5.1).
const (
	RequestChat    = "chat"
	RequestCoding  = "coding"
	RequestLongDoc = "long_doc"
)

// RequestSpec is the standard test request for one request_type
// (docs/PERFORMANCE-BILLBOARD-BUILD.md §5.1).
type RequestSpec struct {
	Name      string
	TokensIn  int
	TokensOut int
	Interval  time.Duration // every
	Window    time.Duration // rolling evidence window
	Rounds    int           // window / interval
	Block     time.Duration // time block for whole-block resampling
	Timeout   time.Duration // per-check timeout
}

var requestTypes = map[string]RequestSpec{
	RequestChat: {
		Name: RequestChat, TokensIn: 1000, TokensOut: 300,
		Interval: 5 * time.Minute, Window: 24 * time.Hour, Rounds: 288,
		Block: time.Hour, Timeout: 60 * time.Second,
	},
	RequestCoding: {
		Name: RequestCoding, TokensIn: 10000, TokensOut: 1000,
		Interval: time.Hour, Window: 7 * 24 * time.Hour, Rounds: 168,
		Block: 6 * time.Hour, Timeout: 180 * time.Second,
	},
	RequestLongDoc: {
		Name: RequestLongDoc, TokensIn: 30000, TokensOut: 500,
		Interval: time.Hour, Window: 7 * 24 * time.Hour, Rounds: 168,
		Block: 6 * time.Hour, Timeout: 180 * time.Second,
	},
}

// RequestType returns the standard request specification by name.
func RequestType(name string) (RequestSpec, bool) {
	s, ok := requestTypes[name]
	return s, ok
}
