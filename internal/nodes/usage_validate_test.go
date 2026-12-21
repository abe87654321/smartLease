package nodes_test

// B2-07 pure validation tests for the gateway-measured throughput-guarantee
// samples on usage batches (usage_batches.duration_ms / ttft_ms, 0023):
// non-negative, bounded by the batch window, ttft <= duration. No database —
// the stored NULL mapping (0 = not measured) is covered by the int tests in
// CI and the nodeagent/gateway measure tests.

import (
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

func TestUsageBatchValidateMeasurements(t *testing.T) {
	base := func() nodes.UsageBatchInput {
		start := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		return nodes.UsageBatchInput{
			BatchID:     "ub_measure",
			LeaseID:     "ls_measure",
			TokensIn:    12,
			TokensOut:   7,
			TokensCache: 3,
			WindowStart: start,
			WindowEnd:   start.Add(time.Second), // window = 1000 ms
		}
	}
	for _, tc := range []struct {
		name       string
		durationMS int64
		ttftMS     int64
		wantErr    bool
	}{
		{"not measured (zero) is valid", 0, 0, false},
		{"measured inside the window", 500, 100, false},
		{"duration exactly the window length", 1000, 1000, false},
		{"ttft equal to duration (non-streaming)", 500, 500, false},
		{"negative duration rejected", -1, 0, true},
		{"negative ttft rejected", 100, -1, true},
		{"duration above the window rejected", 1001, 0, true},
		{"ttft above duration rejected", 500, 501, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base()
			in.DurationMS = tc.durationMS
			in.TTFTMS = tc.ttftMS
			err := in.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate() = nil, want rejection (duration=%d ttft=%d)", tc.durationMS, tc.ttftMS)
				}
				if !errors.Is(err, nodes.ErrInvalidNode) {
					t.Fatalf("Validate() = %v, want ErrInvalidNode", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}
