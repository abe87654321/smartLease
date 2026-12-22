package nodes_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

func TestUsageBatchInputStreamingJSON(t *testing.T) {
	var oldStyle nodes.UsageBatchInput
	raw := `{"batch_id":"ub_old","lease_id":"ls_1","tokens_in":1,"tokens_out":1,"window_start":"2026-12-21T00:00:00Z","window_end":"2026-12-21T00:00:01Z"}`
	if err := json.Unmarshal([]byte(raw), &oldStyle); err != nil {
		t.Fatalf("unmarshal old-style batch: %v", err)
	}
	if oldStyle.Streaming != nil {
		t.Fatalf("old-style batch streaming = %v, want nil (NULL)", *oldStyle.Streaming)
	}

	var streaming nodes.UsageBatchInput
	if err := json.Unmarshal([]byte(`{"streaming":true}`), &streaming); err != nil {
		t.Fatalf("unmarshal streaming=true: %v", err)
	}
	if streaming.Streaming == nil || !*streaming.Streaming {
		t.Fatalf("streaming = %#v, want pointer to true", streaming.Streaming)
	}

	var nonStreaming nodes.UsageBatchInput
	if err := json.Unmarshal([]byte(`{"streaming":false}`), &nonStreaming); err != nil {
		t.Fatalf("unmarshal streaming=false: %v", err)
	}
	if nonStreaming.Streaming == nil || *nonStreaming.Streaming {
		t.Fatalf("streaming = %#v, want pointer to false", nonStreaming.Streaming)
	}
}

func TestRequestOutcomeInputValidate(t *testing.T) {
	start := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	base := func() nodes.RequestOutcomeInput {
		return nodes.RequestOutcomeInput{
			BatchID:      "ro_1",
			DeploymentID: "pd_1",
			WindowStart:  start,
			WindowEnd:    start.Add(time.Minute),
			OKCount:      3,
		}
	}
	cases := map[string]struct {
		mutate  func(*nodes.RequestOutcomeInput)
		wantErr bool
	}{
		"valid":                    {mutate: func(*nodes.RequestOutcomeInput) {}},
		"valid 10 minute window":   {mutate: func(in *nodes.RequestOutcomeInput) { in.WindowEnd = start.Add(10 * time.Minute) }},
		"empty batch id":           {mutate: func(in *nodes.RequestOutcomeInput) { in.BatchID = "" }, wantErr: true},
		"bad batch id":             {mutate: func(in *nodes.RequestOutcomeInput) { in.BatchID = "bad id" }, wantErr: true},
		"empty deployment id":      {mutate: func(in *nodes.RequestOutcomeInput) { in.DeploymentID = "" }, wantErr: true},
		"negative ok":              {mutate: func(in *nodes.RequestOutcomeInput) { in.OKCount = -1 }, wantErr: true},
		"negative http 5xx":        {mutate: func(in *nodes.RequestOutcomeInput) { in.HTTP5xxCount = -1 }, wantErr: true},
		"negative timeout":         {mutate: func(in *nodes.RequestOutcomeInput) { in.TimeoutCount = -1 }, wantErr: true},
		"negative broken":          {mutate: func(in *nodes.RequestOutcomeInput) { in.BrokenCount = -1 }, wantErr: true},
		"negative too busy":        {mutate: func(in *nodes.RequestOutcomeInput) { in.TooBusyCount = -1 }, wantErr: true},
		"zero window start":        {mutate: func(in *nodes.RequestOutcomeInput) { in.WindowStart = time.Time{} }, wantErr: true},
		"zero window end":          {mutate: func(in *nodes.RequestOutcomeInput) { in.WindowEnd = time.Time{} }, wantErr: true},
		"end equals start":         {mutate: func(in *nodes.RequestOutcomeInput) { in.WindowEnd = in.WindowStart }, wantErr: true},
		"end before start":         {mutate: func(in *nodes.RequestOutcomeInput) { in.WindowEnd = in.WindowStart.Add(-time.Second) }, wantErr: true},
		"window over ten minutes":  {mutate: func(in *nodes.RequestOutcomeInput) { in.WindowEnd = start.Add(10*time.Minute + time.Second) }, wantErr: true},
		"count over int32 ceiling": {mutate: func(in *nodes.RequestOutcomeInput) { in.OKCount = 1 << 31 }, wantErr: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			in := base()
			tc.mutate(&in)
			err := in.Validate()
			if tc.wantErr {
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
