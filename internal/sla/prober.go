package sla

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shopspring/decimal"
)

// ProbeTarget identifies the endpoint a platform probe checks.
type ProbeTarget struct {
	LeaseID  string
	RegionID string
	URL      string
}

// ProbeOutcome is one platform probe result.
type ProbeOutcome struct {
	Up    bool
	RTTMs *decimal.Decimal
}

// Prober performs an in-region platform probe. It is an interface so worker
// tests and fault injection can substitute deterministic outcomes.
type Prober interface {
	Probe(ctx context.Context, target ProbeTarget) ProbeOutcome
}

// HTTPProber probes the lease endpoint health URL with TLS verification and no
// redirect following. Any HTTP response below 500 counts as reachable (401/403
// from the gateway without a key still proves the endpoint is serving); 5xx,
// transport errors and timeouts count as down.
type HTTPProber struct {
	Timeout time.Duration
	Client  *http.Client
}

// Probe implements Prober.
func (p *HTTPProber) Probe(ctx context.Context, target ProbeTarget) ProbeOutcome {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if strings.TrimSpace(target.URL) == "" {
		return ProbeOutcome{Up: false}
	}
	client := p.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	url := strings.TrimRight(target.URL, "/") + "/health"
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, url, nil)
	if err != nil {
		return ProbeOutcome{Up: false}
	}
	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return ProbeOutcome{Up: false}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return ProbeOutcome{Up: false}
	}
	rtt := decimal.NewFromInt(elapsed.Nanoseconds()).DivRound(decimal.NewFromInt(1_000_000), 3)
	return ProbeOutcome{Up: true, RTTMs: &rtt}
}
