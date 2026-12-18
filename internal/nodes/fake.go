package nodes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// FakeNodeConfig configures a fake node agent used for tests and development.
type FakeNodeConfig struct {
	BaseURL string
	Client  *http.Client
}

// FakeNode is a minimal node agent: it heartbeats, receives its assignment and
// reports a passing healthcheck once provisioning starts.
type FakeNode struct {
	baseURL string
	client  *http.Client
}

// NewFakeNode validates cfg and builds a fake node client.
func NewFakeNode(cfg FakeNodeConfig) (*FakeNode, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("nodes: fake node BaseURL must be an absolute http(s) URL")
	}
	client := cfg.Client
	if client == nil {
		client = http.DefaultClient
	}
	return &FakeNode{baseURL: strings.TrimRight(cfg.BaseURL, "/"), client: client}, nil
}

// FakeNodeStep is the result of one fake node poll/healthcheck cycle.
type FakeNodeStep struct {
	State               NodeState
	ReportedHealthcheck bool
	Healthcheck         *HealthcheckResult
}

// Step performs one heartbeat, reports a passing healthcheck if the lease is
// provisioning, then refreshes desired state.
func (f *FakeNode) Step(ctx context.Context) (FakeNodeStep, error) {
	var state NodeState
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/heartbeat", map[string]any{"wait_seconds": 0}, &state); err != nil {
		return FakeNodeStep{}, err
	}
	step := FakeNodeStep{State: state}
	if state.Assignment == nil || state.Assignment.State != "provisioning" {
		return step, nil
	}
	var hc HealthcheckResult
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/healthcheck", map[string]any{
		"lease_id": state.Assignment.LeaseID,
		"passed":   true,
	}, &hc); err != nil {
		return FakeNodeStep{}, err
	}
	step.ReportedHealthcheck = true
	step.Healthcheck = &hc
	if err := f.doJSON(ctx, http.MethodGet, "/node/v1/desired-state", nil, &state); err != nil {
		return FakeNodeStep{}, err
	}
	step.State = state
	return step, nil
}

// Run loops Step at interval until ctx is cancelled. onStep, when non-nil, is
// called after every successful Step.
func (f *FakeNode) Run(ctx context.Context, interval time.Duration, onStep func(FakeNodeStep) error) error {
	if interval <= 0 {
		return errors.New("nodes: fake node interval must be positive")
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			step, err := f.Step(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			if onStep != nil {
				if err := onStep(step); err != nil {
					return err
				}
			}
			timer.Reset(interval)
		}
	}
}

func (f *FakeNode) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.baseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("nodes: %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("nodes: decode %s %s response: %w", method, path, err)
		}
	}
	return nil
}
