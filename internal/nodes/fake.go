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
	// Deploy, when non-nil, runs before the fake node reports its passing
	// healthcheck. cmd/nodeagent uses it to run the deployment supervisor and
	// report deploy.stage progress.
	Deploy func(ctx context.Context, assignment Assignment) error
	// DeployPool, when non-nil, runs before the fake node reports its passing
	// pool-healthcheck for a provisioning pool deployment. cmd/nodeagent uses
	// it to run the deployment supervisor scoped to the deployment id.
	DeployPool func(ctx context.Context, pool PoolAssignment) error
	// OnRetry, when non-nil, is called before a retryable heartbeat/Step or
	// onStep error is retried with exponential backoff (Run).
	OnRetry func(err error, backoff time.Duration)
}

// FakeNode is a minimal node agent: it heartbeats, receives its assignment (or
// pool deployment) and reports a passing healthcheck once provisioning starts.
type FakeNode struct {
	baseURL    string
	client     *http.Client
	deploy     func(ctx context.Context, assignment Assignment) error
	deployPool func(ctx context.Context, pool PoolAssignment) error
	onRetry    func(err error, backoff time.Duration)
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
	return &FakeNode{
		baseURL:    strings.TrimRight(cfg.BaseURL, "/"),
		client:     client,
		deploy:     cfg.Deploy,
		deployPool: cfg.DeployPool,
		onRetry:    cfg.OnRetry,
	}, nil
}

// SetRetryHook installs the callback invoked before a retryable Run error is
// retried with backoff.
func (f *FakeNode) SetRetryHook(fn func(err error, backoff time.Duration)) {
	f.onRetry = fn
}

// SetDeployer installs the deployment callback used before healthcheck pass.
func (f *FakeNode) SetDeployer(fn func(ctx context.Context, assignment Assignment) error) {
	f.deploy = fn
}

// SetPoolDeployer installs the pool deployment callback used before the pool
// healthcheck pass.
func (f *FakeNode) SetPoolDeployer(fn func(ctx context.Context, pool PoolAssignment) error) {
	f.deployPool = fn
}

// ReportDeployStage posts one deploy.stage progress report to the control
// channel.
func (f *FakeNode) ReportDeployStage(ctx context.Context, leaseID, stage string) error {
	return f.doJSON(ctx, http.MethodPost, "/node/v1/deploy-stage", map[string]any{
		"lease_id": leaseID,
		"stage":    stage,
	}, nil)
}

// ReportUsageBatch posts one metered usage batch to the control channel.
func (f *FakeNode) ReportUsageBatch(ctx context.Context, batch UsageBatchInput) (UsageBatchResult, error) {
	var res UsageBatchResult
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/usage-batches", batch, &res); err != nil {
		return UsageBatchResult{}, err
	}
	return res, nil
}

// ReportRequestOutcomes posts one per-minute request outcome count batch to
// the control channel (B5-03).
func (f *FakeNode) ReportRequestOutcomes(ctx context.Context, batch RequestOutcomeInput) (RequestOutcomeResult, error) {
	var res RequestOutcomeResult
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/request-outcomes", batch, &res); err != nil {
		return RequestOutcomeResult{}, err
	}
	return res, nil
}

// ReportDrainComplete posts the self-use drain-complete report to the
// control channel (B3-04, §6.15). The body is strict: the endpoint takes no
// fields — the identity is the client certificate and the drain window is
// resolved server-side from the node's active drain.
func (f *FakeNode) ReportDrainComplete(ctx context.Context) (DrainCompleteResult, error) {
	var res DrainCompleteResult
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/drain-complete", map[string]any{}, &res); err != nil {
		return DrainCompleteResult{}, err
	}
	return res, nil
}

// RequestClaimCode asks the control channel for a one-time code that lets a
// lessor claim this node. The identity is the client certificate.
func (f *FakeNode) RequestClaimCode(ctx context.Context) (ClaimCodeResult, error) {
	var res ClaimCodeResult
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/claim-code", map[string]any{}, &res); err != nil {
		return ClaimCodeResult{}, err
	}
	return res, nil
}

// IssueTunnelCredential requests this node's per-node frpc credential from
// the control channel (audit M4). The plaintext token is returned once.
func (f *FakeNode) IssueTunnelCredential(ctx context.Context) (TunnelCredentialResult, error) {
	var res TunnelCredentialResult
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/tunnel-credential", map[string]any{}, &res); err != nil {
		return TunnelCredentialResult{}, err
	}
	return res, nil
}

// FakeNodeStep is the result of one fake node poll/healthcheck cycle.
type FakeNodeStep struct {
	State                   NodeState
	ReportedHealthcheck     bool
	Healthcheck             *HealthcheckResult
	ReportedPoolHealthcheck bool
	PoolHealthcheck         *PoolHealthcheckResult
}

// Step performs one heartbeat, reports a passing healthcheck if the lease is
// provisioning (or a passing pool-healthcheck if the pool deployment is
// provisioning), then refreshes desired state.
func (f *FakeNode) Step(ctx context.Context) (FakeNodeStep, error) {
	var state NodeState
	if err := f.doJSON(ctx, http.MethodPost, "/node/v1/heartbeat", map[string]any{"wait_seconds": 0}, &state); err != nil {
		return FakeNodeStep{}, err
	}
	step := FakeNodeStep{State: state}
	if state.Assignment != nil && state.Assignment.State == "provisioning" {
		if f.deploy != nil {
			if err := f.deploy(ctx, *state.Assignment); err != nil {
				// Report a failed healthcheck so the control plane transitions the
				// lease to failed, releases the node and writes lease.failed
				// ledger/event/audit rows instead of stranding the lease in
				// provisioning with an open hold.
				var failRes HealthcheckResult
				if hcErr := f.doJSON(ctx, http.MethodPost, "/node/v1/healthcheck", map[string]any{
					"lease_id": state.Assignment.LeaseID,
					"passed":   false,
				}, &failRes); hcErr != nil {
					return FakeNodeStep{}, fmt.Errorf("nodes: deploy failed: %v; report failed healthcheck: %w", err, hcErr)
				}
				return FakeNodeStep{}, fmt.Errorf("nodes: deploy failed: %w", err)
			}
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
	} else if state.Pool != nil && state.Pool.State == PoolStatusProvisioning {
		if f.deployPool != nil {
			if err := f.deployPool(ctx, *state.Pool); err != nil {
				// Report a failed pool-healthcheck so the control plane disables
				// the deployment and releases the node instead of stranding the
				// deployment in provisioning.
				var failRes PoolHealthcheckResult
				if hcErr := f.doJSON(ctx, http.MethodPost, "/node/v1/pool-healthcheck", map[string]any{
					"deployment_id": state.Pool.DeploymentID,
					"passed":        false,
				}, &failRes); hcErr != nil {
					return FakeNodeStep{}, fmt.Errorf("nodes: pool deploy failed: %v; report failed pool-healthcheck: %w", err, hcErr)
				}
				return FakeNodeStep{}, fmt.Errorf("nodes: pool deploy failed: %w", err)
			}
		}
		var hc PoolHealthcheckResult
		if err := f.doJSON(ctx, http.MethodPost, "/node/v1/pool-healthcheck", map[string]any{
			"deployment_id": state.Pool.DeploymentID,
			"passed":        true,
		}, &hc); err != nil {
			return FakeNodeStep{}, err
		}
		step.ReportedPoolHealthcheck = true
		step.PoolHealthcheck = &hc
	} else {
		return step, nil
	}
	if err := f.doJSON(ctx, http.MethodGet, "/node/v1/desired-state", nil, &state); err != nil {
		return FakeNodeStep{}, err
	}
	step.State = state
	return step, nil
}

// maxHeartbeatBackoff caps the exponential retry delay after transient
// control-plane errors (the interval is used instead when it is larger).
const maxHeartbeatBackoff = 30 * time.Second

// controlHTTPError is a non-2xx control-plane response. 5xx, 408 and 429 are
// treated as transient; other 4xx (auth, validation, conflicts) are
// permanent and stop Run so a misconfigured node is visible instead of
// spinning silently.
type controlHTTPError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *controlHTTPError) Error() string {
	return fmt.Sprintf("nodes: %s %s: status %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

func retryableHeartbeatError(err error) bool {
	if err == nil {
		return false
	}
	var httpErr *controlHTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode >= 500 || httpErr.StatusCode == http.StatusRequestTimeout || httpErr.StatusCode == http.StatusTooManyRequests
	}
	// Network failures, response decode errors, deploy/runtime failures and
	// onStep errors are retried with backoff: the next heartbeat reconciles
	// against the control plane and recovers without taking the node offline.
	return true
}

// Run loops Step at interval until ctx is cancelled. onStep, when non-nil, is
// called after every successful Step. Transient Step/onStep errors (network
// failures, 5xx/408/429, runtime errors) are retried with exponential backoff
// starting at interval and capped at max(interval, 30s); permanent control
// errors (other 4xx) are returned. A successful cycle resets the backoff.
func (f *FakeNode) Run(ctx context.Context, interval time.Duration, onStep func(FakeNodeStep) error) error {
	if interval <= 0 {
		return errors.New("nodes: fake node interval must be positive")
	}
	maxBackoff := maxHeartbeatBackoff
	if interval > maxBackoff {
		maxBackoff = interval
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	backoff := interval
	nextRetry := func(err error) error {
		if !retryableHeartbeatError(err) {
			return err
		}
		wait := backoff
		if wait > maxBackoff {
			wait = maxBackoff
		}
		if f.onRetry != nil {
			f.onRetry(err, wait)
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
		timer.Reset(wait)
		return nil
	}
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
				if retryErr := nextRetry(err); retryErr != nil {
					return retryErr
				}
				continue
			}
			if onStep != nil {
				if err := onStep(step); err != nil {
					if ctx.Err() != nil {
						return nil
					}
					if retryErr := nextRetry(err); retryErr != nil {
						return retryErr
					}
					continue
				}
			}
			backoff = interval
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
		return &controlHTTPError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(raw)),
		}
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("nodes: decode %s %s response: %w", method, path, err)
		}
	}
	return nil
}
