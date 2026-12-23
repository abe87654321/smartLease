// Package supervisor implements the node-side deployment supervisor: it
// pulls model weights, starts the inference runtime on loopback, healthchecks
// it and reports deploy.stage progress (IMPLEMENTATION.md §4.5).
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Stage is one deploy.stage value from DESIGN.md §6.3.
type Stage string

const (
	StageScheduling  Stage = "scheduling"
	StagePulling     Stage = "pulling"
	StageHealthcheck Stage = "healthcheck"
	StageReady       Stage = "ready"
)

// Valid reports whether s is a known deploy stage.
func (s Stage) Valid() bool {
	switch s {
	case StageScheduling, StagePulling, StageHealthcheck, StageReady:
		return true
	default:
		return false
	}
}

// ErrInvalidSpec is returned for malformed deployment specs.
var ErrInvalidSpec = errors.New("supervisor: invalid deployment spec")

// Spec describes the workload a node should deploy for one lease or one pool
// deployment (v1.2 Tier 2). Exactly one scope is set: a lease spec carries
// LeaseID + ContractID + ContractHash; a pool spec carries PoolDeploymentID
// with the lease fields empty (a node serves a lease XOR a pool deployment).
type Spec struct {
	LeaseID          string
	ContractID       string
	ContractHash     string
	PoolDeploymentID string
	NodeID           string
	Region           string
	RecipeID         string
	Model            string
	Quant            string
	Engine           string
	CtxIn            int
	CtxOut           int
}

// IsPool reports whether the spec scopes a pool deployment.
func (s Spec) IsPool() bool {
	return strings.TrimSpace(s.PoolDeploymentID) != ""
}

// ScopeKey returns the workload scope key: the lease id for lease specs, the
// pool deployment id for pool specs. Runtimes use it as their per-workload
// identity (Instance.LeaseID holds the scope key).
func (s Spec) ScopeKey() string {
	if s.IsPool() {
		return s.PoolDeploymentID
	}
	return s.LeaseID
}

// Validate checks the deployment spec.
func (s Spec) Validate() error {
	if s.IsPool() {
		// Pool deployment: no lease/contract scope (DESIGN.md §4.1: a node
		// with a lease assignment never serves a pool deployment and vice
		// versa); the recipe pins the workload.
		for _, field := range []struct {
			name  string
			value string
		}{
			{"pool_deployment_id", s.PoolDeploymentID},
			{"region", s.Region},
			{"recipe_id", s.RecipeID},
			{"model", s.Model},
			{"quant", s.Quant},
			{"engine", s.Engine},
		} {
			if strings.TrimSpace(field.value) == "" {
				return fmt.Errorf("%w: %s is required", ErrInvalidSpec, field.name)
			}
		}
		if s.LeaseID != "" || s.ContractID != "" || s.ContractHash != "" {
			return fmt.Errorf("%w: pool deployment spec must not carry lease/contract fields", ErrInvalidSpec)
		}
	} else {
		for _, field := range []struct {
			name  string
			value string
		}{
			{"lease_id", s.LeaseID},
			{"contract_id", s.ContractID},
			{"contract_hash", s.ContractHash},
			{"region", s.Region},
			{"recipe_id", s.RecipeID},
			{"model", s.Model},
			{"quant", s.Quant},
			{"engine", s.Engine},
		} {
			if strings.TrimSpace(field.value) == "" {
				return fmt.Errorf("%w: %s is required", ErrInvalidSpec, field.name)
			}
		}
	}
	if s.CtxIn <= 0 || s.CtxOut <= 0 {
		return fmt.Errorf("%w: ctx_in and ctx_out must be positive", ErrInvalidSpec)
	}
	return nil
}

// Instance is one running inference runtime for a lease.
type Instance struct {
	LeaseID  string
	Endpoint string
}

// Runtime is the container/model runtime seam. Production uses a vLLM
// container runtime; development/tests use DevCPURuntime.
type Runtime interface {
	Pull(ctx context.Context, spec Spec) error
	Start(ctx context.Context, spec Spec) (Instance, error)
	Healthcheck(ctx context.Context, instance Instance) error
	Stop(ctx context.Context, instance Instance) error
	// v1.2 C-1 (DESIGN.md §4.3) suspension lifecycle: StopRuntime stops the
	// lease's runtime in place, keeping its deployment state (weights,
	// container, server entry) so StartRuntime can resume it without a fresh
	// pull; StartRuntime brings a stopped runtime back up. The supervisor
	// owns the post-resume healthcheck (bounded WithHealthPolling, same as
	// Deploy). Both reject a spec whose lease does not match the instance and
	// are idempotent on the matching state.
	StopRuntime(ctx context.Context, spec Spec, instance Instance) error
	StartRuntime(ctx context.Context, spec Spec, instance Instance) (Instance, error)
}

// StageReporter pushes deploy.stage progress to the control plane.
type StageReporter interface {
	ReportStage(ctx context.Context, leaseID string, stage Stage) error
}

// Supervisor orchestrates one lease deployment and reports its stages.
type Supervisor struct {
	runtime  Runtime
	reporter StageReporter
	// healthPollInterval / healthPollTimeout (v1.2 B0-07 fix round 3, N2)
	// bound the post-start healthcheck: a cold container (weights still
	// loading) can take minutes before /health answers, so instead of a
	// single probe a deploy polls every interval for up to timeout. Zero
	// values (New's default) keep the single-attempt legacy behavior.
	healthPollInterval time.Duration
	healthPollTimeout  time.Duration
}

// New validates dependencies and builds a supervisor.
func New(runtime Runtime, reporter StageReporter) (*Supervisor, error) {
	if runtime == nil {
		return nil, errors.New("supervisor: runtime is required")
	}
	if reporter == nil {
		return nil, errors.New("supervisor: stage reporter is required")
	}
	return &Supervisor{runtime: runtime, reporter: reporter}, nil
}

// WithHealthPolling returns a copy of s whose deploys poll the post-start
// healthcheck (every interval, for up to timeout) instead of probing once.
// A slow cold boot (weights still loading) therefore converges inside one
// Deploy, and a runtime that never becomes healthy fails within the bounded
// budget with its deployment state kept for the next retry (v1.2 B0-07 fix
// round 3, N2).
func (s *Supervisor) WithHealthPolling(interval, timeout time.Duration) *Supervisor {
	return &Supervisor{
		runtime:            s.runtime,
		reporter:           s.reporter,
		healthPollInterval: interval,
		healthPollTimeout:  timeout,
	}
}

func (s *Supervisor) report(ctx context.Context, leaseID string, stage Stage) error {
	if err := s.reporter.ReportStage(ctx, leaseID, stage); err != nil {
		return fmt.Errorf("supervisor: report %s stage: %w", stage, err)
	}
	return nil
}

// reportIfLease reports a deploy stage for lease specs only. Pool deployments
// have no control-plane stage endpoint — their deployment outcome is reported
// through the pool-healthcheck instead — so pool specs skip stage reporting.
func (s *Supervisor) reportIfLease(ctx context.Context, spec Spec, stage Stage) error {
	if spec.IsPool() {
		return nil
	}
	return s.report(ctx, spec.LeaseID, stage)
}

// Deploy pulls, starts and healthchecks the workload, reporting
// scheduling -> pulling -> healthcheck -> ready for lease specs (pool specs
// skip stage reporting — no control-plane pool stage endpoint). The post-
// start healthcheck is a bounded poll (WithHealthPolling) so a cold boot can
// converge inside one Deploy; with the New default it is a single attempt. If
// a stage fails, the already-started runtime is stopped IN PLACE (deployment
// state kept for the next retry) and ready is not reported.
func (s *Supervisor) Deploy(ctx context.Context, spec Spec) (Instance, error) {
	if err := spec.Validate(); err != nil {
		return Instance{}, err
	}
	if err := s.reportIfLease(ctx, spec, StageScheduling); err != nil {
		return Instance{}, err
	}
	if err := s.reportIfLease(ctx, spec, StagePulling); err != nil {
		return Instance{}, err
	}
	if err := s.runtime.Pull(ctx, spec); err != nil {
		return Instance{}, fmt.Errorf("supervisor: pull weights: %w", err)
	}
	inst, err := s.runtime.Start(ctx, spec)
	if err != nil {
		return Instance{}, fmt.Errorf("supervisor: start runtime: %w", err)
	}
	if inst.LeaseID != spec.ScopeKey() || strings.TrimSpace(inst.Endpoint) == "" {
		s.stopBestEffort(ctx, spec, inst)
		return Instance{}, fmt.Errorf("%w: runtime returned invalid instance", ErrInvalidSpec)
	}
	if err := s.reportIfLease(ctx, spec, StageHealthcheck); err != nil {
		s.stopBestEffort(ctx, spec, inst)
		return Instance{}, err
	}
	if err := s.pollHealthcheck(ctx, inst); err != nil {
		s.stopBestEffort(ctx, spec, inst)
		return Instance{}, fmt.Errorf("supervisor: healthcheck: %w", err)
	}
	if err := s.reportIfLease(ctx, spec, StageReady); err != nil {
		s.stopBestEffort(ctx, spec, inst)
		return Instance{}, err
	}
	return inst, nil
}

// pollHealthcheck probes the instance's healthcheck until it passes, the
// bounded poll budget is exhausted, or the context is cancelled. With no
// poll budget configured (New's default) it is a single attempt — the
// legacy behavior.
func (s *Supervisor) pollHealthcheck(ctx context.Context, inst Instance) error {
	if s.healthPollInterval <= 0 || s.healthPollTimeout <= 0 {
		return s.runtime.Healthcheck(ctx, inst)
	}
	deadline := time.Now().Add(s.healthPollTimeout)
	var lastErr error
	for {
		lastErr = s.runtime.Healthcheck(ctx, inst)
		if lastErr == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("did not pass within %s: %w", s.healthPollTimeout, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.healthPollInterval):
		}
	}
}

// stopBestEffort stops inst's runtime in place (StopRuntime: docker stop,
// not docker rm -f) with a detached, bounded context so a cancelled deploy
// context (shutdown) cannot kill cleanup mid-flight. The deployment state
// (weights, container) deliberately SURVIVES a failed deploy: the next
// Deploy/Start reconciles the stopped container and retries, and the
// destructive full removal (Stop) is reserved for terminal release
// (v1.2 B0-07 fix round 3, N2).
func (s *Supervisor) stopBestEffort(ctx context.Context, spec Spec, inst Instance) {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = s.runtime.StopRuntime(stopCtx, spec, inst)
}

// OrphanSweeper is an optional Runtime capability for runtimes that keep
// state outside the process (DockerRuntime): SweepOrphans removes leftover
// runtime state whose scope id is not in keep and returns the removed ids.
type OrphanSweeper interface {
	SweepOrphans(ctx context.Context, keep []string) ([]string, error)
}

// SweepOrphans delegates to the runtime's OrphanSweeper capability when it
// implements one; runtimes without persistent state return no removals.
func (s *Supervisor) SweepOrphans(ctx context.Context, keep []string) ([]string, error) {
	sweeper, ok := s.runtime.(OrphanSweeper)
	if !ok {
		return nil, nil
	}
	removed, err := sweeper.SweepOrphans(ctx, keep)
	if err != nil {
		return removed, fmt.Errorf("supervisor: sweep orphans: %w", err)
	}
	return removed, nil
}

// Stop tears down a deployed instance.
func (s *Supervisor) Stop(ctx context.Context, instance Instance) error {
	if err := s.runtime.Stop(ctx, instance); err != nil {
		return fmt.Errorf("supervisor: stop runtime: %w", err)
	}
	return nil
}

// StopRuntime stops a deployed instance in place for lease suspension (v1.2
// C-1). Deployment state is kept so StartRuntime can resume it; no deploy
// stage is re-reported (the control plane already has the lease as ready).
func (s *Supervisor) StopRuntime(ctx context.Context, spec Spec, instance Instance) error {
	if err := s.runtime.StopRuntime(ctx, spec, instance); err != nil {
		return fmt.Errorf("supervisor: stop runtime: %w", err)
	}
	return nil
}

// StartRuntime resumes a stopped runtime (v1.2 C-1) and healthchecks it with
// the same bounded poll as Deploy (WithHealthPolling; a single probe when no
// poll budget is configured) before the lease is served again. A healthcheck
// failure stops the runtime in place (deployment state kept for retry). No
// deploy stage is re-reported.
func (s *Supervisor) StartRuntime(ctx context.Context, spec Spec, instance Instance) (Instance, error) {
	inst, err := s.runtime.StartRuntime(ctx, spec, instance)
	if err != nil {
		return Instance{}, fmt.Errorf("supervisor: start runtime: %w", err)
	}
	if inst.LeaseID != spec.ScopeKey() || strings.TrimSpace(inst.Endpoint) == "" {
		s.stopBestEffort(ctx, spec, inst)
		return Instance{}, fmt.Errorf("%w: runtime returned invalid instance", ErrInvalidSpec)
	}
	if err := s.pollHealthcheck(ctx, inst); err != nil {
		s.stopBestEffort(ctx, spec, inst)
		return Instance{}, fmt.Errorf("supervisor: resume healthcheck: %w", err)
	}
	return inst, nil
}
