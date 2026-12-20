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

// Spec describes the workload a node should deploy for one lease.
type Spec struct {
	LeaseID      string
	ContractID   string
	ContractHash string
	NodeID       string
	Region       string
	RecipeID     string
	Model        string
	Quant        string
	Engine       string
	CtxIn        int
	CtxOut       int
}

// Validate checks the deployment spec.
func (s Spec) Validate() error {
	required := []struct {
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
	}
	for _, field := range required {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("%w: %s is required", ErrInvalidSpec, field.name)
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
	// pull; StartRuntime brings a stopped runtime back up and healthchecks it
	// before the lease is served again. Both reject a spec whose lease does
	// not match the instance and are idempotent on the matching state.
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

func (s *Supervisor) report(ctx context.Context, leaseID string, stage Stage) error {
	if err := s.reporter.ReportStage(ctx, leaseID, stage); err != nil {
		return fmt.Errorf("supervisor: report %s stage: %w", stage, err)
	}
	return nil
}

// Deploy pulls, starts and healthchecks the workload, reporting
// scheduling -> pulling -> healthcheck -> ready. If a stage fails, any
// already-started instance is stopped and ready is not reported.
func (s *Supervisor) Deploy(ctx context.Context, spec Spec) (Instance, error) {
	if err := spec.Validate(); err != nil {
		return Instance{}, err
	}
	if err := s.report(ctx, spec.LeaseID, StageScheduling); err != nil {
		return Instance{}, err
	}
	if err := s.report(ctx, spec.LeaseID, StagePulling); err != nil {
		return Instance{}, err
	}
	if err := s.runtime.Pull(ctx, spec); err != nil {
		return Instance{}, fmt.Errorf("supervisor: pull weights: %w", err)
	}
	inst, err := s.runtime.Start(ctx, spec)
	if err != nil {
		return Instance{}, fmt.Errorf("supervisor: start runtime: %w", err)
	}
	if inst.LeaseID != spec.LeaseID || strings.TrimSpace(inst.Endpoint) == "" {
		s.stopBestEffort(ctx, inst)
		return Instance{}, fmt.Errorf("%w: runtime returned invalid instance", ErrInvalidSpec)
	}
	if err := s.report(ctx, spec.LeaseID, StageHealthcheck); err != nil {
		s.stopBestEffort(ctx, inst)
		return Instance{}, err
	}
	if err := s.runtime.Healthcheck(ctx, inst); err != nil {
		s.stopBestEffort(ctx, inst)
		return Instance{}, fmt.Errorf("supervisor: healthcheck: %w", err)
	}
	if err := s.report(ctx, spec.LeaseID, StageReady); err != nil {
		s.stopBestEffort(ctx, inst)
		return Instance{}, err
	}
	return inst, nil
}

// stopBestEffort tears down inst with a detached, bounded context so a
// cancelled deploy context (shutdown) cannot kill cleanup mid-flight.
func (s *Supervisor) stopBestEffort(ctx context.Context, inst Instance) {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = s.runtime.Stop(stopCtx, inst)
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

// StartRuntime resumes a stopped runtime (v1.2 C-1) and healthchecks it
// before the lease is served again. No deploy stage is re-reported.
func (s *Supervisor) StartRuntime(ctx context.Context, spec Spec, instance Instance) (Instance, error) {
	inst, err := s.runtime.StartRuntime(ctx, spec, instance)
	if err != nil {
		return Instance{}, fmt.Errorf("supervisor: start runtime: %w", err)
	}
	return inst, nil
}
