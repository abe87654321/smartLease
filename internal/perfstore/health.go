// Package perfstore is the database and tick orchestration side of the
// provider-performance jobs (docs/PERFORMANCE-BILLBOARD-BUILD.md). The pure
// ranking/statistics logic lives in internal/perf.
package perfstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/sla"
)

// MaxHealthChecksConcurrent is the per-tick cap of simultaneous health probes
// (§B5-05 step 2).
const MaxHealthChecksConcurrent = 16

// HealthDeployment is one active pool deployment with its current health row
// (zero Health when no row exists yet) and the latest chat failure signals.
type HealthDeployment struct {
	DeploymentID      string
	NodeID            string
	RegionID          string
	RecipeID          string
	Model             string
	Health            perf.Health
	LastChatFailed    bool
	LastTwoChatFailed bool
}

// HealthStore is the database seam of the perf.health job. The production
// implementation is Store over PostgreSQL.
type HealthStore interface {
	ListHealthDeployments(ctx context.Context) ([]HealthDeployment, error)
	SaveDeploymentHealth(ctx context.Context, deploymentID string, h perf.Health) error
}

// HealthTickResult reports one perf.health tick.
type HealthTickResult struct {
	Checked          int
	Written          int
	Up               int
	Down             int
	SkippedAllFailed bool
}

// RunHealthTick probes every active pool deployment's /health endpoint (via
// sla.Prober, any answer below 500 is good), applies perf.NextHealth and
// saves the new health rows. If every deployment of at least three failed in
// this tick, nothing is written and a warning is logged: the fault is
// probably the platform's, not every provider's.
func RunHealthTick(ctx context.Context, store HealthStore, prober sla.Prober, endpointDomain string, now time.Time, logger *slog.Logger) (HealthTickResult, error) {
	if store == nil {
		return HealthTickResult{}, errors.New("perfstore: health store is required")
	}
	if prober == nil {
		prober = &sla.HTTPProber{Timeout: 5 * time.Second}
	}
	if logger == nil {
		logger = slog.Default()
	}
	deps, err := store.ListHealthDeployments(ctx)
	if err != nil {
		return HealthTickResult{}, fmt.Errorf("list perf health deployments: %w", err)
	}
	if len(deps) == 0 {
		return HealthTickResult{}, nil
	}
	outcomes := make([]sla.ProbeOutcome, len(deps))
	sem := make(chan struct{}, MaxHealthChecksConcurrent)
	var wg sync.WaitGroup
	for i := range deps {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			url, err := endpointkeys.EndpointURL(deps[i].DeploymentID, deps[i].RegionID, endpointDomain)
			if err != nil {
				outcomes[i] = sla.ProbeOutcome{Up: false}
				return
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			outcomes[i] = prober.Probe(ctx, sla.ProbeTarget{
				LeaseID: deps[i].DeploymentID, RegionID: deps[i].RegionID, URL: url,
			})
		}(i)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return HealthTickResult{}, err
	}
	failed := 0
	for i := range outcomes {
		if !outcomes[i].Up {
			failed++
		}
	}
	if len(deps) >= 3 && failed == len(deps) {
		logger.Warn("perf.health: all deployments failed health checks; skipping writes",
			"deployments", len(deps))
		return HealthTickResult{Checked: len(deps), SkippedAllFailed: true}, nil
	}
	res := HealthTickResult{Checked: len(deps)}
	var errs []error
	for i := range deps {
		next := perf.NextHealth(deps[i].Health, outcomes[i].Up, deps[i].LastChatFailed, deps[i].LastTwoChatFailed, now)
		if next.Up {
			res.Up++
		} else {
			res.Down++
		}
		if err := store.SaveDeploymentHealth(ctx, deps[i].DeploymentID, next); err != nil {
			errs = append(errs, fmt.Errorf("save health for %s: %w", deps[i].DeploymentID, err))
			continue
		}
		res.Written++
	}
	return res, errors.Join(errs...)
}
