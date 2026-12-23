// Command prober is the provider-performance prober (B5-06). It behaves like
// an ordinary signed-up customer: it opens sessions through the public API
// with three probe identities, sends the standard test requests directly to
// each active pool deployment, and writes perf_samples rows directly to the
// database. One prober runs per region.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/prober"
	"github.com/ql/compute-lease/internal/redact"
)

func main() {
	logger := redact.NewLogger(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if err := run(logger); err != nil {
		logger.Error("prober exited", "error", err)
		os.Exit(1)
	}
}

type dbWriter struct {
	pool *pgxpool.Pool
}

func (w dbWriter) InsertPerfSample(ctx context.Context, s prober.Sample) error {
	_, err := db.New(w.pool).InsertPerfSample(ctx, db.InsertPerfSampleParams{
		RoundAt:      ts(s.RoundAt),
		RequestType:  s.RequestType,
		DeploymentID: s.DeploymentID,
		NodeID:       s.NodeID,
		OfferID:      s.OfferID,
		RegionID:     s.RegionID,
		RecipeID:     s.RecipeID,
		Model:        s.Model,
		Outcome:      s.Outcome,
		StartedAt:    ts(s.StartedAt),
		FirstTokenMs: int4FromInt64(s.FirstTokenMS),
		TotalMs:      int4FromInt64(s.TotalMS),
		TokensIn:     int4FromInt(s.TokensIn),
		TokensOut:    int4FromInt(s.TokensOut),
		OutputChars:  int4FromInt(s.OutputChars),
		HttpStatus:   int4FromInt(s.HTTPStatus),
		Prober:       s.Prober,
	})
	return err
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func (w dbWriter) InsertModelCheck(ctx context.Context, rec prober.ModelCheckRecord) error {
	scores, err := json.Marshal(rec.Scores)
	if err != nil {
		return err
	}
	return db.New(w.pool).InsertModelCheck(ctx, db.InsertModelCheckParams{
		DeploymentID: rec.DeploymentID,
		OfferID:      rec.OfferID,
		RecipeID:     rec.RecipeID,
		TestVersion:  rec.TestVersion,
		Result:       rec.Result,
		Scores:       string(scores),
		CheckedAt:    ts(rec.CheckedAt),
	})
}

func clampInt32(v int64) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < math.MinInt32 {
		return math.MinInt32
	}
	return int32(v)
}

func int4FromInt64(p *int64) pgtype.Int4 {
	if p == nil {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: clampInt32(*p), Valid: true}
}

func int4FromInt(p *int) pgtype.Int4 {
	if p == nil {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: clampInt32(int64(*p)), Valid: true}
}

// targetRecipes returns the recipes every probe identity has a pool key for.
// A deployment whose recipe no identity can open a session for is not a probe
// target: including it would permanently show as draining/platform_error on
// the board (B5-06 security review LOW 3).
func targetRecipes(identities []prober.Identity) map[string]bool {
	allowed := map[string]bool{}
	if len(identities) == 0 {
		return allowed
	}
	for recipe := range identities[0].PoolKeys {
		recipe = strings.TrimSpace(recipe)
		if recipe == "" {
			continue
		}
		all := true
		for _, id := range identities[1:] {
			if strings.TrimSpace(id.PoolKeys[recipe]) == "" {
				all = false
				break
			}
		}
		if all {
			allowed[recipe] = true
		}
	}
	return allowed
}

func selectTargets(rows []db.ListOfferDeploymentsRow, regionID string, allowedRecipes map[string]bool) []prober.Target {
	out := make([]prober.Target, 0, len(rows))
	for _, row := range rows {
		if row.RegionID != regionID || !allowedRecipes[row.RecipeID] {
			continue
		}
		owner := ""
		if row.OwnerID.Valid {
			owner = row.OwnerID.String
		}
		out = append(out, prober.Target{
			DeploymentID: row.DeploymentID,
			NodeID:       row.NodeID,
			OfferID:      perf.OfferID(row.RegionID, row.RecipeID, owner),
			RegionID:     row.RegionID,
			RecipeID:     row.RecipeID,
			Model:        row.Model,
			OwnerID:      owner,
		})
	}
	return out
}

func listTargets(ctx context.Context, pool *pgxpool.Pool, regionID string, now time.Time, allowedRecipes map[string]bool) ([]prober.Target, error) {
	rows, err := db.New(pool).ListOfferDeployments(ctx, ts(now))
	if err != nil {
		return nil, err
	}
	return selectTargets(rows, regionID, allowedRecipes), nil
}

func run(logger *slog.Logger) error {
	cfgPath := strings.TrimSpace(os.Getenv("PERF_PROBER_CONFIG"))
	if cfgPath == "" {
		return errors.New("PERF_PROBER_CONFIG is required")
	}
	cfg, err := prober.LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return errors.New("DATABASE_URL is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse database config: %w", err)
	}
	poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}
	runner, err := prober.NewRoundRunner(cfg, dbWriter{pool: pool}, logger)
	if err != nil {
		return err
	}
	mcRunner := prober.NewModelCheckRunner(cfg, runner.Sessions, prober.NewModelCheckClient(nil, time.Now), logger)
	return schedule(ctx, runner, pool, cfg.Region, logger, mcRunner, len(cfg.ModelCheckReferences) > 0)
}

func runModelCheckJob(ctx context.Context, pool *pgxpool.Pool, mc *prober.ModelCheckRunner, region string, logger *slog.Logger, now time.Time) {
	targets, err := listTargets(ctx, pool, region, now, targetRecipes(mc.Config.Identities))
	if err != nil {
		if ctx.Err() == nil {
			logger.Error("prober: list deployments for model check failed", "error", err)
		}
		return
	}
	if len(targets) == 0 {
		return
	}
	if err := mc.RunCycle(ctx, targets, dbWriter{pool: pool}, now); err != nil && ctx.Err() == nil {
		logger.Error("prober: model check failed", "error", err)
	}
}

func schedule(ctx context.Context, runner *prober.RoundRunner, pool *pgxpool.Pool, region string, logger *slog.Logger, mc *prober.ModelCheckRunner, modelCheckEnabled bool) error {
	recipes := targetRecipes(runner.Config.Identities)
	types := prober.RequestTypes()
	next := make(map[string]time.Time, len(types))
	for _, rt := range types {
		spec, _ := perf.RequestType(rt)
		next[rt] = prober.NextRoundTime(time.Now(), spec.Interval)
	}
	var plan prober.ModelCheckPlan
	var nextModelCheck time.Time
	if modelCheckEnabled {
		var err error
		plan, err = prober.NewModelCheckPlan(rand.Reader)
		if err != nil {
			return err
		}
		nextModelCheck = plan.NextAfter(time.Now())
	}
	logger.Info("prober started", "region", region, "request_types", len(types), "model_check_enabled", modelCheckEnabled)
	for {
		// Pick the earliest due boundary (probe rounds or the model check).
		var earliest time.Time
		for _, rt := range types {
			if earliest.IsZero() || next[rt].Before(earliest) {
				earliest = next[rt]
			}
		}
		if modelCheckEnabled && (earliest.IsZero() || nextModelCheck.Before(earliest)) {
			earliest = nextModelCheck
		}
		wait := time.Until(earliest)
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		now := time.Now()
		if modelCheckEnabled && !now.Before(nextModelCheck) {
			runModelCheckJob(ctx, pool, mc, region, logger, now)
			nextModelCheck = plan.NextAfter(now)
		}
		for _, rt := range types {
			if next[rt].After(now) {
				continue
			}
			roundAt := next[rt]
			targets, err := listTargets(ctx, pool, region, roundAt, recipes)
			if err != nil && ctx.Err() == nil {
				logger.Error("prober: list deployments failed", "request_type", rt, "error", err)
			} else if err == nil && len(targets) > 0 {
				if _, rerr := runner.RunRound(ctx, roundAt, rt, targets); rerr != nil {
					if errors.Is(rerr, prober.ErrRoundRunning) {
						logger.Info("prober: skipped round; previous round still running", "request_type", rt)
					} else if ctx.Err() == nil {
						logger.Error("prober: round failed", "request_type", rt, "error", rerr)
					}
				}
			}
			spec, _ := perf.RequestType(rt)
			next[rt] = prober.NextRoundTime(time.Now(), spec.Interval)
		}
	}
}
