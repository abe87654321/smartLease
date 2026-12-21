package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/benchmarks"
)

// decimalString renders an exact decimal as the string form the
// sqlc ::text::numeric casts expect (hard rule 1: never a float).
func decimalString(d decimal.Decimal) string { return d.String() }

// textOf is the pgtype.Text -> string projection (declared in lessor.go,
// package-wide).

// GetBenchmarkNode implements benchmarks.Store.
func (s *Store) GetBenchmarkNode(ctx context.Context, nodeID string) (benchmarks.NodeRef, error) {
	row, err := s.q.GetBenchmarkNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return benchmarks.NodeRef{}, benchmarks.ErrNodeNotFound
		}
		return benchmarks.NodeRef{}, err
	}
	return benchmarks.NodeRef{
		ID:        row.ID,
		RegionID:  row.RegionID,
		OwnerID:   textOf(row.OwnerID),
		NodeClass: row.NodeClass,
		Status:    row.Status,
	}, nil
}

// GetWalletRegion implements benchmarks.Store.
func (s *Store) GetWalletRegion(ctx context.Context, walletID string) (string, error) {
	region, err := s.q.GetWalletRegion(ctx, walletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", benchmarks.ErrWalletNotFound
		}
		return "", err
	}
	return region, nil
}

// GetWalletOwner implements benchmarks.Store.
func (s *Store) GetWalletOwner(ctx context.Context, walletID string) (string, error) {
	owner, err := s.q.GetWalletOwner(ctx, walletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", benchmarks.ErrWalletNotFound
		}
		return "", err
	}
	return owner, nil
}

// Submit implements benchmarks.Store atomically: the platform recipes
// registry row (the submission's recipe_id foreign key — upserted FROM THE
// CATALOG, never rewritten), the submission row (status 'submitted'), the
// benchmark.submitted event (scoped to the acting wallet; the payload is
// server-built identifiers only — no free text, hard rule 7) and the audit
// row (principal = the acting agent) in ONE transaction.
func (s *Store) SubmitBenchmark(ctx context.Context, p benchmarks.SubmitParams) (benchmarks.Submission, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return benchmarks.Submission{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	recipe := p.RecipeCatalog
	if err := q.UpsertRecipeFromCatalog(ctx, UpsertRecipeFromCatalogParams{
		ID:            recipe.RecipeID,
		Model:         nullableText(recipe.Model),
		Quant:         nullableText(recipe.Quant),
		Engine:        nullableText(recipe.Engine),
		EngineImage:   recipe.EngineImage,
		EngineVersion: recipe.EngineVersion,
		MemRequiredGb: decimalString(recipe.MemRequiredGB),
	}); err != nil {
		return benchmarks.Submission{}, err
	}
	if err := q.InsertBenchmarkSubmission(ctx, InsertBenchmarkSubmissionParams{
		ID:         p.SubmissionID,
		OwnerID:    nullableText(p.OwnerID),
		NodeID:     nullableText(p.NodeID),
		NodeClass:  p.NodeClass,
		RecipeID:   p.RecipeID,
		Method:     p.Method,
		CtxIn:      int32(p.CtxIn),
		DecodeTokS: nullableText(decimalString(p.DecodeTokS)),
		TtftMs:     nullableText(decimalString(p.TtftMs)),
		CreatedAt:  ts(p.Now),
	}); err != nil {
		return benchmarks.Submission{}, err
	}
	payload, err := json.Marshal(struct {
		SubmissionID string `json:"submission_id"`
		NodeID       string `json:"node_id"`
		NodeClass    string `json:"node_class"`
		RecipeID     string `json:"recipe_id"`
		Method       string `json:"method"`
		CtxIn        int    `json:"ctx_in"`
		Source       string `json:"source"`
	}{
		SubmissionID: p.SubmissionID,
		NodeID:       p.NodeID,
		NodeClass:    p.NodeClass,
		RecipeID:     p.RecipeID,
		Method:       p.Method,
		CtxIn:        p.CtxIn,
		Source:       p.Source,
	})
	if err != nil {
		return benchmarks.Submission{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  p.WalletID,
		AgentID:   nullableText(p.AgentID),
		Type:      "benchmark.submitted",
		Payload:   payload,
		CreatedAt: ts(p.Now),
	}); err != nil {
		return benchmarks.Submission{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(p.AgentID),
		UserID:       nullableText(p.OwnerID),
		Action:       "benchmark.submitted",
		ParamsDigest: nil,
		Result:       nullableText("submitted"),
		CreatedAt:    ts(p.Now),
	}); err != nil {
		return benchmarks.Submission{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return benchmarks.Submission{}, err
	}
	return benchmarks.Submission{
		ID:         p.SubmissionID,
		OwnerID:    p.OwnerID,
		NodeID:     p.NodeID,
		NodeClass:  p.NodeClass,
		RecipeID:   p.RecipeID,
		Method:     p.Method,
		CtxIn:      p.CtxIn,
		DecodeTokS: p.DecodeTokS,
		TtftMs:     p.TtftMs,
		Status:     benchmarks.StatusSubmitted,
		CreatedAt:  p.Now,
		UpdatedAt:  p.Now,
	}, nil
}

// MarkValidated implements benchmarks.Store (guarded one-way transition;
// zero rows = the submission already moved on).
func (s *Store) MarkValidated(ctx context.Context, submissionID string, at time.Time) error {
	rows, err := s.q.MarkBenchmarkSubmissionValidated(ctx, MarkBenchmarkSubmissionValidatedParams{
		ID: submissionID, UpdatedAt: ts(at),
	})
	if err != nil {
		return err
	}
	if rows != 1 {
		return benchmarks.ErrSubmissionNotPending
	}
	return nil
}

// Record implements benchmarks.Store atomically: the immutable benchmark
// record (append-only — no UPDATE/DELETE for the table exists), the
// guarded -> recorded transition and the benchmark.recorded event + audit
// row in ONE transaction.
func (s *Store) RecordBenchmark(ctx context.Context, p benchmarks.RecordParams) (benchmarks.Record, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return benchmarks.Record{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	if err := q.InsertBenchmarkRecord(ctx, InsertBenchmarkRecordParams{
		ID:            p.Record.ID,
		NodeClass:     p.Record.NodeClass,
		RecipeID:      p.Record.RecipeID,
		EngineImage:   p.Record.EngineImage,
		EngineVersion: p.Record.EngineVersion,
		Method:        p.Record.Method,
		CtxIn:         int32(p.Record.CtxIn),
		DecodeTokS:    decimalString(p.Record.DecodeTokS),
		TtftMs:        decimalString(p.Record.TtftMs),
		MeasuredAt:    ts(p.Record.MeasuredAt),
		NodeID:        nullableText(p.Record.NodeID),
		Source:        p.Record.Source,
	}); err != nil {
		return benchmarks.Record{}, err
	}
	rows, err := q.MarkBenchmarkSubmissionRecorded(ctx, MarkBenchmarkSubmissionRecordedParams{
		ID: p.SubmissionID, UpdatedAt: ts(p.Now),
	})
	if err != nil {
		return benchmarks.Record{}, err
	}
	if rows != 1 {
		return benchmarks.Record{}, benchmarks.ErrSubmissionNotPending
	}
	payload, err := json.Marshal(struct {
		SubmissionID string    `json:"submission_id"`
		BenchmarkID  string    `json:"benchmark_id"`
		NodeID       string    `json:"node_id"`
		Source       string    `json:"source"`
		NodeClass    string    `json:"node_class"`
		RecipeID     string    `json:"recipe_id"`
		CtxIn        int       `json:"ctx_in"`
		DecodeTokS   string    `json:"decode_tok_s"`
		TtftMs       string    `json:"ttft_ms"`
		MeasuredAt   time.Time `json:"measured_at"`
	}{
		SubmissionID: p.SubmissionID,
		BenchmarkID:  p.Record.ID,
		NodeID:       p.Record.NodeID,
		Source:       p.Record.Source,
		NodeClass:    p.Record.NodeClass,
		RecipeID:     p.Record.RecipeID,
		CtxIn:        p.Record.CtxIn,
		DecodeTokS:   p.Record.DecodeTokS.String(),
		TtftMs:       p.Record.TtftMs.String(),
		MeasuredAt:   p.Record.MeasuredAt.UTC(),
	})
	if err != nil {
		return benchmarks.Record{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  p.WalletID,
		AgentID:   nullableText(p.AgentID),
		Type:      "benchmark.recorded",
		Payload:   payload,
		CreatedAt: ts(p.Now),
	}); err != nil {
		return benchmarks.Record{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(p.AgentID),
		UserID:       nullableText(p.OwnerID),
		Action:       "benchmark.recorded",
		ParamsDigest: nil,
		Result:       nullableText("recorded"),
		CreatedAt:    ts(p.Now),
	}); err != nil {
		return benchmarks.Record{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return benchmarks.Record{}, err
	}
	return p.Record, nil
}

// MarkRejected implements benchmarks.Store (guarded one-way transition with
// the allow-listed reason — free text never reaches the column).
func (s *Store) MarkRejected(ctx context.Context, submissionID string, reason benchmarks.RejectReason, at time.Time) error {
	reason = benchmarks.NormaliseRejectReason(reason)
	rows, err := s.q.MarkBenchmarkSubmissionRejected(ctx, MarkBenchmarkSubmissionRejectedParams{
		ID: submissionID, UpdatedAt: ts(at), RejectReason: nullableText(string(reason)),
	})
	if err != nil {
		return err
	}
	if rows != 1 {
		return benchmarks.ErrSubmissionNotPending
	}
	return nil
}

// ListRecords implements benchmarks.Store (the catalog listing and the
// router's ranking input share this read).
func (s *Store) ListBenchmarkRecords(ctx context.Context) ([]benchmarks.Record, error) {
	rows, err := s.q.ListBenchmarkRecords(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]benchmarks.Record, 0, len(rows))
	for _, row := range rows {
		decode, err := decimal.NewFromString(row.DecodeTokS)
		if err != nil {
			return nil, fmt.Errorf("decode benchmark %s decode_tok_s: %w", row.ID, err)
		}
		ttft, err := decimal.NewFromString(row.TtftMs)
		if err != nil {
			return nil, fmt.Errorf("decode benchmark %s ttft_ms: %w", row.ID, err)
		}
		out = append(out, benchmarks.Record{
			ID:            row.ID,
			NodeClass:     row.NodeClass,
			RecipeID:      row.RecipeID,
			EngineImage:   row.EngineImage,
			EngineVersion: row.EngineVersion,
			Method:        row.Method,
			CtxIn:         int(row.CtxIn),
			DecodeTokS:    decode,
			TtftMs:        ttft,
			MeasuredAt:    timeFrom(row.MeasuredAt),
			NodeID:        textOf(row.NodeID),
			Source:        row.Source,
		})
	}
	return out, nil
}
