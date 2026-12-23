package billing_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/pricing"
)

// TestInt_UsageIngestDeadLettersPoisonBatch pins dead-letter handling: a
// permanently invalid usage batch increments ingest_attempts on each tick,
// is dead-lettered after the configured attempts (reason recorded, excluded
// from pending scans, no money/charge/ledger writes), reports a dead-letter
// error once, and no longer blocks or errors later ticks while a valid batch
// still ingests. Transient errors are covered by the classification unit test.
func TestInt_UsageIngestDeadLettersPoisonBatch(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("dl_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "1000.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	contractID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	nodeID := "nd_deadletter_" + suffix
	poisonID := "ub_poison_" + suffix
	validID := "ub_valid_" + suffix
	// Poison: tokens_cache > tokens_in (permanent ErrInvalidInput).
	insertFlowUsageBatch(t, ctx, pool, nodeID, poisonID, contractID, "", 10, 10, 99, now)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{
		Now: func() time.Time { return now }, PlatformSigner: platform,
		UsageDeadLetterMaxAttempts: 3,
	})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}

	assertBatchState := func(wantAttempts int, wantDeadLettered bool, wantReason string) {
		t.Helper()
		var attempts int
		var deadLettered bool
		var reason *string
		var ingested bool
		if err := pool.QueryRow(ctx, `SELECT ingest_attempts, dead_lettered_at IS NOT NULL, dead_letter_reason, ingested_at IS NOT NULL
			FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, poisonID).
			Scan(&attempts, &deadLettered, &reason, &ingested); err != nil {
			t.Fatalf("query poison batch: %v", err)
		}
		if attempts != wantAttempts || deadLettered != wantDeadLettered || ingested {
			t.Fatalf("poison batch attempts=%d deadLettered=%v ingested=%v, want %d/%v/false",
				attempts, deadLettered, ingested, wantAttempts, wantDeadLettered)
		}
		if wantReason == "" {
			if reason != nil {
				t.Fatalf("dead_letter_reason = %q before dead-letter, want NULL", *reason)
			}
		} else if reason == nil || *reason != wantReason {
			t.Fatalf("dead_letter_reason = %v, want %q", reason, wantReason)
		}
	}

	// Attempts 1 and 2: still pending, error returned, no dead-letter.
	for i := 1; i <= 2; i++ {
		_, err := svc.RunUsageIngest(ctx)
		if err == nil {
			t.Fatalf("attempt %d: RunUsageIngest succeeded for poison batch", i)
		}
		assertBatchState(i, false, "")
	}
	// Attempt 3: dead-lettered; error reports the dead-letter event.
	_, err = svc.RunUsageIngest(ctx)
	if err == nil || !strings.Contains(err.Error(), "dead-lettered") {
		t.Fatalf("attempt 3 err = %v, want dead-lettered error", err)
	}
	assertBatchState(3, true, "INVALID_BATCH")
	// No money/charge/ledger writes for the poison batch.
	var charges, ledgerWrites int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE contract_id = $1`, contractID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("poison charges = %d err=%v, want 0", charges, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.usage'`, contractID).Scan(&ledgerWrites); err != nil || ledgerWrites != 0 {
		t.Fatalf("poison ledger writes = %d err=%v, want 0", ledgerWrites, err)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")

	// Next tick no longer sees the dead-lettered batch; a valid batch still
	// ingests normally with no dead-letter error.
	insertFlowUsageBatch(t, ctx, pool, nodeID, validID, contractID, "", 10_000_000, 1_000_000, 2_000_000, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest after dead-letter: %v", err)
	}
	if len(results) != 1 || results[0].BatchID != validID || results[0].Charged.ValueString() != "25.00" {
		t.Fatalf("valid batch result = %+v, want batch %s charged 25.00", results, validID)
	}
	assertBatchState(3, true, "INVALID_BATCH")
	var validIngested bool
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, validID).Scan(&validIngested); err != nil || !validIngested {
		t.Fatalf("valid batch ingested = %v err=%v, want true", validIngested, err)
	}
}
