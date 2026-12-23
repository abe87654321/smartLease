-- +goose Up
-- +goose StatementBegin
-- Usage ingest dead-letter handling: a permanently poison usage batch (bad
-- batch data, missing/tampered contract, wrong region) is retried a bounded
-- number of times and then dead-lettered so it no longer blocks or repeats
-- errors every tick. Transient DB/context errors never increment attempts.
ALTER TABLE usage_batches
    ADD COLUMN ingest_attempts int NOT NULL DEFAULT 0,
    ADD COLUMN dead_lettered_at timestamptz,
    ADD COLUMN dead_letter_reason text,
    ADD CONSTRAINT usage_batches_ingest_attempts_check CHECK (ingest_attempts >= 0),
    ADD CONSTRAINT usage_batches_dead_letter_check CHECK (
        (dead_lettered_at IS NULL AND dead_letter_reason IS NULL)
        OR (dead_lettered_at IS NOT NULL AND dead_letter_reason IS NOT NULL)
    );

DROP INDEX IF EXISTS usage_batches_pending_idx;
CREATE INDEX usage_batches_pending_idx
    ON usage_batches (window_start, node_id, batch_id)
    WHERE ingested_at IS NULL AND dead_lettered_at IS NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS usage_batches_pending_idx;
CREATE INDEX usage_batches_pending_idx
    ON usage_batches (window_start, node_id, batch_id)
    WHERE ingested_at IS NULL;
ALTER TABLE usage_batches
    DROP CONSTRAINT IF EXISTS usage_batches_dead_letter_check,
    DROP CONSTRAINT IF EXISTS usage_batches_ingest_attempts_check,
    DROP COLUMN IF EXISTS dead_letter_reason,
    DROP COLUMN IF EXISTS dead_lettered_at,
    DROP COLUMN IF EXISTS ingest_attempts;
-- +goose StatementEnd
