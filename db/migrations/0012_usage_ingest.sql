-- +goose Up
-- +goose StatementBegin
ALTER TABLE usage_batches
    ADD COLUMN ingested_at timestamptz,
    ADD COLUMN charge_id text,
    ADD COLUMN absorbed_amount numeric(20,6) NOT NULL DEFAULT 0,
    ADD CONSTRAINT usage_batches_absorbed_amount_check CHECK (absorbed_amount >= 0);

CREATE INDEX usage_batches_pending_idx
    ON usage_batches (window_start, node_id, batch_id)
    WHERE ingested_at IS NULL;

ALTER TABLE leases
    ADD COLUMN usage_throttled boolean NOT NULL DEFAULT false;

-- Usage batches can share the same request window start timestamp; keep the
-- unique-window idempotency constraint for hourly rental charges only.
ALTER TABLE charges DROP CONSTRAINT IF EXISTS charges_lease_id_kind_window_start_key;
CREATE UNIQUE INDEX charges_rental_hour_window_uniq
    ON charges (lease_id, window_start)
    WHERE kind = 'rental_hour';

-- DB-level backstop for cap.warning / cap.reached event deduplication per
-- scope/period (in addition to the worker advisory lock + HasCapEvent check).
CREATE UNIQUE INDEX events_cap_scope_idx
    ON events (type, (payload->>'scope_key'))
    WHERE type IN ('cap.warning', 'cap.reached')
      AND payload->>'scope_key' IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS events_cap_scope_idx;
DROP INDEX IF EXISTS charges_rental_hour_window_uniq;
-- Re-add the old table-wide unique constraint only when no two usage charges
-- share (lease_id, window_start); the pre-0012 schema could not represent such
-- rows, so restoring it unconditionally would make down fail on real data.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM charges
        GROUP BY lease_id, kind, window_start
        HAVING COUNT(*) > 1
    ) THEN
        ALTER TABLE charges
            ADD CONSTRAINT charges_lease_id_kind_window_start_key
            UNIQUE (lease_id, kind, window_start);
    END IF;
END $$;
ALTER TABLE leases DROP COLUMN IF EXISTS usage_throttled;
DROP INDEX IF EXISTS usage_batches_pending_idx;
ALTER TABLE usage_batches
    DROP CONSTRAINT IF EXISTS usage_batches_absorbed_amount_check,
    DROP COLUMN IF EXISTS absorbed_amount,
    DROP COLUMN IF EXISTS charge_id,
    DROP COLUMN IF EXISTS ingested_at;
-- +goose StatementEnd
