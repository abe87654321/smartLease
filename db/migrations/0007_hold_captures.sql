-- +goose Up
-- +goose StatementBegin
ALTER TABLE holds
    ADD COLUMN captured numeric(20,6) NOT NULL DEFAULT 0,
    ADD CONSTRAINT holds_captured_bounds CHECK (captured >= 0 AND captured <= amount);
-- Settlement assumes at most one open hold per lease; enforce it in the schema.
CREATE UNIQUE INDEX holds_one_open_per_lease_idx ON holds (lease_id) WHERE status = 'open';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS holds_one_open_per_lease_idx;
ALTER TABLE holds
    DROP CONSTRAINT IF EXISTS holds_captured_bounds,
    DROP COLUMN IF EXISTS captured;
-- +goose StatementEnd
