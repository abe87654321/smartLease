-- +goose Up
-- +goose StatementBegin
ALTER TABLE leases
    ADD COLUMN confirmation_id text REFERENCES confirmations(id),
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX leases_confirmation_id_idx ON leases (confirmation_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS leases_confirmation_id_idx;
ALTER TABLE leases
    DROP COLUMN IF EXISTS created_at,
    DROP COLUMN IF EXISTS confirmation_id;
-- +goose StatementEnd
