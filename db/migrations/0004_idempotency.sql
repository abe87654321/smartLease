-- +goose Up
-- +goose StatementBegin
CREATE TABLE idempotency (
    agent_id text NOT NULL,
    key text NOT NULL,
    request_hash bytea NOT NULL,
    response_status int,
    response_body jsonb,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (agent_id, key)
);
CREATE INDEX idempotency_created_at_idx ON idempotency (created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS idempotency;
-- +goose StatementEnd
