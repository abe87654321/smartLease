-- +goose Up
-- +goose StatementBegin
ALTER TABLE refresh_tokens
    ADD COLUMN scopes text[] NOT NULL DEFAULT ARRAY['read']::text[];

CREATE TABLE events (
    id bigserial PRIMARY KEY,
    wallet_id text NOT NULL,
    agent_id text,
    type text NOT NULL,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX events_wallet_id_id_idx ON events (wallet_id, id);
CREATE INDEX events_agent_id_idx ON events (agent_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS events;

ALTER TABLE refresh_tokens
    DROP COLUMN IF EXISTS scopes;
-- +goose StatementEnd
