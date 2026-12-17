-- +goose Up
-- +goose StatementBegin
ALTER TABLE passkeys
    ADD COLUMN credential jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE device_requests
    ADD COLUMN scopes text[] NOT NULL DEFAULT ARRAY['read']::text[];

CREATE TABLE policies (
    id text NOT NULL,
    version int NOT NULL,
    agent_id text NOT NULL REFERENCES agents,
    body jsonb NOT NULL,
    body_hash bytea NOT NULL,
    approved_at timestamptz NOT NULL,
    PRIMARY KEY (id, version)
);

CREATE INDEX policies_agent_id_idx ON policies (agent_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS policies;

ALTER TABLE device_requests
    DROP COLUMN IF EXISTS scopes;

ALTER TABLE passkeys
    DROP COLUMN IF EXISTS credential;
-- +goose StatementEnd
