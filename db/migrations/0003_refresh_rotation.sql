-- +goose Up
-- +goose StatementBegin
ALTER TABLE refresh_tokens
    ADD COLUMN scopes text[] NOT NULL DEFAULT ARRAY['read']::text[];

-- Preserve scopes for tokens issued before this migration by copying the most
-- recent access token's scopes for the same agent.
UPDATE refresh_tokens rt
SET scopes = latest.scopes
FROM (
    SELECT DISTINCT ON (agent_id) agent_id, scopes
    FROM access_tokens
    ORDER BY agent_id, expires_at DESC, token_hash DESC
) latest
WHERE latest.agent_id = rt.agent_id;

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
