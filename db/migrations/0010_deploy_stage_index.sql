-- +goose Up
-- +goose StatementBegin
-- Supports idempotent deploy.stage dedup lookups by lease and stage.
CREATE INDEX events_deploy_stage_idx
    ON events (type, (payload->>'lease_id'), (payload->>'stage'));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS events_deploy_stage_idx;
-- +goose StatementEnd
