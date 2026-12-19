-- +goose Up
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION notify_events_new() RETURNS trigger AS $$
BEGIN
    PERFORM pg_notify('events_new', NEW.id::text);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER events_notify_new
AFTER INSERT ON events
FOR EACH ROW EXECUTE FUNCTION notify_events_new();

CREATE INDEX events_created_at_idx ON events (created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS events_notify_new ON events;
DROP FUNCTION IF EXISTS notify_events_new();
DROP INDEX IF EXISTS events_created_at_idx;
-- +goose StatementEnd
