-- +goose Up
-- +goose StatementBegin
-- A board is one region + recipe + request type.
CREATE TABLE board_snapshots (
  id               bigserial PRIMARY KEY,
  region_id        text NOT NULL REFERENCES regions,
  recipe_id        text NOT NULL,
  model            text NOT NULL,
  request_type     text NOT NULL CHECK (request_type IN ('chat','coding','long_doc')),
  computed_at      timestamptz NOT NULL,
  window_start     timestamptz NOT NULL,
  settings_version text NOT NULL,
  seed             bigint NOT NULL,
  leader_offer_id  text,
  body             jsonb NOT NULL              -- perf.Board as JSON
);
CREATE INDEX board_snapshots_latest_idx
  ON board_snapshots (region_id, recipe_id, request_type, id DESC);
CREATE INDEX board_snapshots_age_idx ON board_snapshots (computed_at);
CREATE TRIGGER board_snapshots_no_update BEFORE UPDATE ON board_snapshots
FOR EACH ROW EXECUTE FUNCTION reject_change();

-- What the 15-minute hold remembers (one row per board, overwritten).
CREATE TABLE board_state (
  region_id         text NOT NULL REFERENCES regions,
  recipe_id         text NOT NULL,
  request_type      text NOT NULL,
  leader_offer_id   text,
  challenger_offer_id text,
  challenger_since  timestamptz,
  updated_at        timestamptz NOT NULL,
  PRIMARY KEY (region_id, recipe_id, request_type)
);

-- Audit trail 1: every change on a board, with its reason.
CREATE TABLE board_changes (
  id               bigserial PRIMARY KEY,
  region_id        text NOT NULL REFERENCES regions,
  recipe_id        text NOT NULL,
  model            text NOT NULL,
  request_type     text NOT NULL,
  kind             text NOT NULL CHECK (kind IN (
                     'leader_changed','rank_changed','status_changed',
                     'offer_added','offer_removed','offer_gated','offer_ungated',
                     'settings_changed')),
  offer_id         text,
  from_value       text,
  to_value         text,
  reason_code      text NOT NULL,
  reason_text      text NOT NULL,
  reason_params    jsonb NOT NULL,
  snapshot_before  bigint REFERENCES board_snapshots,
  snapshot_after   bigint NOT NULL REFERENCES board_snapshots,
  created_at       timestamptz NOT NULL
);
CREATE INDEX board_changes_board_idx
  ON board_changes (region_id, recipe_id, request_type, id);
CREATE INDEX board_changes_snapshot_before_idx ON board_changes (snapshot_before);
CREATE INDEX board_changes_snapshot_after_idx ON board_changes (snapshot_after);
CREATE TRIGGER board_changes_no_change BEFORE UPDATE OR DELETE ON board_changes
FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER board_changes_no_truncate BEFORE TRUNCATE ON board_changes
FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
REVOKE UPDATE, DELETE, TRUNCATE ON board_changes FROM lease_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS board_changes;
DROP TABLE IF EXISTS board_state;
DROP TABLE IF EXISTS board_snapshots;
-- +goose StatementEnd
