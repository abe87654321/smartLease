-- +goose Up
-- +goose StatementBegin
-- B5-11 (docs/PERFORMANCE-BILLBOARD-BUILD.md §8): the saved choice for one
-- token contract. No row = today's behaviour.
CREATE TABLE route_preferences (
  contract_id  text PRIMARY KEY REFERENCES contracts,
  mode         text NOT NULL CHECK (mode IN ('auto','pinned')),
  offer_id     text,
  fallback     text NOT NULL DEFAULT 'next_best' CHECK (fallback IN ('next_best','stop')),
  request_type text NOT NULL DEFAULT 'chat' CHECK (request_type IN ('chat','coding','long_doc')),
  owner_locked boolean NOT NULL DEFAULT false,
  version      int NOT NULL DEFAULT 1 CHECK (version >= 1),
  set_by_kind  text NOT NULL CHECK (set_by_kind IN ('user','agent')),
  set_by_id    text NOT NULL,
  updated_at   timestamptz NOT NULL,
  CHECK ((mode = 'pinned') = (offer_id IS NOT NULL))
);

ALTER TABLE token_sessions ADD COLUMN offer_id text;
ALTER TABLE token_sessions ADD COLUMN board_snapshot_id bigint REFERENCES board_snapshots;
CREATE INDEX token_sessions_board_snapshot_idx ON token_sessions (board_snapshot_id)
  WHERE board_snapshot_id IS NOT NULL;
ALTER TABLE token_sessions DROP CONSTRAINT token_sessions_strategy_check;
ALTER TABLE token_sessions ADD CONSTRAINT token_sessions_strategy_check
  CHECK (strategy IN ('cheapest','best_value','strongest','fastest','pinned'));

-- Audit trail 2: every change of provider or of the saved choice for one
-- contract: who, when, from, to, why, and the numbers seen at that moment.
CREATE TABLE route_changes (
  id               bigserial PRIMARY KEY,
  contract_id      text NOT NULL REFERENCES contracts,
  wallet_id        text NOT NULL REFERENCES wallets,
  region_id        text NOT NULL REFERENCES regions,
  kind             text NOT NULL CHECK (kind IN (
                     'preference_changed','lock_changed',
                     'provider_selected','provider_changed','switch_refused')),
  actor_kind       text NOT NULL CHECK (actor_kind IN ('user','agent','system')),
  actor_id         text,
  from_offer_id    text,
  to_offer_id      text,
  before           jsonb,                      -- saved choice before; NULL = none
  after            jsonb,                      -- saved choice after
  reason_code      text NOT NULL,
  reason_text      text NOT NULL,              -- built from server templates only
  reason_params    jsonb NOT NULL,             -- the numbers used in reason_text
  note             text CHECK (char_length(note) <= 300), -- the caller's own words: untrusted
  session_id       text REFERENCES token_sessions,
  board_snapshot_id bigint REFERENCES board_snapshots,
  created_at       timestamptz NOT NULL,
  CHECK (actor_kind = 'system' OR actor_id IS NOT NULL)
);
CREATE INDEX route_changes_contract_idx ON route_changes (contract_id, id);
CREATE INDEX route_changes_snapshot_idx ON route_changes (board_snapshot_id)
  WHERE board_snapshot_id IS NOT NULL;
CREATE TRIGGER route_changes_no_change BEFORE UPDATE OR DELETE ON route_changes
FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER route_changes_no_truncate BEFORE TRUNCATE ON route_changes
FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
REVOKE UPDATE, DELETE, TRUNCATE ON route_changes FROM lease_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS route_changes;
-- The old CHECK does not know the two new strategies.
UPDATE token_sessions SET strategy = 'cheapest' WHERE strategy IN ('fastest','pinned');
ALTER TABLE token_sessions DROP CONSTRAINT token_sessions_strategy_check;
ALTER TABLE token_sessions ADD CONSTRAINT token_sessions_strategy_check
  CHECK (strategy IN ('cheapest','best_value','strongest'));
ALTER TABLE token_sessions DROP COLUMN IF EXISTS board_snapshot_id;
ALTER TABLE token_sessions DROP COLUMN IF EXISTS offer_id;
DROP TABLE IF EXISTS route_preferences;
-- +goose StatementEnd
