-- +goose Up
-- +goose StatementBegin
-- One row per platform check. Rows are never changed; the retention job may
-- delete old ones.
CREATE TABLE perf_samples (
  id            bigserial PRIMARY KEY,
  round_at      timestamptz NOT NULL,          -- shared by every deployment in the round
  request_type  text NOT NULL CHECK (request_type IN ('chat','coding','long_doc')),
  deployment_id text NOT NULL REFERENCES pool_deployments,
  node_id       text NOT NULL REFERENCES nodes,
  offer_id      text NOT NULL,                 -- the owner at the time of the check
  region_id     text NOT NULL REFERENCES regions,
  recipe_id     text NOT NULL,
  model         text NOT NULL,
  outcome       text NOT NULL CHECK (outcome IN (
                  'ok','short_output',
                  'http_5xx','too_busy','timeout','broken_stream','connect_error',
                  'draining','cap_reached','client_error','platform_error')),
  started_at    timestamptz NOT NULL,
  first_token_ms int CHECK (first_token_ms >= 0),
  total_ms      int CHECK (total_ms >= 0),
  tokens_in     int CHECK (tokens_in >= 0),
  tokens_out    int CHECK (tokens_out >= 0),
  output_chars  int CHECK (output_chars >= 0),
  http_status   int,
  prober        text NOT NULL,                 -- which probe identity sent it; never shown
  UNIQUE (round_at, request_type, deployment_id),
  CHECK (outcome <> 'ok' OR (first_token_ms IS NOT NULL AND total_ms IS NOT NULL
                             AND tokens_out IS NOT NULL AND total_ms >= first_token_ms))
);
CREATE INDEX perf_samples_board_idx ON perf_samples (region_id, recipe_id, request_type, round_at);
CREATE INDEX perf_samples_offer_idx ON perf_samples (offer_id, request_type, round_at);

CREATE FUNCTION reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only; % is not allowed', TG_TABLE_NAME, TG_OP;
END;
$$;
CREATE TRIGGER perf_samples_no_update BEFORE UPDATE ON perf_samples
FOR EACH ROW EXECUTE FUNCTION reject_change();

-- Present health of each deployment (one row, overwritten).
CREATE TABLE deployment_health (
  deployment_id text PRIMARY KEY REFERENCES pool_deployments,
  up            boolean NOT NULL,
  misses        int NOT NULL DEFAULT 0 CHECK (misses >= 0),  -- in a row
  hits          int NOT NULL DEFAULT 0 CHECK (hits >= 0),    -- in a row
  changed_at    timestamptz NOT NULL,
  checked_at    timestamptz NOT NULL
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS deployment_health;
DROP TABLE IF EXISTS perf_samples;
DROP FUNCTION IF EXISTS reject_change();
-- +goose StatementEnd
