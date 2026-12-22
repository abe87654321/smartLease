-- +goose Up
-- +goose StatementBegin
-- NULL = reported by a gateway that does not send the flag yet.
ALTER TABLE usage_batches ADD COLUMN streaming boolean;

-- Per-minute request outcome counts from a node gateway. Supporting evidence
-- only: never a billing input and never the reason for a rank.
CREATE TABLE gateway_outcomes (
  node_id       text NOT NULL REFERENCES nodes,
  batch_id      text NOT NULL,
  deployment_id text NOT NULL REFERENCES pool_deployments,
  window_start  timestamptz NOT NULL,
  window_end    timestamptz NOT NULL,
  ok_count          int NOT NULL CHECK (ok_count >= 0),
  http_5xx_count    int NOT NULL CHECK (http_5xx_count >= 0),
  timeout_count     int NOT NULL CHECK (timeout_count >= 0),
  broken_count      int NOT NULL CHECK (broken_count >= 0),
  too_busy_count    int NOT NULL CHECK (too_busy_count >= 0),
  received_at   timestamptz NOT NULL,
  PRIMARY KEY (node_id, batch_id),
  CHECK (window_end > window_start)
);
CREATE INDEX gateway_outcomes_deployment_idx ON gateway_outcomes (deployment_id, window_end);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS gateway_outcomes;
ALTER TABLE usage_batches DROP COLUMN IF EXISTS streaming;
-- +goose StatementEnd
