-- +goose Up
-- +goose StatementBegin
-- Debounce client-probe-triggered SLA re-evaluation so one agent cannot force
-- an O(period) sample scan on every probe request. Kept in a separate table so
-- existing lease row structs stay unchanged.
CREATE TABLE sla_evaluation_state (
    lease_id text PRIMARY KEY REFERENCES leases,
    evaluated_at timestamptz NOT NULL
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS sla_evaluation_state;
-- +goose StatementEnd
