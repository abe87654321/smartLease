-- +goose Up
-- +goose StatementBegin
CREATE TABLE maintenance_windows (
    id text PRIMARY KEY,
    region_id text NOT NULL REFERENCES regions,
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL,
    announced_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    CHECK (ends_at > starts_at)
);
CREATE INDEX maintenance_windows_region_starts_idx ON maintenance_windows (region_id, starts_at);

CREATE TABLE region_maintenance_blackouts (
    region_id text NOT NULL REFERENCES regions,
    date date NOT NULL,
    reason text NOT NULL DEFAULT '',
    PRIMARY KEY (region_id, date)
);

-- One settlement row per lease billing period. The primary key makes
-- sla.settle idempotent across retries and concurrent workers.
CREATE TABLE sla_period_settlements (
    lease_id text NOT NULL REFERENCES leases,
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    uptime numeric(10,6),
    credit_percent numeric(10,6) NOT NULL DEFAULT 0,
    rental_amount numeric(20,6) NOT NULL DEFAULT 0,
    credit_amount numeric(20,6) NOT NULL DEFAULT 0,
    currency char(3) NOT NULL,
    charge_id text,
    ledger_seq bigint,
    settled_at timestamptz NOT NULL,
    PRIMARY KEY (lease_id, period_start, period_end),
    CHECK (period_end > period_start),
    CHECK (credit_amount >= 0)
);
CREATE INDEX sla_period_settlements_period_end_idx ON sla_period_settlements (period_end);
CREATE INDEX sla_period_settlements_charge_idx ON sla_period_settlements (charge_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS sla_period_settlements;
DROP TABLE IF EXISTS region_maintenance_blackouts;
DROP TABLE IF EXISTS maintenance_windows;
-- +goose StatementEnd
