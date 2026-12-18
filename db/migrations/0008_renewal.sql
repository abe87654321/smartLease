-- +goose Up
-- +goose StatementBegin
ALTER TABLE holds
    ADD COLUMN period_days int NOT NULL DEFAULT 1,
    ADD CONSTRAINT holds_period_days_check CHECK (period_days >= 1);

-- Renewal can open a hold for the next period while the current period's hold
-- is still open. Allow one open hold per (lease, period_start) instead of one
-- per lease.
DROP INDEX IF EXISTS holds_one_open_per_lease_idx;
CREATE UNIQUE INDEX holds_one_open_per_period_idx
    ON holds (lease_id, period_start) WHERE status = 'open';

ALTER TABLE leases
    ADD COLUMN period_days int NOT NULL DEFAULT 1,
    ADD CONSTRAINT leases_period_days_check CHECK (period_days >= 1);

-- Pending platform-side contract changes block auto-renewal until re-approved
-- (DESIGN.md §5.4 condition 5). Populated by the contract proposal flow.
CREATE TABLE contract_proposals (
    id text PRIMARY KEY,
    lease_id text NOT NULL REFERENCES leases,
    body jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
    deadline timestamptz NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX contract_proposals_lease_status_idx ON contract_proposals (lease_id, status);

-- SLA samples used for rolling 7-day uptime (DESIGN.md §5.4 condition 2;
-- populated by sla.probe in A2).
CREATE TABLE sla_samples (
    lease_id text NOT NULL,
    at timestamptz NOT NULL,
    source text NOT NULL CHECK (source IN ('platform','client')),
    up boolean NOT NULL,
    rtt_ms numeric,
    PRIMARY KEY (lease_id, at, source)
);
CREATE INDEX sla_samples_lease_at_idx ON sla_samples (lease_id, at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS sla_samples;
DROP TABLE IF EXISTS contract_proposals;
ALTER TABLE leases
    DROP CONSTRAINT IF EXISTS leases_period_days_check,
    DROP COLUMN IF EXISTS period_days;
DROP INDEX IF EXISTS holds_one_open_per_period_idx;
CREATE UNIQUE INDEX holds_one_open_per_lease_idx
    ON holds (lease_id) WHERE status = 'open';
ALTER TABLE holds
    DROP CONSTRAINT IF EXISTS holds_period_days_check,
    DROP COLUMN IF EXISTS period_days;
-- +goose StatementEnd
