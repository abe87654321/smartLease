-- +goose Up
-- +goose StatementBegin
-- Same-region migration offers emitted when a node has been down at least the
-- contract's site_outage.migrate_offer_after_min. The unique key makes the
-- outage offer idempotent per (lease, node, outage start = node last_heartbeat)
-- so repeated sweeps emit exactly one ledger entry/event per outage.
CREATE TABLE migration_offers (
    id text PRIMARY KEY,
    lease_id text NOT NULL REFERENCES leases,
    node_id text NOT NULL REFERENCES nodes,
    outage_started_at timestamptz NOT NULL,
    target_node_id text REFERENCES nodes,
    reason text NOT NULL,
    offered_at timestamptz NOT NULL,
    UNIQUE (lease_id, node_id, outage_started_at)
);
CREATE INDEX migration_offers_lease_idx ON migration_offers (lease_id, offered_at);
CREATE INDEX migration_offers_node_idx ON migration_offers (node_id, offered_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS migration_offers;
-- +goose StatementEnd
