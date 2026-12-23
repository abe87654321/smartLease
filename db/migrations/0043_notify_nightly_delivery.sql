-- +goose Up
-- +goose StatementBegin
-- Nightly notification idempotency: at most one summary delivered per wallet
-- per local billing date, regardless of worker restarts or overlapping ticks.
CREATE TABLE notify_nightly_deliveries (
    wallet_id text NOT NULL REFERENCES wallets,
    local_date date NOT NULL,
    channel_ref text NOT NULL,
    delivered_at timestamptz NOT NULL,
    PRIMARY KEY (wallet_id, local_date)
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS notify_nightly_deliveries;
-- +goose StatementEnd
