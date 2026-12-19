-- +goose Up
-- +goose StatementBegin
CREATE TABLE webhook_subscriptions (
    id text PRIMARY KEY,
    wallet_id text NOT NULL REFERENCES wallets,
    agent_id text NOT NULL REFERENCES agents,
    url text NOT NULL,
    secret_hash bytea NOT NULL,
    -- HMAC signing requires a retrievable key server-side; secret_hash is kept
    -- for fingerprinting. KMS envelope encryption for webhook signing keys at
    -- rest is an explicit open follow-up in docs/DECISIONS.md (A2-02); it is
    -- separate from the platform contract-signing key question in
    -- IMPLEMENTATION.md section 12.2.
    secret_key bytea NOT NULL,
    event_globs text[] NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    after_event_id bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL
);

CREATE INDEX webhook_subscriptions_wallet_idx ON webhook_subscriptions (wallet_id);
CREATE INDEX webhook_subscriptions_status_idx ON webhook_subscriptions (status);

CREATE TABLE webhook_deliveries (
    event_id bigint NOT NULL,
    subscription_id text NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
    attempts int NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_at timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (event_id, subscription_id)
);

CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (status, next_at);
CREATE INDEX webhook_deliveries_subscription_idx ON webhook_deliveries (subscription_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS webhook_deliveries;
DROP TABLE IF EXISTS webhook_subscriptions;
-- +goose StatementEnd
