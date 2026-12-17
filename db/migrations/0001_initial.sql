-- +goose Up
-- +goose StatementBegin
CREATE TABLE regions (
    id text PRIMARY KEY,
    currency char(3) NOT NULL,
    timezone text NOT NULL,
    jurisdiction text NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    CONSTRAINT regions_currency_format CHECK (currency ~ '^[A-Z]{3}$')
);

CREATE TABLE users (
    id text PRIMARY KEY,
    created_at timestamptz NOT NULL
);

CREATE TABLE passkeys (
    id bytea PRIMARY KEY,
    user_id text NOT NULL REFERENCES users,
    public_key bytea NOT NULL,
    sign_count bigint NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX passkeys_user_id_idx ON passkeys (user_id);

CREATE TABLE wallets (
    id text PRIMARY KEY,
    user_id text NOT NULL REFERENCES users,
    region_id text NOT NULL REFERENCES regions,
    currency char(3) NOT NULL,
    balance numeric(20,6) NOT NULL DEFAULT 0,
    held numeric(20,6) NOT NULL DEFAULT 0,
    UNIQUE (user_id, region_id),
    CHECK (balance >= 0 AND held >= 0)
);
CREATE INDEX wallets_region_id_idx ON wallets (region_id);

CREATE TABLE agents (
    id text PRIMARY KEY,
    wallet_id text NOT NULL REFERENCES wallets,
    display_name text NOT NULL,
    pubkey bytea NOT NULL,
    key_fp text NOT NULL,
    status text NOT NULL CHECK (status IN ('active','frozen','revoked')),
    frozen_reason text,
    created_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX agents_wallet_id_idx ON agents (wallet_id);

CREATE TABLE device_requests (
    device_code_hash bytea PRIMARY KEY,
    user_code text UNIQUE NOT NULL,
    agent_name text NOT NULL,
    agent_pubkey bytea NOT NULL,
    requester_ip inet NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
    agent_id text,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX device_requests_status_idx ON device_requests (status);
CREATE INDEX device_requests_expires_at_idx ON device_requests (expires_at);

CREATE TABLE access_tokens (
    token_hash bytea PRIMARY KEY,
    agent_id text NOT NULL REFERENCES agents,
    scopes text[] NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX access_tokens_agent_id_idx ON access_tokens (agent_id);
CREATE INDEX access_tokens_expires_at_idx ON access_tokens (expires_at);

CREATE TABLE refresh_tokens (
    token_hash bytea PRIMARY KEY,
    agent_id text NOT NULL REFERENCES agents,
    family_id text NOT NULL,
    used_at timestamptz,
    expires_at timestamptz NOT NULL
);
CREATE INDEX refresh_tokens_agent_id_idx ON refresh_tokens (agent_id);
CREATE INDEX refresh_tokens_family_id_idx ON refresh_tokens (family_id);

CREATE TABLE request_nonces (
    agent_id text NOT NULL,
    nonce text NOT NULL,
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);
CREATE INDEX request_nonces_seen_at_idx ON request_nonces (seen_at);

CREATE TABLE audit_log (
    id bigserial PRIMARY KEY,
    agent_id text,
    user_id text,
    action text NOT NULL,
    params_digest bytea,
    result text,
    ledger_seq bigint,
    created_at timestamptz NOT NULL
);
CREATE INDEX audit_log_agent_id_created_at_idx ON audit_log (agent_id, created_at);
CREATE INDEX audit_log_user_id_created_at_idx ON audit_log (user_id, created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS request_nonces;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS access_tokens;
DROP TABLE IF EXISTS device_requests;
DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS wallets;
DROP TABLE IF EXISTS passkeys;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS regions;
-- +goose StatementEnd
