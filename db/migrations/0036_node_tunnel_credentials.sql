-- +goose Up
-- +goose StatementBegin
-- Audit M4: per-node frpc credentials issued by the platform (hashed at
-- rest, rotated on issue, revoked explicitly or when the node is retired).
-- The plaintext exists only in the node control-channel response that
-- created it; the frps HTTP auth plugin verifies SHA-256(token) and checks
-- that revoked_at IS NULL and the node is not disabled.
CREATE TABLE node_tunnel_credentials (
  node_id            text PRIMARY KEY REFERENCES nodes ON DELETE CASCADE,
  token_hash         bytea NOT NULL UNIQUE,
  credential_version int NOT NULL DEFAULT 1 CHECK (credential_version >= 1),
  issued_at          timestamptz NOT NULL,
  revoked_at         timestamptz
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS node_tunnel_credentials;
-- +goose StatementEnd
