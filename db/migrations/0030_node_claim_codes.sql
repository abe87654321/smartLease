-- +goose Up
-- +goose StatementBegin
-- Node claim codes (2026-12-21 security audit, node takeover finding).
--
-- POST /v1/lessors/nodes/{node_id}/claim used to accept a bare node id, so
-- any active lessor could take over any unowned node. A claim now also needs
-- a one-time code that only the node itself can obtain, over its mTLS
-- control channel (POST /node/v1/claim-code).
--
-- One live code per node (the PK): issuing a new code replaces the old one.
-- Only the SHA-256 of the code is stored (hard rule 6); the claim transaction
-- deletes the row, which makes the code single-use.
CREATE TABLE node_claim_codes (
  node_id    text PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL CHECK (octet_length(code_hash) = 32),
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse 0030: the rows are short-lived codes, nothing else refers to them.
DROP TABLE IF EXISTS node_claim_codes;
-- +goose StatementEnd
