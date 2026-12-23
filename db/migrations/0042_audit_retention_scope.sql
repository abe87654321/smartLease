-- +goose Up
-- +goose StatementBegin
-- Audit retention/pruning + owner-only per-wallet audit rows: audit_log gains
-- an explicit wallet_id (FK) so system/owner actions without an acting agent
-- can be attributed to exactly one wallet (and therefore one region) instead
-- of being excluded from the wallet audit endpoint.
ALTER TABLE audit_log ADD COLUMN wallet_id text REFERENCES wallets;
CREATE INDEX audit_log_wallet_id_created_at_idx ON audit_log (wallet_id, created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS audit_log_wallet_id_created_at_idx;
ALTER TABLE audit_log DROP COLUMN IF EXISTS wallet_id;
-- +goose StatementEnd
