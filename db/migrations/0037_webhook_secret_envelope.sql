-- +goose Up
-- +goose StatementBegin
-- Audit M5: webhook signing secrets are stored as envelope ciphertext only:
--   secret_ciphertext   = AES-256-GCM(secret) under a per-record random DEK
--   secret_wrapped_key  = AES-256-GCM(DEK) under the named KEK
--   secret_key_id/version identify the KEK (never a key value)
-- The legacy plaintext secret_key column is removed. Existing rows cannot be
-- encrypted in SQL (no key is available to the migration), so pre-launch
-- subscriptions and deliveries are dropped; agents must re-create
-- subscriptions to receive a fresh show-once secret.
DELETE FROM webhook_deliveries;
DELETE FROM webhook_subscriptions;
ALTER TABLE webhook_subscriptions
    DROP COLUMN secret_key,
    ADD COLUMN secret_ciphertext bytea NOT NULL,
    ADD COLUMN secret_wrapped_key bytea NOT NULL,
    ADD COLUMN secret_key_id text NOT NULL,
    ADD COLUMN secret_key_version int NOT NULL CHECK (secret_key_version >= 1);
ALTER TABLE webhook_subscriptions ADD CONSTRAINT webhook_subscriptions_secret_material_check
    CHECK (octet_length(secret_ciphertext) >= 28
       AND octet_length(secret_wrapped_key) >= 28
       AND secret_key_id <> '');
CREATE INDEX webhook_subscriptions_secret_key_idx
    ON webhook_subscriptions (secret_key_id, secret_key_version);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS webhook_subscriptions_secret_key_idx;
ALTER TABLE webhook_subscriptions DROP CONSTRAINT IF EXISTS webhook_subscriptions_secret_material_check;
DELETE FROM webhook_deliveries;
DELETE FROM webhook_subscriptions;
ALTER TABLE webhook_subscriptions
    DROP COLUMN secret_ciphertext,
    DROP COLUMN secret_wrapped_key,
    DROP COLUMN secret_key_id,
    DROP COLUMN secret_key_version,
    ADD COLUMN secret_key bytea NOT NULL;
-- +goose StatementEnd
