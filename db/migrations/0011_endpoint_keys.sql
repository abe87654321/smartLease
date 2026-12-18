-- +goose Up
-- +goose StatementBegin
-- Endpoint key hashes must be unique so a key can only authenticate one lease.
DROP INDEX IF EXISTS endpoint_keys_key_hash_idx;
CREATE UNIQUE INDEX endpoint_keys_key_hash_idx ON endpoint_keys (key_hash);

-- On lease end (terminated/failed), revoke all remaining endpoint keys
-- automatically and emit endpoint.key_revoked events in the same transaction
-- (DESIGN.md §3.5: "on lease end all keys revoked automatically").
CREATE FUNCTION endpoint_keys_revoke_on_lease_end() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IN ('terminated', 'failed') AND OLD.state IS DISTINCT FROM NEW.state THEN
        WITH revoked AS (
            UPDATE endpoint_keys
            SET revoked_at = now()
            WHERE lease_id = NEW.id
              AND revoked_at IS NULL
            RETURNING id, last4
        ), emitted AS (
            INSERT INTO events (wallet_id, agent_id, type, payload, created_at)
            SELECT NEW.wallet_id,
                   NEW.agent_id,
                   'endpoint.key_revoked',
                   jsonb_build_object(
                       'lease_id', NEW.id,
                       'key_id', r.id,
                       'last4', r.last4,
                       'reason', 'lease_ended'
                   ),
                   now()
            FROM revoked r
        )
        INSERT INTO audit_log (agent_id, user_id, action, params_digest, result, ledger_seq, created_at)
        SELECT NEW.agent_id,
               NULL,
               'endpoint.key_revoked',
               NULL,
               r.id,
               NULL,
               now()
        FROM revoked r;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER endpoint_keys_revoke_on_lease_end_trigger
AFTER UPDATE OF state ON leases
FOR EACH ROW EXECUTE FUNCTION endpoint_keys_revoke_on_lease_end();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS endpoint_keys_revoke_on_lease_end_trigger ON leases;
DROP FUNCTION IF EXISTS endpoint_keys_revoke_on_lease_end();
DROP INDEX IF EXISTS endpoint_keys_key_hash_idx;
CREATE INDEX endpoint_keys_key_hash_idx ON endpoint_keys (key_hash);
-- +goose StatementEnd
