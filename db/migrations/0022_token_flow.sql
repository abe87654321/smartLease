-- +goose Up
-- +goose StatementBegin
-- B1-02 (v1.2 Tier 2): generalize the lease tables for token contracts
-- (IMPLEMENTATION.md §5). Every existing row keeps kind='lease' /
-- scope_kind='lease' semantics; flow contracts own wallet/agent/region
-- directly and carry no lease, while flow usage/keys/sessions reference
-- the contract instead.

-- contracts: kind + owner columns; backfill lease rows from leases, then
-- make the owner columns NOT NULL so every contract is wallet/agent/region
-- scoped (region isolation, hard rule 10).
ALTER TABLE contracts ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE contracts ADD COLUMN kind text NOT NULL DEFAULT 'lease' CHECK (kind IN ('lease','flow','plan'));
ALTER TABLE contracts ADD COLUMN wallet_id text REFERENCES wallets;
ALTER TABLE contracts ADD COLUMN agent_id text REFERENCES agents;
ALTER TABLE contracts ADD COLUMN region_id text REFERENCES regions;
UPDATE contracts c
SET wallet_id = l.wallet_id,
    agent_id = l.agent_id,
    region_id = l.region_id
FROM leases l
WHERE c.lease_id = l.id;
ALTER TABLE contracts ALTER COLUMN wallet_id SET NOT NULL;
ALTER TABLE contracts ALTER COLUMN agent_id SET NOT NULL;
ALTER TABLE contracts ALTER COLUMN region_id SET NOT NULL;
-- lease contracts require a lease; flow/plan contracts require none.
ALTER TABLE contracts ADD CONSTRAINT contracts_kind_lease_id_check
    CHECK ((kind = 'lease' AND lease_id IS NOT NULL)
        OR (kind IN ('flow','plan') AND lease_id IS NULL));
CREATE INDEX contracts_wallet_id_kind_idx ON contracts (wallet_id, kind);
CREATE INDEX contracts_kind_idx ON contracts (kind);

-- charges: exactly one owner (lease_id XOR contract_id); flow usage uses
-- kind 'usage' (the kind CHECK is unchanged).
ALTER TABLE charges ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE charges ADD COLUMN contract_id text REFERENCES contracts;
ALTER TABLE charges ADD CONSTRAINT charges_exactly_one_owner_check
    CHECK ((lease_id IS NOT NULL) <> (contract_id IS NOT NULL));
CREATE INDEX charges_contract_id_window_start_idx ON charges (contract_id, window_start);

-- endpoint_keys: lease keys vs pool keys are mutually exclusive.
ALTER TABLE endpoint_keys ALTER COLUMN lease_id DROP NOT NULL;
ALTER TABLE endpoint_keys ADD COLUMN contract_id text REFERENCES contracts;
ALTER TABLE endpoint_keys ADD COLUMN scope_kind text NOT NULL DEFAULT 'lease' CHECK (scope_kind IN ('lease','flow','plan'));
ALTER TABLE endpoint_keys ADD CONSTRAINT endpoint_keys_scope_ownership_check
    CHECK ((scope_kind = 'lease' AND lease_id IS NOT NULL AND contract_id IS NULL)
        OR (scope_kind IN ('flow','plan') AND contract_id IS NOT NULL AND lease_id IS NULL));
CREATE INDEX endpoint_keys_contract_id_idx ON endpoint_keys (contract_id);

-- usage_batches: lease batches vs contract (pool) batches are mutually
-- exclusive; lease_id was already nullable (batches may be reported before
-- lease resolution).
ALTER TABLE usage_batches ADD COLUMN contract_id text REFERENCES contracts;
ALTER TABLE usage_batches ADD COLUMN session_id text;
ALTER TABLE usage_batches ADD CONSTRAINT usage_batches_exactly_one_owner_check
    CHECK ((lease_id IS NOT NULL AND contract_id IS NULL)
        OR (lease_id IS NULL AND contract_id IS NOT NULL));
-- A session belongs to a token session, which belongs to a contract: a
-- session_id may only accompany a contract-owned batch.
ALTER TABLE usage_batches ADD CONSTRAINT usage_batches_session_owner_check
    CHECK (session_id IS NULL OR contract_id IS NOT NULL);
CREATE INDEX usage_batches_contract_id_ingested_at_idx ON usage_batches (contract_id, ingested_at);

-- platform pool deployments (dedicated nodes; one deployment per node).
CREATE TABLE pool_deployments (
    id text PRIMARY KEY,
    node_id text NOT NULL UNIQUE REFERENCES nodes,
    region_id text NOT NULL REFERENCES regions,
    node_class text NOT NULL,
    recipe_id text NOT NULL,
    model text NOT NULL,
    status text NOT NULL CHECK (status IN ('provisioning','active','disabled')),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE INDEX pool_deployments_region_model_status_idx ON pool_deployments (region_id, model, status);

-- short-lived token sessions (session resolution, decision R).
CREATE TABLE token_sessions (
    id text PRIMARY KEY,
    contract_id text NOT NULL REFERENCES contracts,
    pool_key_id text NOT NULL REFERENCES endpoint_keys,
    deployment_id text NOT NULL REFERENCES pool_deployments,
    session_key_hash bytea NOT NULL UNIQUE,
    last4 text NOT NULL,
    region_id text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX token_sessions_contract_expires_idx ON token_sessions (contract_id, expires_at);
CREATE INDEX token_sessions_deployment_expires_idx ON token_sessions (deployment_id, expires_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE token_sessions;
DROP TABLE pool_deployments;

DROP INDEX IF EXISTS usage_batches_contract_id_ingested_at_idx;
ALTER TABLE usage_batches
    DROP CONSTRAINT IF EXISTS usage_batches_session_owner_check,
    DROP CONSTRAINT IF EXISTS usage_batches_exactly_one_owner_check,
    DROP COLUMN IF EXISTS session_id,
    DROP COLUMN IF EXISTS contract_id;
-- lease_id was nullable before 0022; nothing to restore here.

DROP INDEX IF EXISTS endpoint_keys_contract_id_idx;
ALTER TABLE endpoint_keys
    DROP CONSTRAINT IF EXISTS endpoint_keys_scope_ownership_check,
    DROP CONSTRAINT IF EXISTS endpoint_keys_scope_kind_check,
    DROP COLUMN IF EXISTS scope_kind,
    DROP COLUMN IF EXISTS contract_id;
-- Restore NOT NULL only when no pool-owned rows exist: the pre-0022 schema
-- cannot represent them, so a database that already has flow keys would
-- need a manual backfill before down (fresh test DBs never have any).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM endpoint_keys WHERE lease_id IS NULL) THEN
        ALTER TABLE endpoint_keys ALTER COLUMN lease_id SET NOT NULL;
    END IF;
END
$$;

DROP INDEX IF EXISTS charges_contract_id_window_start_idx;
ALTER TABLE charges
    DROP CONSTRAINT IF EXISTS charges_exactly_one_owner_check,
    DROP COLUMN IF EXISTS contract_id;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM charges WHERE lease_id IS NULL) THEN
        ALTER TABLE charges ALTER COLUMN lease_id SET NOT NULL;
    END IF;
END
$$;

DROP INDEX IF EXISTS contracts_wallet_id_kind_idx;
DROP INDEX IF EXISTS contracts_kind_idx;
ALTER TABLE contracts
    DROP CONSTRAINT IF EXISTS contracts_kind_lease_id_check,
    DROP CONSTRAINT IF EXISTS contracts_kind_check,
    DROP COLUMN IF EXISTS region_id,
    DROP COLUMN IF EXISTS agent_id,
    DROP COLUMN IF EXISTS wallet_id,
    DROP COLUMN IF EXISTS kind;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM contracts WHERE lease_id IS NULL) THEN
        ALTER TABLE contracts ALTER COLUMN lease_id SET NOT NULL;
    END IF;
END
$$;
-- +goose StatementEnd
