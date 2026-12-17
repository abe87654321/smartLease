-- +goose Up
-- +goose StatementBegin
CREATE TABLE policy_proposals (
    id text PRIMARY KEY,
    agent_id text NOT NULL,
    body jsonb NOT NULL,
    status text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX policy_proposals_agent_id_idx ON policy_proposals (agent_id);

CREATE TABLE confirmations (
    id text PRIMARY KEY,
    agent_id text NOT NULL REFERENCES agents,
    kind text NOT NULL CHECK (kind IN ('create_lease','renew','topup','policy_change','cap_raise')),
    subject jsonb NOT NULL,
    subject_hash bytea NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
    deadline timestamptz NOT NULL,
    approved_at timestamptz,
    created_at timestamptz NOT NULL
);
CREATE INDEX confirmations_agent_id_idx ON confirmations (agent_id);
CREATE INDEX confirmations_status_deadline_idx ON confirmations (status, deadline);

CREATE TABLE human_tokens (
    token_hash bytea PRIMARY KEY,
    confirmation_id text NOT NULL REFERENCES confirmations,
    user_id text NOT NULL,
    used_at timestamptz,
    expires_at timestamptz NOT NULL
);
CREATE INDEX human_tokens_confirmation_id_idx ON human_tokens (confirmation_id);

CREATE TABLE nodes (
    id text PRIMARY KEY,
    region_id text NOT NULL REFERENCES regions,
    node_class text NOT NULL,
    location_class text NOT NULL,
    trust text NOT NULL CHECK (trust IN ('platform','community')),
    cert_fp text NOT NULL,
    status text NOT NULL,
    last_heartbeat timestamptz
);
CREATE INDEX nodes_region_id_idx ON nodes (region_id);

CREATE TABLE recipes (
    id text PRIMARY KEY,
    model text,
    quant text,
    engine text,
    params jsonb,
    mem_required_gb numeric
);

CREATE TABLE leases (
    id text PRIMARY KEY,
    wallet_id text NOT NULL REFERENCES wallets,
    agent_id text NOT NULL REFERENCES agents,
    region_id text NOT NULL,
    node_id text REFERENCES nodes,
    contract_id text,
    state text NOT NULL CHECK (state IN ('draft','signed','provisioning','active','expiring','terminating','terminated','failed')),
    sla_status text NOT NULL DEFAULT 'ok' CHECK (sla_status IN ('ok','degraded','breached')),
    period_start timestamptz,
    period_end timestamptz,
    version int NOT NULL DEFAULT 0
);
CREATE INDEX leases_wallet_id_idx ON leases (wallet_id);
CREATE INDEX leases_agent_id_idx ON leases (agent_id);
CREATE INDEX leases_node_id_idx ON leases (node_id);
CREATE INDEX leases_region_id_idx ON leases (region_id);
CREATE INDEX leases_state_period_end_idx ON leases (state, period_end);

CREATE TABLE contracts (
    id text PRIMARY KEY,
    lease_id text NOT NULL REFERENCES leases,
    body jsonb NOT NULL,
    body_hash bytea NOT NULL,
    lessee_sig bytea,
    lessor_sig bytea,
    ledger_seq bigint
);
CREATE INDEX contracts_lease_id_idx ON contracts (lease_id);

CREATE TABLE holds (
    id text PRIMARY KEY,
    lease_id text NOT NULL,
    wallet_id text NOT NULL,
    amount numeric(20,6) NOT NULL,
    currency char(3) NOT NULL,
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('open','captured','released'))
);
CREATE INDEX holds_lease_id_idx ON holds (lease_id);
CREATE INDEX holds_wallet_id_idx ON holds (wallet_id);

CREATE TABLE charges (
    id text PRIMARY KEY,
    lease_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('rental_hour','usage','credit','refund')),
    amount numeric(20,6) NOT NULL,
    currency char(3) NOT NULL,
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    ledger_seq bigint NOT NULL,
    UNIQUE (lease_id, kind, window_start)
);
CREATE INDEX charges_lease_id_window_start_idx ON charges (lease_id, window_start);

CREATE TABLE endpoint_keys (
    id text PRIMARY KEY,
    lease_id text NOT NULL REFERENCES leases,
    key_hash bytea NOT NULL,
    last4 text NOT NULL,
    ip_allow cidr[],
    created_at timestamptz NOT NULL,
    expires_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX endpoint_keys_lease_id_idx ON endpoint_keys (lease_id);
CREATE INDEX endpoint_keys_key_hash_idx ON endpoint_keys (key_hash);

CREATE TABLE ledger_entries (
    region_id text NOT NULL,
    seq bigint NOT NULL,
    kind text NOT NULL,
    ref_id text NOT NULL,
    body jsonb NOT NULL,
    prev_hash bytea NOT NULL,
    hash bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (region_id, seq)
);

CREATE FUNCTION ledger_entries_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ledger_entries is append-only; % is not allowed', TG_OP;
END;
$$;

CREATE TRIGGER ledger_entries_immutable_trigger
BEFORE UPDATE OR DELETE ON ledger_entries
FOR EACH ROW EXECUTE FUNCTION ledger_entries_immutable();

CREATE TRIGGER ledger_entries_no_truncate_trigger
BEFORE TRUNCATE ON ledger_entries
FOR EACH STATEMENT EXECUTE FUNCTION ledger_entries_immutable();

CREATE TABLE usage_batches (
    node_id text,
    batch_id text,
    lease_id text,
    tokens_in bigint,
    tokens_out bigint,
    tokens_cache bigint,
    window_start timestamptz,
    window_end timestamptz,
    PRIMARY KEY (node_id, batch_id)
);
CREATE INDEX usage_batches_lease_id_idx ON usage_batches (lease_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS usage_batches;
DROP TRIGGER IF EXISTS ledger_entries_no_truncate_trigger ON ledger_entries;
DROP TRIGGER IF EXISTS ledger_entries_immutable_trigger ON ledger_entries;
DROP FUNCTION IF EXISTS ledger_entries_immutable();
DROP TABLE IF EXISTS ledger_entries;
DROP TABLE IF EXISTS endpoint_keys;
DROP TABLE IF EXISTS charges;
DROP TABLE IF EXISTS holds;
DROP TABLE IF EXISTS contracts;
DROP TABLE IF EXISTS leases;
DROP TABLE IF EXISTS recipes;
DROP TABLE IF EXISTS nodes;
DROP TABLE IF EXISTS human_tokens;
DROP TABLE IF EXISTS confirmations;
DROP TABLE IF EXISTS policy_proposals;
-- +goose StatementEnd
