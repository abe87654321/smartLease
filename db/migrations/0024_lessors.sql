-- +goose Up
-- +goose StatementBegin
-- B3-02 (v1.2 Tier 3): lessor supply — roles/profiles, node ownership, sale
-- calendar, reputation, owner revenue account + ledger owner index, payout
-- stub, retirement (IMPLEMENTATION.md §5). Additive only: platform nodes
-- keep owner_id NULL (= today's behaviour) and existing ledger rows keep
-- owner_id NULL (no backfill).

-- lessor role on the existing users table (decision L: not a new principal)
CREATE TABLE user_roles (
  user_id text NOT NULL REFERENCES users,
  role text NOT NULL CHECK (role IN ('lessor','admin')),
  granted_at timestamptz NOT NULL,
  granted_by text,                                  -- user id of the approving admin
  PRIMARY KEY (user_id, role)
);

-- public lessor profile (one per lessor user); display_name/hardware_summary
-- are returned with untrusted: true in public output (hard rule 7)
CREATE TABLE lessor_profiles (
  user_id text PRIMARY KEY REFERENCES users,
  display_name text NOT NULL,
  region_id text NOT NULL REFERENCES regions,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended')),
  hardware_summary text,
  reputation_score numeric CHECK (reputation_score IS NULL OR reputation_score BETWEEN 0 AND 100),  -- B3-06 worker (30-day window, fixed weights — DECISIONS B3-01 fix round 1)
  uptime_pct numeric CHECK (uptime_pct IS NULL OR uptime_pct BETWEEN 0 AND 100),                  -- B3-06 worker; NULL = no declared sellable windows in the window
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

-- node ownership: platform nodes keep owner_id NULL (today's behaviour)
ALTER TABLE nodes ADD COLUMN owner_id text REFERENCES users;
CREATE INDEX nodes_owner_region_idx ON nodes (owner_id, region_id);

-- declared sale calendar (decision B): weekly recurring windows + ad-hoc
-- self_use/sold windows; 1 h granularity; min lead time default 24 h
CREATE TABLE node_availability (
  id text PRIMARY KEY,                              -- 'na_…'
  node_id text NOT NULL REFERENCES nodes,
  owner_id text NOT NULL REFERENCES users,          -- must equal nodes.owner_id
  kind text NOT NULL CHECK (kind IN ('weekly','self_use','sold')),
  weekday smallint CHECK (weekday IS NULL OR weekday BETWEEN 0 AND 6),
  start_local time,                                 -- weekly: node-local wall-clock
  end_local time,
  starts_at timestamptz,                            -- ad-hoc: exact UTC
  ends_at timestamptz,
  status text NOT NULL DEFAULT 'declared' CHECK (status IN ('declared','draining','drained','active','cancelled')),
  min_lead_hours int NOT NULL DEFAULT 24,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  CHECK ((kind = 'weekly' AND weekday IS NOT NULL AND start_local IS NOT NULL AND end_local IS NOT NULL)
       OR (kind IN ('self_use','sold') AND starts_at IS NOT NULL AND ends_at IS NOT NULL AND ends_at > starts_at))
);
CREATE INDEX node_availability_node_window_idx ON node_availability (node_id, starts_at, ends_at);
CREATE INDEX node_availability_owner_idx ON node_availability (owner_id, node_id);

-- reputation events: objective supply inputs; the worker recomputes a
-- rolling 30-day score (B3-06)
CREATE TABLE lessor_reputation_events (
  id bigserial PRIMARY KEY,
  owner_id text NOT NULL REFERENCES users,
  node_id text REFERENCES nodes,
  kind text NOT NULL CHECK (kind IN ('lead_time','accuracy','no_show','violation')),
  delta numeric NOT NULL,
  ref_id text,                                      -- the event/window/charge id the input came from
  created_at timestamptz NOT NULL
);
CREATE INDEX lessor_reputation_events_owner_idx ON lessor_reputation_events (owner_id, created_at);

-- per-owner revenue account (decision C): append-only accruals + reversals.
-- NO zero floor on balance: owner.revenue_reversal may drive it negative —
-- a tracked owner liability, exact decimal (§6.16). The account is a
-- balance-sheet line, not a wallet: never used to pay, never capped.
CREATE TABLE lessor_accounts (
  owner_id text NOT NULL REFERENCES users,
  region_id text NOT NULL REFERENCES regions,
  currency char(3) NOT NULL,
  balance numeric(20,6) NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (owner_id, region_id, currency)
);

-- ledger: owner attribution index (append-only trigger unchanged; no
-- backfill — existing rows keep owner_id NULL)
ALTER TABLE ledger_entries ADD COLUMN owner_id text REFERENCES users;
CREATE INDEX ledger_entries_owner_region_seq_idx ON ledger_entries (owner_id, region_id, seq);

-- payout stub: records payout requests only — no rail, no real money (launch gate)
CREATE TABLE payouts (
  id text PRIMARY KEY,                              -- 'po_…'
  owner_id text NOT NULL REFERENCES users,
  region_id text NOT NULL REFERENCES regions,
  currency char(3) NOT NULL,
  amount numeric(20,6) NOT NULL CHECK (amount >= 0),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','failed')),
  provider_ref text,
  created_at timestamptz NOT NULL,
  paid_at timestamptz
);
CREATE INDEX payouts_owner_idx ON payouts (owner_id, region_id, status);

-- node retirement: 30-day notice, server-computed effective_at
CREATE TABLE node_retirements (
  node_id text PRIMARY KEY REFERENCES nodes,
  announced_at timestamptz NOT NULL,
  effective_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'notice' CHECK (status IN ('notice','retiring','retired')),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse 0024 cleanly (IMPLEMENTATION.md §5): every new table is dropped
-- with its rows and indexes, the two added columns (nodes.owner_id,
-- ledger_entries.owner_id) are additive-nullable so dropping them never
-- touches money rows, and the append-only ledger trigger (BEFORE UPDATE /
-- DELETE) is not fired by the DDL — it stays in place.
DROP TABLE node_retirements;
DROP TABLE payouts;
DROP INDEX IF EXISTS ledger_entries_owner_region_seq_idx;
ALTER TABLE ledger_entries
    DROP COLUMN IF EXISTS owner_id;
DROP TABLE lessor_accounts;
DROP TABLE lessor_reputation_events;
DROP TABLE node_availability;   -- drops node_availability_node_window_idx + node_availability_owner_idx
DROP INDEX IF EXISTS nodes_owner_region_idx;
ALTER TABLE nodes
    DROP COLUMN IF EXISTS owner_id;
DROP TABLE lessor_profiles;
DROP TABLE user_roles;
-- +goose StatementEnd
