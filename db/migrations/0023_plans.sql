-- +goose Up
-- +goose StatementBegin
-- B2-02 (v1.2 Tier 2b): prepaid plans — quota counters, purchase, expiry/refund,
-- throughput-guarantee measurement and credits (IMPLEMENTATION.md §5).

-- plan quotas: one row per signed plan contract (created in the sign tx, B2-04)
CREATE TABLE plan_quotas (
  contract_id text PRIMARY KEY REFERENCES contracts,   -- kind = 'plan' enforced by the service
  tokens_in_total bigint NOT NULL CHECK (tokens_in_total >= 0),
  tokens_out_total bigint NOT NULL CHECK (tokens_out_total >= 0),
  tokens_cache_total bigint NOT NULL CHECK (tokens_cache_total >= 0),
  tokens_in_remaining bigint NOT NULL CHECK (tokens_in_remaining >= 0),
  tokens_out_remaining bigint NOT NULL CHECK (tokens_out_remaining >= 0),
  tokens_cache_remaining bigint NOT NULL CHECK (tokens_cache_remaining >= 0),
  valid_until timestamptz NOT NULL,                     -- purchased_at + valid_days
  max_concurrency int NOT NULL CHECK (max_concurrency > 0),
  max_context int NOT NULL CHECK (max_context > 0),
  overflow_policy text NOT NULL CHECK (overflow_policy IN ('flow','hard_stop')),
  price numeric(20,6) NOT NULL CHECK (price >= 0),
  currency char(3) NOT NULL,
  purchased_at timestamptz NOT NULL,
  throttled boolean NOT NULL DEFAULT false,             -- hard_stop quota exhaustion (gateway 429)
  refunded_at timestamptz,
  refund_amount numeric(20,6) CHECK (refund_amount IS NULL OR refund_amount >= 0),
  guarantee_window_minutes int NOT NULL DEFAULT 60,
  guarantee_min_decode_tok_s numeric,                   -- from the pinned benchmark (NULL = no guarantee)
  guarantee_max_ttft_ms numeric,
  CHECK (tokens_in_remaining <= tokens_in_total),
  CHECK (tokens_out_remaining <= tokens_out_total),
  CHECK (tokens_cache_remaining <= tokens_cache_total)
);
CREATE INDEX plan_quotas_valid_until_idx ON plan_quotas (valid_until) WHERE refunded_at IS NULL;
CREATE INDEX plan_quotas_throttled_idx ON plan_quotas (throttled) WHERE refunded_at IS NULL;

-- throughput-guarantee measurement (B2-07): per-usage-batch values measured at the node gateway
ALTER TABLE usage_batches
  ADD COLUMN duration_ms bigint CHECK (duration_ms IS NULL OR duration_ms >= 0),
  ADD COLUMN ttft_ms numeric CHECK (ttft_ms IS NULL OR ttft_ms >= 0);

-- charges: plan purchase kind (counts toward the monthly cap; credits/refunds stay excluded).
-- 0005's inline kind CHECK is auto-named charges_kind_check, as 0021 relies on
-- for leases_state_check.
ALTER TABLE charges DROP CONSTRAINT charges_kind_check;
ALTER TABLE charges ADD CONSTRAINT charges_kind_check
  CHECK (kind IN ('rental_hour','usage','credit','refund','plan_purchase'));

-- guarantee credits: one row per (contract, window) — PK dedupe, max one credit per window
CREATE TABLE plan_guarantee_credits (
  contract_id text NOT NULL REFERENCES contracts,
  window_start timestamptz NOT NULL,
  window_end timestamptz NOT NULL,
  observed_decode_tok_s numeric,
  observed_ttft_ms numeric,
  tokens_out bigint NOT NULL CHECK (tokens_out >= 0),
  tier_percent numeric,
  credit_amount numeric(20,6) NOT NULL CHECK (credit_amount >= 0),
  currency char(3) NOT NULL,
  ledger_seq bigint NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (contract_id, window_start, window_end)
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE plan_guarantee_credits;
DROP TABLE plan_quotas;
ALTER TABLE usage_batches
    DROP COLUMN IF EXISTS duration_ms,
    DROP COLUMN IF EXISTS ttft_ms;
-- Restore the 0005 kind CHECK only when no plan_purchase rows exist:
-- the pre-0023 schema cannot represent them, so a database that already has
-- plan purchases would need a manual backfill before down (fresh test DBs
-- delete the seed row before down; guarded as existing migrations do).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM charges WHERE kind = 'plan_purchase') THEN
        ALTER TABLE charges DROP CONSTRAINT IF EXISTS charges_kind_check;
        ALTER TABLE charges ADD CONSTRAINT charges_kind_check
            CHECK (kind IN ('rental_hour','usage','credit','refund'));
    END IF;
END
$$;
-- +goose StatementEnd
