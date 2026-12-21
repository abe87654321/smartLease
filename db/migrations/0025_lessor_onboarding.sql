-- +goose Up
-- +goose StatementBegin
-- B3-03 (v1.2 Tier 3): lessor onboarding confirmation kind (DESIGN §10.1,
-- IMPLEMENTATION §6.15). Widen the 0005 confirmations kind CHECK with
-- 'lessor_onboarding' so lessor onboarding reuses the human_token
-- confirmation flow: only a human_token bound to the exact confirmation can
-- approve (hard rule 3 — agent credentials can never approve), and the role
-- grant + profile activation happen in the approval transaction.
-- The 0005 inline kind CHECK is auto-named confirmations_kind_check (same
-- naming as charges_kind_check, which 0023 relies on).
ALTER TABLE confirmations DROP CONSTRAINT confirmations_kind_check;
ALTER TABLE confirmations ADD CONSTRAINT confirmations_kind_check
  CHECK (kind IN ('create_lease','renew','topup','policy_change','cap_raise','lessor_onboarding'));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Restore the 0005 five-kind CHECK only when no lessor_onboarding rows exist:
-- the pre-0025 schema cannot represent them, so a database that already has
-- onboarding confirmations would need a manual backfill before down (fresh
-- test DBs delete the seed row before down; guarded as 0023's
-- charges_kind_check down is).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM confirmations WHERE kind = 'lessor_onboarding') THEN
        ALTER TABLE confirmations DROP CONSTRAINT IF EXISTS confirmations_kind_check;
        ALTER TABLE confirmations ADD CONSTRAINT confirmations_kind_check
            CHECK (kind IN ('create_lease','renew','topup','policy_change','cap_raise'));
    END IF;
END
$$;
-- +goose StatementEnd
