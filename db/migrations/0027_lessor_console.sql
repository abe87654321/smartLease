-- +goose Up
-- +goose StatementBegin
-- B3-09 (v1.2 Tier 3): lessor owner console + audited admin actions
-- (IMPLEMENTATION §6.16/§6.17, DESIGN §10.1 owner console line).
--
-- 1) payouts.idempotency_key: the owner-console payout form is rendered once
--    and carries one server-issued key; a re-posted form replays the same
--    key and must dedupe to the recorded 'pending' row, never write a second
--    one. The key is nullable so pre-0027 rows (NULL) never collide —
--    Postgres treats NULLs as distinct in a UNIQUE index. The dedupe is
--    enforced in the database (hard rule 2 shape: the constraint, not an
--    application check, is the backstop).
-- 2) lessor_profiles.status gains 'rejected': the admin deny action (a
--    passkey step-up, never agent credentials — hard rule 3) closes a denied
--    onboarding application so the owner may re-apply (a re-Apply re-opens
--    rejected -> pending, guarded). The 0024 inline status CHECK is
--    auto-named lessor_profiles_status_check (same naming as the 0005
--    inline CHECKs 0023/0025 rely on).
ALTER TABLE payouts ADD COLUMN idempotency_key text;
CREATE UNIQUE INDEX payouts_owner_idem_idx ON payouts (owner_id, idempotency_key);
ALTER TABLE lessor_profiles DROP CONSTRAINT lessor_profiles_status_check;
ALTER TABLE lessor_profiles ADD CONSTRAINT lessor_profiles_status_check
  CHECK (status IN ('pending','active','suspended','rejected'));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse 0027: drop the payout dedupe column/index (additive-nullable, no
-- money dependency), and restore the 0024 three-value status CHECK ONLY when
-- no 'rejected' rows exist — the pre-0027 CHECK cannot represent them, so a
-- database that already has denied profiles would need a manual backfill
-- before down (fresh test DBs delete them; guarded like 0025's kind CHECK).
DROP INDEX IF EXISTS payouts_owner_idem_idx;
ALTER TABLE payouts DROP COLUMN IF EXISTS idempotency_key;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM lessor_profiles WHERE status = 'rejected') THEN
        ALTER TABLE lessor_profiles DROP CONSTRAINT IF EXISTS lessor_profiles_status_check;
        ALTER TABLE lessor_profiles ADD CONSTRAINT lessor_profiles_status_check
            CHECK (status IN ('pending','active','suspended'));
    END IF;
END
$$;
-- +goose StatementEnd
