-- +goose Up
-- +goose StatementBegin
-- Contract proposal generation/approval flow (DESIGN §5.4 condition 5,
-- §6.3 contract.proposed): a platform-side contract change creates a
-- confirmations row of kind 'contract_change' (same id as the proposal) so the
-- existing passkey approval page / human approval flow can approve it.
ALTER TABLE confirmations DROP CONSTRAINT confirmations_kind_check;
ALTER TABLE confirmations ADD CONSTRAINT confirmations_kind_check
  CHECK (kind IN ('create_lease','renew','topup','policy_change','cap_raise','lessor_onboarding','contract_change'));
-- At most one pending contract proposal per lease (a changed contract always
-- needs re-approval and renewal condition 5 blocks auto-renewal while pending).
CREATE UNIQUE INDEX contract_proposals_one_pending_idx
  ON contract_proposals (lease_id) WHERE status = 'pending';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS contract_proposals_one_pending_idx;
-- Restore the 0025 six-kind CHECK only when no contract_change rows exist.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM confirmations WHERE kind = 'contract_change') THEN
        ALTER TABLE confirmations DROP CONSTRAINT IF EXISTS confirmations_kind_check;
        ALTER TABLE confirmations ADD CONSTRAINT confirmations_kind_check
            CHECK (kind IN ('create_lease','renew','topup','policy_change','cap_raise','lessor_onboarding'));
    END IF;
END
$$;
-- +goose StatementEnd
