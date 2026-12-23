-- +goose Up
-- +goose StatementBegin
-- Customer account console (docs/CUSTOMER-CONSOLE-BUILD.md, C2-01): money
-- that comes into a wallet. Before this table a top-up was only a text line in
-- audit_log. Rows are never changed or deleted.
--
-- C2-01 migration number ruling: the build file named 0038, but 0038 is
-- already taken by B5 model_checks, so this lands as 0045 (next free number).
CREATE TABLE wallet_topups (
  id          text PRIMARY KEY,
  wallet_id   text NOT NULL REFERENCES wallets,
  region_id   text NOT NULL REFERENCES regions,
  kind        text NOT NULL CHECK (kind IN ('opening','topup')),
  amount      numeric(20,6) NOT NULL CHECK (amount >= 0),
  currency    char(3) NOT NULL,
  rail        text,
  payment_ref text,
  -- topup: the ledger entry of this top-up.
  -- opening: the last ledger entry that is already inside this amount.
  ledger_seq  bigint NOT NULL CHECK (ledger_seq >= 0),
  created_at  timestamptz NOT NULL,
  CHECK (kind = 'opening' OR (amount > 0 AND ledger_seq > 0
                              AND rail IS NOT NULL AND payment_ref IS NOT NULL))
);
CREATE UNIQUE INDEX wallet_topups_one_opening_idx ON wallet_topups (wallet_id)
  WHERE kind = 'opening';
CREATE UNIQUE INDEX wallet_topups_payment_idx ON wallet_topups (rail, payment_ref)
  WHERE kind = 'topup';
CREATE INDEX wallet_topups_wallet_idx ON wallet_topups (wallet_id, ledger_seq);

-- Stop the API and the worker before this migration: nothing may write a
-- balance between the sum below and the end of the transaction.
LOCK TABLE wallets, ledger_entries IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO wallet_topups (id, wallet_id, region_id, kind, amount, currency, ledger_seq, created_at)
SELECT 'wo_' || w.id, w.id, w.region_id, 'opening', w.balance + w.held, w.currency,
       COALESCE((SELECT max(seq) FROM ledger_entries e WHERE e.region_id = w.region_id), 0),
       clock_timestamp()
FROM wallets w;

-- A wallet made later (operator SQL, tests) gets its opening row by itself.
CREATE FUNCTION wallet_opening_row() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO wallet_topups (id, wallet_id, region_id, kind, amount, currency, ledger_seq, created_at)
  VALUES ('wo_' || NEW.id, NEW.id, NEW.region_id, 'opening', NEW.balance + NEW.held, NEW.currency,
          COALESCE((SELECT max(seq) FROM ledger_entries e WHERE e.region_id = NEW.region_id), 0),
          clock_timestamp());
  RETURN NEW;
END;
$$;
CREATE TRIGGER wallets_opening_row AFTER INSERT ON wallets
FOR EACH ROW EXECUTE FUNCTION wallet_opening_row();

CREATE TRIGGER wallet_topups_no_change BEFORE UPDATE OR DELETE ON wallet_topups
FOR EACH ROW EXECUTE FUNCTION reject_change();
CREATE TRIGGER wallet_topups_no_truncate BEFORE TRUNCATE ON wallet_topups
FOR EACH STATEMENT EXECUTE FUNCTION reject_change();
REVOKE UPDATE, DELETE, TRUNCATE ON wallet_topups FROM lease_app;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TRIGGER IF EXISTS wallets_opening_row ON wallets;
DROP FUNCTION IF EXISTS wallet_opening_row();
DROP TABLE IF EXISTS wallet_topups;
-- +goose StatementEnd
