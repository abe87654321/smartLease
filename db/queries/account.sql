-- Customer account console read model (docs/CUSTOMER-CONSOLE-BUILD.md C2-02).
-- Every query is scoped to one wallet AND its region (hard rule 10) and
-- filters money rows by their ledger date (ledger_entries.created_at, D3),
-- never by window_start.

-- name: ListAccountEntriesForWallet :many
SELECT c.id,
       c.kind,
       c.amount::text AS amount,
       c.currency,
       c.ledger_seq,
       le.created_at AS booked_at,
       COALESCE(c.lease_id, '')::text AS lease_id,
       COALESCE(c.contract_id, '')::text AS contract_id,
       COALESCE(ct.body->'workload'->>'model', '')::text AS model
FROM charges c
LEFT JOIN leases l ON l.id = c.lease_id
LEFT JOIN contracts ct ON ct.id = COALESCE(c.contract_id, (SELECT ct_lease.id FROM contracts ct_lease WHERE ct_lease.lease_id = c.lease_id ORDER BY ct_lease.id LIMIT 1))
JOIN ledger_entries le ON le.region_id = sqlc.arg(region_id)::text AND le.seq = c.ledger_seq
WHERE COALESCE(l.wallet_id, ct.wallet_id) = sqlc.arg(wallet_id)::text
  AND COALESCE(l.region_id, ct.region_id) = sqlc.arg(region_id)::text
  AND c.currency = sqlc.arg(currency)::text
  AND le.created_at >= sqlc.arg(from_at)::timestamptz
  AND le.created_at < sqlc.arg(to_at)::timestamptz
UNION ALL
SELECT t.id,
       t.kind,
       t.amount::text AS amount,
       t.currency,
       t.ledger_seq,
       t.created_at AS booked_at,
       ''::text AS lease_id,
       ''::text AS contract_id,
       ''::text AS model
FROM wallet_topups t
WHERE t.wallet_id = sqlc.arg(wallet_id)::text
  AND t.region_id = sqlc.arg(region_id)::text
  AND t.currency = sqlc.arg(currency)::text
  AND t.kind = 'topup'
  AND t.created_at >= sqlc.arg(from_at)::timestamptz
  AND t.created_at < sqlc.arg(to_at)::timestamptz
ORDER BY ledger_seq DESC, id DESC;

-- name: GetAccountBalanceAtWallet :one
-- Appendix B2: opening row + ledger-dated movements. balance_at is the
-- balance (available + held) just before at; balance_now must equal
-- wallets.balance + wallets.held (the statement refuses otherwise).
WITH o AS (
    SELECT amount, ledger_seq, created_at
    FROM wallet_topups
    WHERE wallet_id = sqlc.arg(wallet_id)::text
      AND region_id = sqlc.arg(region_id)::text
      AND kind = 'opening'
), m AS (
    SELECT c.ledger_seq,
           le.created_at AS booked_at,
           CASE WHEN c.kind IN ('credit', 'refund') THEN c.amount ELSE -c.amount END AS delta
    FROM charges c
    LEFT JOIN leases l ON l.id = c.lease_id
    LEFT JOIN contracts ct ON ct.id = COALESCE(c.contract_id, (SELECT ct_lease.id FROM contracts ct_lease WHERE ct_lease.lease_id = c.lease_id ORDER BY ct_lease.id LIMIT 1))
    JOIN ledger_entries le ON le.region_id = sqlc.arg(region_id)::text AND le.seq = c.ledger_seq
    WHERE COALESCE(l.wallet_id, ct.wallet_id) = sqlc.arg(wallet_id)::text
      AND COALESCE(l.region_id, ct.region_id) = sqlc.arg(region_id)::text
      AND c.currency = sqlc.arg(currency)::text
    UNION ALL
    SELECT t.ledger_seq, t.created_at, t.amount
    FROM wallet_topups t
    WHERE t.wallet_id = sqlc.arg(wallet_id)::text
      AND t.region_id = sqlc.arg(region_id)::text
      AND t.currency = sqlc.arg(currency)::text
      AND t.kind = 'topup'
)
SELECT o.created_at AS opened_at,
       (o.amount + COALESCE(sum(m.delta) FILTER (WHERE m.booked_at < sqlc.arg(at)::timestamptz), 0))::text AS balance_at,
       (o.amount + COALESCE(sum(m.delta), 0))::text AS balance_now
FROM o LEFT JOIN m ON m.ledger_seq > o.ledger_seq
GROUP BY o.amount, o.created_at;

-- name: SumAccountTokensInWindow :many
-- Tokens per usage charge, joined to the same charge rows and ledger window
-- as ListAccountEntriesForWallet so tokens and money cover the same rows.
SELECT ub.charge_id,
       COALESCE(SUM(ub.tokens_in), 0)::bigint AS tokens_in,
       COALESCE(SUM(ub.tokens_out), 0)::bigint AS tokens_out,
       COALESCE(SUM(ub.tokens_cache), 0)::bigint AS tokens_cache
FROM usage_batches ub
JOIN charges c ON c.id = ub.charge_id
LEFT JOIN leases l ON l.id = c.lease_id
LEFT JOIN contracts ct ON ct.id = COALESCE(c.contract_id, (SELECT ct_lease.id FROM contracts ct_lease WHERE ct_lease.lease_id = c.lease_id ORDER BY ct_lease.id LIMIT 1))
JOIN ledger_entries le ON le.region_id = sqlc.arg(region_id)::text AND le.seq = c.ledger_seq
WHERE COALESCE(l.wallet_id, ct.wallet_id) = sqlc.arg(wallet_id)::text
  AND COALESCE(l.region_id, ct.region_id) = sqlc.arg(region_id)::text
  AND c.currency = sqlc.arg(currency)::text
  AND le.created_at >= sqlc.arg(from_at)::timestamptz
  AND le.created_at < sqlc.arg(to_at)::timestamptz
GROUP BY ub.charge_id
ORDER BY ub.charge_id;

-- name: GetAccountOpeningRow :one
SELECT id, amount::text AS amount, currency, ledger_seq, created_at
FROM wallet_topups
WHERE wallet_id = sqlc.arg(wallet_id)::text
  AND region_id = sqlc.arg(region_id)::text
  AND kind = 'opening';
