-- +goose Up
-- +goose StatementBegin
-- B4-02 (v1.2 Tier 4): strategy router and session routing
-- (IMPLEMENTATION §6.18, DESIGN §0.4 Tier 4, decision D2: session-sticky).
--
-- The session's deployment is selected by the strategy router at creation
-- (admission first, then the pinned strategy ranking). The selection is
-- session-sticky for the TTL, so the session records HOW it was routed:
--
-- 1) token_sessions.strategy: the strategy that selected this session's
--    deployment (the client choice, or the default 'cheapest'). The CHECK
--    pins the §6.18 vocabulary; a future strategy adds a migration (the
--    session snapshot is append-only evidence, like the ledger — no
--    back-fill of how old sessions were routed is attempted).
-- 2) token_sessions.score_components / .reasons: the exact-decimal top-3
--    score snapshot and the server-built degradation notes from the
--    selection (JSONB, nullable — a pre-0029 session has neither). They
--    carry no key material (hard rule 6): deployment ids, exact decimal
--    strings and server templates only, and they feed the later comparison
--    reports (B4-03).
ALTER TABLE token_sessions ADD COLUMN strategy text NOT NULL DEFAULT 'cheapest';
ALTER TABLE token_sessions ADD CONSTRAINT token_sessions_strategy_check
  CHECK (strategy IN ('cheapest','best_value','strongest'));
ALTER TABLE token_sessions ADD COLUMN score_components jsonb;
ALTER TABLE token_sessions ADD COLUMN reasons jsonb;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse 0029: drop the routing snapshot. The columns are display/report
-- evidence only (the session's deployment is unchanged), so a plain drop is
-- safe on a fresh down; live deployments must have migrated away first.
ALTER TABLE token_sessions DROP CONSTRAINT IF EXISTS token_sessions_strategy_check;
ALTER TABLE token_sessions DROP COLUMN IF EXISTS strategy;
ALTER TABLE token_sessions DROP COLUMN IF EXISTS score_components;
ALTER TABLE token_sessions DROP COLUMN IF EXISTS reasons;
-- +goose StatementEnd
