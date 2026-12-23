-- +goose Up
-- +goose StatementBegin
-- B5-15 model checks: one append-only row per check run for a pool
-- deployment (docs/PERFORMANCE-BILLBOARD-BUILD.md Appendix B, 0035 in the
-- build file; renumbered to 0038 because 0035-0037 were already taken).
CREATE TABLE model_checks (
  id            bigserial PRIMARY KEY,
  deployment_id text NOT NULL REFERENCES pool_deployments,
  offer_id      text NOT NULL,
  recipe_id     text NOT NULL,
  test_version  text NOT NULL,
  result        text NOT NULL CHECK (result IN ('pass','fail','inconclusive')),
  scores        jsonb NOT NULL,
  checked_at    timestamptz NOT NULL
);
CREATE INDEX model_checks_latest_idx ON model_checks (deployment_id, checked_at DESC);
CREATE TRIGGER model_checks_no_change BEFORE UPDATE OR DELETE ON model_checks
FOR EACH ROW EXECUTE FUNCTION reject_change();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS model_checks;
-- +goose StatementEnd
