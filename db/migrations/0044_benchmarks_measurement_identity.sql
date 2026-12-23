-- +goose Up
-- +goose StatementBegin
-- Benchmarks uniqueness (B0 deferred follow-up): one row per identical
-- measurement identity (node class, recipe, engine image+version, method,
-- context length, source, node, measured_at). Append-only corrections stay
-- legal because a correction is a NEW row with a newer measured_at; seed
-- re-imports and duplicate submissions at the same measured_at collide.
CREATE UNIQUE INDEX benchmarks_measurement_identity_idx ON benchmarks (
    node_class, recipe_id, engine_image, engine_version, method, ctx_in,
    source, COALESCE(node_id, ''), measured_at
);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS benchmarks_measurement_identity_idx;
-- +goose StatementEnd
