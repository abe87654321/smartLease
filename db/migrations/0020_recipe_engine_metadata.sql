-- +goose Up
-- B0-05 (C-4): recipes are engine image + version, and every benchmark pins
-- the recipe's engine version and its measurement method (DESIGN.md §0.1
-- C-4, §4.1, §4.5). Benchmarks previously existed only as in-memory catalog
-- seed data; 0020 persists them so performance citations are auditable.
ALTER TABLE recipes ADD COLUMN engine_image text NOT NULL DEFAULT 'vllm/vllm-openai', ADD COLUMN engine_version text NOT NULL DEFAULT '0.11.0';
CREATE TABLE benchmarks (id text PRIMARY KEY, node_class text NOT NULL, recipe_id text NOT NULL, engine_version text NOT NULL, method text NOT NULL, ctx_in int NOT NULL, decode_tok_s numeric, ttft_ms numeric, measured_at timestamptz NOT NULL);

-- +goose Down
DROP TABLE benchmarks;
ALTER TABLE recipes DROP COLUMN engine_image, DROP COLUMN engine_version;
