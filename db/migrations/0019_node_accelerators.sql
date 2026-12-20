-- +goose Up
-- B0-02 (C-2): structured accelerator inventory per node class (DESIGN.md
-- §4.5). Every node class declares its accelerators; the fit check sizes
-- per-card memory by tensor-parallel degree. The seed node classes are the
-- same hardware as the in-memory catalog seed (gb10 128 GB unified, l40s
-- 48 GB); inventory rows are added as product inventory is confirmed.
CREATE TABLE node_accelerators (node_class text NOT NULL, model text NOT NULL, count int NOT NULL CHECK (count > 0), vram_gb_per_card int NOT NULL CHECK (vram_gb_per_card > 0), power_w int NOT NULL DEFAULT 0 CHECK (power_w >= 0), interconnect text NOT NULL, PRIMARY KEY (node_class, model));

-- +goose Down
DROP TABLE node_accelerators;
