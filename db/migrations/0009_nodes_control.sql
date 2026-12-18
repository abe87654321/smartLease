-- +goose Up
-- +goose StatementBegin
ALTER TABLE nodes
    ADD CONSTRAINT nodes_status_check
    CHECK (status IN ('available', 'assigned', 'active', 'offline', 'disabled'));

-- One certificate fingerprint maps to at most one node identity.
CREATE UNIQUE INDEX nodes_cert_fp_key ON nodes (cert_fp);
CREATE INDEX nodes_region_class_status_idx ON nodes (region_id, node_class, status);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS nodes_region_class_status_idx;
DROP INDEX IF EXISTS nodes_cert_fp_key;
ALTER TABLE nodes DROP CONSTRAINT IF EXISTS nodes_status_check;
-- +goose StatementEnd
