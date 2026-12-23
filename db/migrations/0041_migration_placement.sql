-- +goose Up
-- +goose StatementBegin
-- Accepting/performing migration placement onto an offered same-region target
-- node: track when an offer was accepted/placed so a placed offer is never
-- applied twice.
ALTER TABLE migration_offers
    ADD COLUMN accepted_at timestamptz,
    ADD COLUMN placed_at timestamptz,
    ADD CONSTRAINT migration_offers_placed_check CHECK (
        (placed_at IS NULL AND accepted_at IS NULL)
        OR (placed_at IS NOT NULL AND accepted_at IS NOT NULL AND placed_at >= accepted_at)
    );
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE migration_offers
    DROP CONSTRAINT IF EXISTS migration_offers_placed_check,
    DROP COLUMN IF EXISTS placed_at,
    DROP COLUMN IF EXISTS accepted_at;
-- +goose StatementEnd
