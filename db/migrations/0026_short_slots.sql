-- +goose Up
-- +goose StatementBegin
-- B3-05 (v1.2 Tier 3): short-slot whole-node rentals on the lessor sale
-- calendar (DESIGN 9.3, IMPLEMENTATION 6.15). leases.period_hours carries the
-- slot length in whole hours for short-slot leases (NULL = day-based lease).
-- The period_days column keeps ceil(period_hours/24) >= 1 on slot rows, so
-- every pre-existing period_days >= 1 CHECK and consumer (holds from 0008,
-- the lease renewal checks, UpdateLeaseRenewed) is untouched. The slot window
-- itself is pinned by the signed contract term (lease-contract/1.3) and by
-- period_start/period_end.
ALTER TABLE leases ADD COLUMN period_hours int
  CHECK (period_hours IS NULL OR period_hours >= 1);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- 0025 and earlier cannot represent slot leases: a database that already has
-- period_hours rows must be backfilled/reconciled manually before down.
ALTER TABLE leases DROP COLUMN period_hours;
-- +goose StatementEnd
