-- +goose Up
-- B0-06 (C-1): leases can be suspended by the lessee (DESIGN.md §0.1 C-1,
-- §4.2, §4.3). A suspended lease keeps its hold and bills the signed
-- pricing.retention rate until it resumes, is cancelled, or expires out of
-- its suspension window (suspend_release_at), after which lease.timers
-- terminates it via suspend_expired.
ALTER TABLE leases DROP CONSTRAINT leases_state_check;
ALTER TABLE leases ADD CONSTRAINT leases_state_check CHECK (state IN ('draft','signed','provisioning','active','expiring','suspended','terminating','terminated','failed'));
ALTER TABLE leases ADD COLUMN suspended_at timestamptz, ADD COLUMN suspend_release_at timestamptz;
CREATE INDEX leases_state_suspend_release_idx ON leases (state, suspend_release_at);

-- +goose Down
DROP INDEX leases_state_suspend_release_idx;
ALTER TABLE leases DROP COLUMN suspended_at, DROP COLUMN suspend_release_at;
ALTER TABLE leases DROP CONSTRAINT leases_state_check;
ALTER TABLE leases ADD CONSTRAINT leases_state_check CHECK (state IN ('draft','signed','provisioning','active','expiring','terminating','terminated','failed'));
