# Database roles (audit M6)

The default single `DATABASE_URL` role owns the tables and can drop the ledger
immutability trigger. Production must split migration/owner and application
roles:

1. **Migration/owner role** (used by `goose`, never by `api`/`worker` in
   production): owns all tables, runs migrations, owns `ledger_entries` and its
   immutability triggers.
2. **Application role**: migration `0018_ledger_roles.sql` creates the
   `NOLOGIN` group role `lease_app` with:
   - `SELECT, INSERT, UPDATE, DELETE` on business tables and default privileges
     for future tables,
   - only `SELECT, INSERT` on `ledger_entries` (`UPDATE`, `DELETE`, `TRUNCATE`
     revoked, `PUBLIC` privileges revoked),
   - only `SELECT, INSERT` on the append-only B5 trail tables
     `board_changes` and `route_changes` (`UPDATE`, `DELETE`, `TRUNCATE`
     revoked; their row/statement triggers also call `reject_change()`), and
     never on `model_checks`/`perf_samples` past append-only INSERTs,
   - no ownership of any table, so it cannot `DROP TRIGGER`, `ALTER TABLE` or
     rewrite ledger or trail history.

Create a login user for the API/worker and grant it the group role:

```sql
CREATE LOGIN lease_runtime LOGIN PASSWORD '<strong-random-password>';
GRANT lease_app TO lease_runtime;
```

Point `DATABASE_URL` for `cmd/api` and `cmd/worker` at `lease_runtime`, and run
migrations with the owner role's URL only.

The worker also runs `ledger.verify` (`LEDGER_VERIFY_INTERVAL`, default 1h,
advisory lock `worker:ledger.verify`) which re-verifies every region's hash
chain from genesis to tail without locking ledger rows and logs
`ALERT ledger chain verification FAILED` with region/tail/error when a break is
detected. This is the detection half of M6; role separation is the prevention
half.
