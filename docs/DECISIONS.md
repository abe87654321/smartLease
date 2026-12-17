# Decisions log

Record every deviation from DESIGN.md / IMPLEMENTATION.md, every new dependency, and every answer to an open question (IMPLEMENTATION.md §12).

| Date | Decision | Reason | Who |
|---|---|---|---|
| 2026-12-16 | Stack: Go + PostgreSQL + frp + vLLM (IMPLEMENTATION.md §2) | single toolchain, money-safe transactions | owner |
| 2026-12-16 | `go.mod` uses Go 1.26.0 and `github.com/shopspring/decimal v1.6.0` (both within IMPLEMENTATION.md §2) | pinned tools and decimal library require Go >= 1.26; exact decimal money arithmetic | agent |
| 2026-12-17 | Added `pgx/v5 v5.13.0`, `goose/v3 v3.30.2`, `testcontainers-go v0.45.0` (+ postgres module) per IMPLEMENTATION.md §2 | typed Postgres access, migrations, integration test Postgres container | agent |
