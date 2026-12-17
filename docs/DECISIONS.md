# Decisions log

Record every deviation from DESIGN.md / IMPLEMENTATION.md, every new dependency, and every answer to an open question (IMPLEMENTATION.md §12).

| Date | Decision | Reason | Who |
|---|---|---|---|
| 2026-12-16 | Stack: Go + PostgreSQL + frp + vLLM (IMPLEMENTATION.md §2) | single toolchain, money-safe transactions | owner |
| 2026-12-16 | `go.mod` uses Go 1.26.0 and `github.com/shopspring/decimal v1.6.0` (both within IMPLEMENTATION.md §2) | pinned tools and decimal library require Go >= 1.26; exact decimal money arithmetic | agent |
