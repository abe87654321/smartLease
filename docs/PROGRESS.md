# Progress

| Task | Status | Notes |
|---|---|---|
| A0-01 | done (9d85963) | repo skeleton, Makefile targets, docker-compose (postgres 16), CI workflow running `make check`; `make check` green on empty project |
| A0-02 | done (92c50dd) | `internal/money` (ISO 4217 allow-list, exact decimal Amount, canonical JSON, currency guards) + `internal/region` (region registry, currency/timezone rules, region-bound Money, mismatch errors); unit tests + SI-1/SI-14 security tests; security-reviewer PASS. Deferred low notes for later: region.Money wire JSON, arithmetic numeric(20,6) bounds, invalid-amount String behavior, SI-1 cross-package type check |

Statuses: todo · in-progress · blocked (say why) · done (commit hash)
