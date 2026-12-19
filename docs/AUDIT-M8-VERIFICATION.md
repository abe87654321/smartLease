# Audit M8 verification & process gate

Audit finding M8: integration/e2e suites were never run locally and prior
security reviews were skipped or performed by a small local model. This file
records the concrete verification process and the parts that require external
CI / repository administration.

## Required gate (must pass before any task is declared done)

1. `make gen` is clean (no generated diffs).
2. `make lint` includes `gofmt`, `go vet`, `staticcheck`, `govulncheck`, Redocly.
3. `make test` (unit), `make test-sec` (SI security suite), and
   `make test-int` (Postgres testcontainers integration/e2e).
4. CI workflow `.github/workflows/ci.yml` runs `make check` on `main` pushes and
   PRs. **Repository setting (owner action, not representable in git):** make
   the `check` job a required status check on `main` so a red run blocks merge.
5. The full `make check` must have a green run on the current `main` commit
   before trusting A1/A2 acceptance claims.

## What was verified in the audit-fix session (local Windows host)

- Go 1.26.12 available; Docker/Postgres is **not** available on this host, so
  `make test-int` / e2e execution cannot run locally.
- Verified locally: unit tests (`go test -skip '^Test(Int_|Sec_)' ./...`),
  security suite (`go test -run '^TestSec_' ./tests/security/...`), `go vet`,
  `staticcheck`, `govulncheck`, `gofmt`, and compile checks
  (`go test -run '^$' ./...`) for every integration/e2e package.
- Still requires external CI execution/green run: all `TestInt_*` suites
  (Postgres, testcontainers, binary-level e2e).

## Security review focus on current main

Re-run the `security-reviewer` subagent (stronger model, not a small local
model) on the diffs touching:

- `internal/auth` (host-bound signature v2, PUBLIC_API_HOST, nonce order/GC)
- `internal/lease` (cap reason allow-list, approved MTD ceiling)
- `internal/billing` (caps monthly query, usage ingest, credits excluded)
- `internal/endpointkeys` (`ip_allow` rejection, show-once/hash storage)
- `internal/approval` (confirmation/human token binding)
- `nodeagent/gateway` (streaming metering, fail-closed missing usage, limits)

Each finding is tracked in `docs/PROGRESS.md` as `AUDIT-*`; none may be
declared done on a red CI run.
