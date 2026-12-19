# Audit fixes design (2026-12-19)

Source: `docs/smartLease-audit-2026-12-19.md` (findings H1–H3, M1–M8, L1–L5).

## Intent

Close every actionable finding from the 2026-12-19 audit, in the audit's
recommended order, without inventing infrastructure or owner decisions that
remain open in `docs/IMPLEMENTATION.md` §12.

## Scope decisions (approved 2026-12-19)

- Process all implementable findings in recommended order:
  H1 → H2 → M2/M3 → M8 → H3+M1+L3 → M6/M7/L1/L2 → M4/M5 records → L4/L5.
- **M2:** monthly spend cap counts actual consumption only (`rental_hour` +
  `usage`); credits/refunds do not consume cap headroom.
- **M1:** reject non-empty `ip_allow` with a clear validation error until
  PROXY-protocol enforcement exists; keep the field additive-only in OpenAPI.
- **H3:** wire existing mcp/gateway/tunnel components into a real nodeagent
  mode and add a binary-level e2e (CI-gated); per-lease certificate issuance
  remains pluggable pending the §12.1 CA/domain owner decision, and PROGRESS
  marks A1-12/13/14 as library-done / full integration pending where true.

## Non-goals

- No production frps fleet, KMS/HSM, payment rails, or CA/domain decisions.
- M4 (per-node frp credentials + `customDomains` authorization plugin) and M5
  (webhook secret KMS envelope encryption) are production-infrastructure
  items tied to §12 decisions: document precise follow-up and keep the known
  risk explicit rather than building a fake KMS.
- M8: local Docker/Postgres is unavailable; record CI gates honestly and make
  required-check/process notes concrete. Do not claim CI is green from here.

## Constraints

- Behaviour changes stay additive on `/v1` wire shapes (OpenAPI additive only);
  internal signature protocol moves to v2 with host binding.
- Money stays exact decimal; security invariants SI-1..SI-24 stay enforced.
- Every task keeps unit + security tests green locally; integration/e2e tests
  compile and run under `make test-int` in CI.
- No new dependencies without a DECISIONS.md entry.
- Each finding is its own commit with `AUDIT-<ID>: ...` message; PROGRESS and
  DECISIONS updated per finding.
