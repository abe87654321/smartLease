# Audit M4/M5 production infrastructure follow-ups

These two audit findings are acknowledged infrastructure/owner-decision items
tied to `docs/IMPLEMENTATION.md` §12. They are intentionally not papered over
with a fake implementation in the audit-fix session; the current dev-only
behavior stays explicit and the production requirements are recorded here.

## M4 — frps shared token / arbitrary customDomains claim

**Current dev-only state:** `docker-compose.yml` + `deploy/dev/frps/frps.toml`
use one shared `FRP_DEV_TOKEN`; any holder can register any `customDomain`.
TLS privacy is still preserved (frps routes by SNI only and TLS terminates at
the per-lease gateway certificate), but a rogue node could claim another
lease's domain first.

**Production requirement (not yet implemented — needs owner infra):**

1. Per-node frp credentials issued by the platform (one token or mTLS
   identity per node; no shared dev token). Deliver via the node credential
   broker and support revocation.
2. An frps server plugin (or equivalent auth hook) that authorizes each
   `customDomains` registration against the node's assigned lease(s) from the
   control plane, rejecting claims for domains not assigned to that node.
3. At least two frps instances per region behind DNS failover (launch gate).
4. Replace the dev auto-generated link certificate with a stable CA-issued
   frps certificate; platform-generated frpc configs already require
   `trustedCaFile`/`useSystemCa` verification.

Until (1)–(2) exist, treat frps as a dev/test-only single-tenant deployment.

## M5 — Webhook signing secrets stored retrievably in the DB

**Current state:** `webhook_subscriptions.secret_key bytea` stores the HMAC
signing secret retrievably so the worker can sign deliveries; secret plaintext
is shown once at creation (`whsec_...`), only `secret_hash` is used for
lookup/redaction, and API/event/audit responses never return it. A DB copy
still lets an attacker forge webhook signatures to users' agents.

**Production requirement (not yet implemented — needs KMS owner decision):**

1. Envelope-encrypt `secret_key` with a KMS key **separate** from the platform
   signing key (`§12.2`): store ciphertext + key id/version (or wrapped data
   key), never raw secret bytes.
2. Keep `secret_hash` for O(1) identification/redaction; decrypt only in the
   webhook delivery worker immediately before HMAC computation, zeroing
   plaintext buffers after use where the runtime permits.
3. Provide key rotation/re-encryption migration path and audit of decrypt
   failures (without logging ciphertext/plaintext).
4. Ensure the webhook signing key's IAM/KMS permissions are limited to the
   worker role (not the API read path if avoidable).

The existing SSRF protections (HTTPS-only, public-IP pinning at dial,
no redirects, no env proxy) remain independent of this at-rest encryption
gap and stay enforced.
