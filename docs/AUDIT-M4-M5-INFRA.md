# Audit M4/M5 production infrastructure follow-ups

Status (2026-12-22): the **code portions** of both audit findings are
implemented in this repository; the production infrastructure/owner launch
gates below remain open. Dev-only deployments still need explicit dev
configuration (see each section).

## M4 — frps per-node credentials and customDomains authorization

**Implemented code:**

1. **Per-node credential broker** — migration `0036_node_tunnel_credentials.sql`
   adds `node_tunnel_credentials` (one row per node: SHA-256 token hash,
   `credential_version`, `issued_at`, `revoked_at`). The mTLS node control
   channel exposes `POST /node/v1/tunnel-credential` (identity from the
   verified client certificate, no body fields); it issues/rotates a
   `qft_<32 random bytes>` token, stores only its SHA-256 hash, returns the
   plaintext once with `Cache-Control: no-store`, refuses disabled nodes, and
   writes an audit row without the token/hash. `RetireNode` revokes the
   credential in the same retirement transaction; an explicit revoke path is
   idempotent and audited.
2. **Node agent broker mode** — with `NODE_TUNNEL_CREDENTIAL_BROKER=true`
   (`cmd/nodeagent`), nodeagent requests a fresh credential at startup,
   writes the frpc config (0600) carrying the credential in `metadatas` and no
   shared frps token, and uses the node mTLS certificate/key
   (`NODE_TUNNEL_CLIENT_CERT_FILE`/`KEY_FILE`, defaulting to
   `NODE_CERT_FILE`/`NODE_KEY_FILE`) on `transport.tls`. A nodeagent restart
   rotates the credential. The `qft_` prefix is redacted from logs/SI-10.
3. **frps authorization plugin** — `internal/frpsauth` + `cmd/frps-plugin`
   implement the frp v0.72.1 native JSON HTTP plugin (`Login`, `NewProxy`,
   `Ping`). It verifies the per-node metadata token hash against an active,
   non-disabled DB credential (fail-closed on DB errors), authorizes only
   `https` proxies whose `customDomains` exactly match live leases
   (`provisioning/active/expiring/terminating/suspended`) or active pool
   deployments assigned to that node, rejects subdomain/other-domain claims,
   and re-validates on `Ping` so a revoked or rotated token drops the live
   frpc session on the next heartbeat. The plugin listens on loopback only
   and never logs token values.
4. **frps wiring example** — `deploy/prod/frps/frps.example.toml` configures
   frps with an empty token auth (no shared secret), TLS client certificates
   required (`transport.tls.trustedCaFile`), stable server cert/key, and the
   plugin with `ops = ["Login", "NewProxy", "Ping"]`. This works around frp
   v0.72.1's single-token auth model, where the control-channel encryption key
   is derived from the one configured token: with an empty token on both sides
   the control channel still runs inside TLS, the node mTLS certificate
   authenticates the transport, and the plugin binds each connection to its
   per-node credential.

**Production launch gates (not implemented here — owner infra):**

- At least two frps instances per region behind DNS failover (the code is
  single-frps ready; fleet orchestration is operator infrastructure).
- Replace the dev auto-generated link certificate with a stable CA-issued
  frps certificate and provision/rotate node mTLS certificates.
- Point the plugin at a read-only control-plane DB role (least privilege) and
  deploy `cmd/frps-plugin` beside each frps instance.
- Real frps/frpc container e2e for the plugin + broker path; the dev
  `docker-compose.yml`/`deploy/dev/frps/frps.toml` intentionally remain the
  shared-dev-token single-tenant setup and must not be treated as production.

## M5 — Webhook signing secrets envelope-encrypted at rest

**Implemented code (dev-only local key provider):**

1. **Schema** — migration `0037_webhook_secret_envelope.sql` removes the
   plaintext `webhook_subscriptions.secret_key` column and adds
   `secret_ciphertext`, `secret_wrapped_key`, `secret_key_id`,
   `secret_key_version` plus non-empty/length checks and a rotation index.
   Existing pre-launch rows cannot be encrypted in SQL (no key is available
   to the migration), so the migration drops existing subscriptions and
   deliveries; agents must re-create them to receive a fresh show-once
   secret. (Clean pre-launch break; recorded in DECISIONS.)
2. **Encryption seam** — `internal/secretenc` defines
   `Encrypter` / `Decrypter` / `Cipher` interfaces and `Encrypted` envelopes.
   `LocalKeyCipher` is the explicit **dev-only** local key-file provider:
   each secret gets a fresh 32-byte DEK encrypted with AES-256-GCM, the DEK
   is AES-256-GCM wrapped under the active 32-byte KEK, and the key ring is a
   `dev_only=true` JSON file that must be mode `0600` (rejecting symlinks on
   Unix, non-regular files, unknown fields, duplicate/unknown keys and
   keyring trailing data). Production KMS/HSM plugs in behind the same
   interface; there is no plaintext or auto-generated fallback.
3. **Create/decrypt paths** — the API constructs `WebhookService` with only
   an `Encrypter`; `CreateSubscription` stores `secret_hash` plus the
   envelope and returns the plaintext `whsec_` secret once. The worker
   constructs it with the `Cipher`; delivery decrypts only in `deliverOne`,
   immediately before HMAC computation, and clears the plaintext buffer right
   after signing. The DB and `ListActiveWebhookSubscriptions` never select a
   plaintext secret; list/revoke/API/event/audit responses remain secret-free
   (except the one creation response, redacted from idempotency replay).
4. **Rotation/re-encryption + audit** — `WebhookService.ReencryptSecrets`
   (run under the worker's advisory lock each webhook tick) scans rows whose
   KEK id/version differs from the active key, decrypts, re-encrypts under
   the active key, and updates with a guarded `WHERE old key` predicate so a
   concurrent rotation cannot overwrite a newer envelope. Failed decrypts
   are skipped, logged with a fixed reason only (never ciphertext/plaintext),
   and written to `audit_log` as `webhook.secret_decrypt_failed` (agent-scoped
   when the subscription exists); delivery decrypt failures mark the delivery
   failed closed with the same audit/log and no outbound HTTP. To rotate:
   add a new key version alongside the old one in the key file, make it
   active, restart API/worker; after the worker re-encrypts all rows (and
   delivery confirms), remove the old key.
5. **Configuration** — `WEBHOOK_SECRET_KEY_FILE` points at the dev-only key
   file for both `api` and `worker`; both fail closed when it is missing or
   invalid. Generate one with `go run ./cmd/webhook-keygen -out <path>
   -id whk-dev -version 1` (0600, refuses overwrite); never commit it.
   `docker-compose.yml` currently has no api/worker service; when adding
   them, mount a generated dev key file (or later a KMS provider).

**Production launch gates (owner/KMS/IAM):**

- Replace `LocalKeyCipher` with a KMS/HSM envelope provider whose key is
  separate from the platform contract-signing key (§12.2), and limit decrypt
  permission to the worker role (the API process only receives an
  `Encrypter`).
- Define KMS key rotation/re-wrapping ownership and IAM policy; the local key
  file provider must never be used in production.
- Run the rotation/decrypt-failure drills against the production provider and
  keep the existing SSRF protections (HTTPS-only, public-IP pinning at dial,
  no redirects, no env proxy) unchanged.
