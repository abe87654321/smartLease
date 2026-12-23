package tests

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

func TestInt_Migrations0001UpDown(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}

	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	dir := filepath.Join("..", "db", "migrations")

	expectedTables := []string{
		"regions",
		"users",
		"passkeys",
		"wallets",
		"agents",
		"device_requests",
		"access_tokens",
		"refresh_tokens",
		"request_nonces",
		"audit_log",
		"policies",
		"events",
		"idempotency",
		"policy_proposals",
		"confirmations",
		"human_tokens",
		"nodes",
		"recipes",
		"leases",
		"contracts",
		"holds",
		"charges",
		"endpoint_keys",
		"ledger_entries",
		"wallet_topups",
		"usage_batches",
		"contract_proposals",
		"sla_samples",
		"webhook_subscriptions",
		"webhook_deliveries",
		"maintenance_windows",
		"region_maintenance_blackouts",
		"sla_period_settlements",
		"sla_evaluation_state",
		"migration_offers",
		"node_accelerators",
		"benchmarks",
		"pool_deployments",
		"token_sessions",
		"plan_quotas",
		"plan_guarantee_credits",
		"user_roles",
		"lessor_profiles",
		"node_availability",
		"lessor_reputation_events",
		"lessor_accounts",
		"payouts",
		"node_retirements",
		"benchmark_submissions",
		"market_price_refs",
		"node_claim_codes",
		"gateway_outcomes",
		"perf_samples",
		"deployment_health",
		"board_snapshots",
		"board_state",
		"board_changes",
		"route_preferences",
		"route_changes",
		"recovery_codes",
		"node_tunnel_credentials",
		"model_checks",
	}

	// Migrate to 0002, seed a pre-0003 refresh token with broader access-token
	// scopes, then run 0003 to verify the scope backfill.
	if err := goose.UpToContext(ctx, db, dir, 2); err != nil {
		t.Fatalf("goose up to 2: %v", err)
	}
	mustExec(t, ctx, db, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES ('cn-bf', 'CNY', 'Asia/Shanghai', 'CN', true)`)
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_bf', now())`)
	mustExec(t, ctx, db, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ('w_bf', 'u_bf', 'cn-bf', 'CNY', 0, 0)`)
	mustExec(t, ctx, db, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ('ag_bf', 'w_bf', 'agent', '\x00', 'ed25519:00000000', 'active', now())`)
	mustExec(t, ctx, db, `INSERT INTO access_tokens (token_hash, agent_id, scopes, expires_at) VALUES ('\x0a', 'ag_bf', ARRAY['read','lease'], now() + interval '1 hour')`)
	mustExec(t, ctx, db, `INSERT INTO refresh_tokens (token_hash, agent_id, family_id, expires_at) VALUES ('\x0b', 'ag_bf', 'rf_bf', now() + interval '30 days')`)

	// B1-02 backfill smoke: stage at 0021 (pre-token-flow) with a legacy
	// lease chain — contracts has no kind/wallet/agent/region columns yet —
	// then let 0022 apply and backfill the owner columns from the lease.
	if err := goose.UpToContext(ctx, db, dir, 21); err != nil {
		t.Fatalf("goose up to 21: %v", err)
	}
	mustExec(t, ctx, db, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true)`)
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_1', now())`)
	mustExec(t, ctx, db, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ('w_1', 'u_1', 'cn-gd', 'CNY', 100, 10)`)
	mustExec(t, ctx, db, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ('ag_1', 'w_1', 'agent', '\x00', 'ed25519:00000000', 'active', now())`)
	mustExec(t, ctx, db, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status) VALUES ('nd_1', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'cert-fp', 'active')`)
	mustExec(t, ctx, db, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end) VALUES ('ls_1', 'w_1', 'ag_1', 'cn-gd', 'nd_1', 'signed', now(), now() + interval '1 day')`)
	mustExec(t, ctx, db, `INSERT INTO contracts (id, lease_id, body, body_hash) VALUES ('ct_1', 'ls_1', '{}', '\x00')`)

	if err := goose.UpContext(ctx, db, dir); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	var backfilledText string
	if err := db.QueryRowContext(ctx, `SELECT array_to_string(scopes, ',') FROM refresh_tokens WHERE token_hash = '\x0b'`).Scan(&backfilledText); err != nil {
		t.Fatalf("query backfilled refresh scopes: %v", err)
	}
	if backfilledText != "read,lease" {
		t.Fatalf("backfilled refresh scopes = %q, want read,lease", backfilledText)
	}
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, true)
	}
	// Audit M6: application role lease_app may read/insert the ledger but must
	// not be able to update/delete/truncate it or own/drop its trigger.
	var canSelect, canInsert, canUpdate, canDelete, canTruncate, isOwner bool
	if err := db.QueryRowContext(ctx, `SELECT
		has_table_privilege('lease_app','ledger_entries','SELECT'),
		has_table_privilege('lease_app','ledger_entries','INSERT'),
		has_table_privilege('lease_app','ledger_entries','UPDATE'),
		has_table_privilege('lease_app','ledger_entries','DELETE'),
		has_table_privilege('lease_app','ledger_entries','TRUNCATE'),
		EXISTS (SELECT 1 FROM pg_tables WHERE schemaname='public' AND tablename='ledger_entries' AND tableowner='lease_app')`).
		Scan(&canSelect, &canInsert, &canUpdate, &canDelete, &canTruncate, &isOwner); err != nil {
		t.Fatalf("check lease_app ledger privileges: %v", err)
	}
	if !canSelect || !canInsert || canUpdate || canDelete || canTruncate || isOwner {
		t.Fatalf("lease_app ledger privileges select=%v insert=%v update=%v delete=%v truncate=%v owner=%v",
			canSelect, canInsert, canUpdate, canDelete, canTruncate, isOwner)
	}

	// Smoke-test the schema constraints that protect money and auth state.
	// cn-gd/u_1/w_1/ag_1/nd_1/ls_1/ct_1 were staged at 0021 above so the 0022
	// backfill is exercised; only the negative cases are seeded here.
	if _, err := db.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ('w_2', 'u_1', 'cn-gd', 'CNY', -1, 0)`); err == nil {
		t.Fatal("negative wallet balance was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ('ag_2', 'w_1', 'agent', '\x00', 'ed25519:00000000', 'bogus', now())`); err == nil {
		t.Fatal("invalid agent status was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO refresh_tokens (token_hash, agent_id, family_id, expires_at) VALUES ('\x01', 'ag_1', 'rf_1', now())`)
	var refreshScopes string
	if err := db.QueryRowContext(ctx, `SELECT array_to_string(scopes, ',') FROM refresh_tokens WHERE token_hash = '\x01'`).Scan(&refreshScopes); err != nil {
		t.Fatalf("query refresh scopes: %v", err)
	}
	if refreshScopes != "read" {
		t.Fatalf("refresh scopes default = %v, want [read]", refreshScopes)
	}
	mustExec(t, ctx, db, `INSERT INTO events (wallet_id, agent_id, type, payload, created_at) VALUES ('w_1', 'ag_1', 'agent.frozen', '{"reason":"REFRESH_REUSE"}', now())`)

	// A1-01 schema: approvals, nodes, leases and billing constraints.
	mustExec(t, ctx, db, `INSERT INTO policy_proposals (id, agent_id, body, status, created_at, expires_at) VALUES ('pp_1', 'ag_1', '{}', 'pending', now(), now() + interval '10 minutes')`)
	mustExec(t, ctx, db, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at) VALUES ('cf_1', 'ag_1', 'create_lease', '{}', '\x00', 'pending', now() + interval '10 minutes', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at) VALUES ('cf_bad', 'ag_1', 'bogus', '{}', '\x00', 'pending', now(), now())`); err == nil {
		t.Fatal("invalid confirmation kind was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at) VALUES ('\x10', 'cf_1', 'u_1', now() + interval '15 minutes')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status) VALUES ('nd_bad', 'cn-gd', 'dgx-spark-128g', 'same_city', 'bogus', 'cert-fp', 'active')`); err == nil {
		t.Fatal("invalid node trust was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status) VALUES ('nd_bad_status', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'cert-fp-2', 'bogus')`); err == nil {
		t.Fatal("invalid node status was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status) VALUES ('nd_dup_cert', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'cert-fp', 'available')`); err == nil {
		t.Fatal("duplicate node cert_fp was accepted, want UNIQUE violation")
	}
	// B0-02 schema: structured accelerator inventory (C-2, DESIGN §4.5).
	mustExec(t, ctx, db, `INSERT INTO node_accelerators (node_class, model, count, vram_gb_per_card, power_w, interconnect) VALUES ('dgx-spark-128g', 'gb10', 1, 128, 0, 'unified')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO node_accelerators (node_class, model, count, vram_gb_per_card, power_w, interconnect) VALUES ('l40s-48g', 'l40s', 0, 48, 350, 'pcie')`); err == nil {
		t.Fatal("node_accelerators row with count = 0 was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_accelerators (node_class, model, count, vram_gb_per_card, power_w, interconnect) VALUES ('l40s-48g', 'l40s', 1, 0, 350, 'pcie')`); err == nil {
		t.Fatal("node_accelerators row with vram_gb_per_card = 0 was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_accelerators (node_class, model, count, vram_gb_per_card, power_w, interconnect) VALUES ('l40s-48g', 'l40s', 1, 48, -1, 'pcie')`); err == nil {
		t.Fatal("node_accelerators row with negative power_w was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_accelerators (node_class, model, count, vram_gb_per_card, power_w, interconnect) VALUES ('dgx-spark-128g', 'gb10', 1, 128, 0, 'unified')`); err == nil {
		t.Fatal("duplicate node_accelerators (node_class, model) row was accepted, want PRIMARY KEY violation")
	}

	mustExec(t, ctx, db, `INSERT INTO recipes (id, model, quant, engine, params, mem_required_gb) VALUES ('rc_1', 'DeepSeek-V4.1-Flash', 'fp8', 'vllm', '{}', 110)`)
	// B0-05 schema: C-4 engine pinning on recipes (defaults backfill existing
	// rows) and the persisted benchmarks table.
	var defImage, defVersion string
	if err := db.QueryRowContext(ctx, `SELECT engine_image, engine_version FROM recipes WHERE id = 'rc_1'`).Scan(&defImage, &defVersion); err != nil {
		t.Fatalf("query recipe engine defaults: %v", err)
	}
	if defImage != "vllm/vllm-openai" || defVersion != "0.11.0" {
		t.Fatalf("recipe engine defaults = %q/%q, want vllm/vllm-openai/0.11.0", defImage, defVersion)
	}
	mustExec(t, ctx, db, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at) VALUES ('bm_1', 'dgx-spark-128g', 'rc_1', '0.11.0', 'vllm-bench-serving', 300000, 52, 1500, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at) VALUES ('bm_1', 'dgx-spark-128g', 'rc_1', '0.11.0', 'vllm-bench-serving', 300000, 52, 1500, now())`); err == nil {
		t.Fatal("duplicate benchmark id was accepted, want PRIMARY KEY violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_version, ctx_in, decode_tok_s, ttft_ms, measured_at) VALUES ('bm_nomethod', 'dgx-spark-128g', 'rc_1', '0.11.0', 300000, 52, 1500, now())`); err == nil {
		t.Fatal("benchmark row without method was accepted, want NOT NULL violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO benchmarks (id, node_class, recipe_id, method, ctx_in, decode_tok_s, ttft_ms, measured_at) VALUES ('bm_noengine', 'dgx-spark-128g', 'rc_1', 'vllm-bench-serving', 300000, 52, 1500, now())`); err == nil {
		t.Fatal("benchmark row without engine_version was accepted, want NOT NULL violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state) VALUES ('ls_bad', 'w_1', 'ag_1', 'cn-gd', 'bogus')`); err == nil {
		t.Fatal("invalid lease state was accepted, want CHECK violation")
	}
	// B0-06 schema: C-1 suspended lease state and suspension window
	// (DESIGN.md §4.2, §4.3).
	mustExec(t, ctx, db, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, suspended_at, suspend_release_at) VALUES ('ls_susp', 'w_1', 'ag_1', 'cn-gd', 'nd_1', 'suspended', now(), now() + interval '48 hours')`)
	var stateCheck string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.leases'::regclass AND conname = 'leases_state_check'`).Scan(&stateCheck); err != nil {
		t.Fatalf("leases_state_check constraint missing: %v", err)
	}
	if !strings.Contains(stateCheck, "'suspended'") {
		t.Fatalf("leases_state_check does not allow the suspended state: %s", stateCheck)
	}
	var suspensionCols int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM information_schema.columns WHERE table_name = 'leases' AND column_name IN ('suspended_at', 'suspend_release_at')`).Scan(&suspensionCols); err != nil {
		t.Fatalf("count suspension columns: %v", err)
	}
	if suspensionCols != 2 {
		t.Fatalf("lease suspension columns = %d, want 2", suspensionCols)
	}
	if err := db.QueryRowContext(ctx, `SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'leases_state_suspend_release_idx'`).Scan(new(string)); err != nil {
		t.Fatalf("leases_state_suspend_release_idx index missing: %v", err)
	}
	// Remove the suspended row before the migration Down: the down script
	// restores the pre-0021 state constraint, which does not allow suspended.
	mustExec(t, ctx, db, `DELETE FROM leases WHERE id = 'ls_susp'`)
	mustExec(t, ctx, db, `INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status) VALUES ('hd_1', 'ls_1', 'w_1', 69, 'CNY', now(), now() + interval '1 day', 'open')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status) VALUES ('hd_bad', 'ls_1', 'w_1', 69, 'CNY', now(), now(), 'bogus')`); err == nil {
		t.Fatal("invalid hold status was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_1', 'ls_1', 'rental_hour', 2.875, 'CNY', now(), now() + interval '1 hour', 1)`)
	if _, err := db.ExecContext(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_2', 'ls_1', 'rental_hour', 2.875, 'CNY', (SELECT window_start FROM charges WHERE id = 'ch_1'), now() + interval '2 hours', 2)`); err == nil {
		t.Fatal("duplicate charge for same lease/kind/window was accepted, want UNIQUE violation")
	}
	// Two usage charges may share (lease_id, window_start) after 0012 (the
	// table-wide unique window constraint covers rental_hour only); migration
	// down must still succeed with such rows present.
	mustExec(t, ctx, db, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_u1', 'ls_1', 'usage', 1.00, 'CNY', '2026-12-18T00:00:00Z', '2026-12-18T00:00:01Z', 1)`)
	mustExec(t, ctx, db, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_u2', 'ls_1', 'usage', 1.00, 'CNY', '2026-12-18T00:00:00Z', '2026-12-18T00:00:02Z', 2)`)
	mustExec(t, ctx, db, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at) VALUES ('ek_1', 'ls_1', '\x01', 'abcd', now())`)
	mustExec(t, ctx, db, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at) VALUES ('cn-gd', 1, 'lease.signed', 'ls_1', '{}', '\x00', '\x01', now())`)
	mustExec(t, ctx, db, `INSERT INTO usage_batches (node_id, batch_id, lease_id, tokens_in, tokens_out, tokens_cache, window_start, window_end) VALUES ('nd_1', 'b_1', 'ls_1', 10, 20, 0, now(), now() + interval '1 minute')`)
	mustExec(t, ctx, db, `INSERT INTO webhook_subscriptions (id, wallet_id, agent_id, url, secret_hash, secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version, event_globs, status, after_event_id, created_at) VALUES ('whs_1', 'w_1', 'ag_1', 'https://example.com/hook', '\x00', decode(repeat('aa', 32), 'hex'), decode(repeat('bb', 32), 'hex'), 'dev-key', 1, ARRAY['lease.*'], 'active', 0, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO webhook_subscriptions (id, wallet_id, agent_id, url, secret_hash, secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version, event_globs, status, after_event_id, created_at) VALUES ('whs_bad', 'w_1', 'ag_1', 'https://example.com/hook', '\x00', decode(repeat('aa', 32), 'hex'), decode(repeat('bb', 32), 'hex'), 'dev-key', 1, ARRAY['*'], 'bogus', 0, now())`); err == nil {
		t.Fatal("invalid webhook subscription status was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO webhook_deliveries (event_id, subscription_id, attempts, next_at, status, created_at) VALUES (1, 'whs_1', 0, now(), 'pending', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO webhook_deliveries (event_id, subscription_id, attempts, next_at, status, created_at) VALUES (1, 'whs_1', 0, now(), 'bogus', now())`); err == nil {
		t.Fatal("invalid webhook delivery status was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO maintenance_windows (id, region_id, starts_at, ends_at, announced_at, created_at) VALUES ('mw_1', 'cn-gd', now() + interval '3 days', now() + interval '3 days 2 hours', now(), now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO maintenance_windows (id, region_id, starts_at, ends_at, announced_at, created_at) VALUES ('mw_bad', 'cn-gd', now(), now(), now(), now())`); err == nil {
		t.Fatal("maintenance window with ends_at <= starts_at was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO region_maintenance_blackouts (region_id, date, reason) VALUES ('cn-gd', '2026-12-24', 'holiday')`)
	mustExec(t, ctx, db, `INSERT INTO sla_period_settlements (lease_id, period_start, period_end, currency, settled_at) VALUES ('ls_1', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 'CNY', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO sla_period_settlements (lease_id, period_start, period_end, credit_amount, currency, settled_at) VALUES ('ls_1', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', -1, 'CNY', now())`); err == nil {
		t.Fatal("negative SLA credit amount was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO sla_period_settlements (lease_id, period_start, period_end, currency, settled_at) VALUES ('ls_1', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 'CNY', now())`); err == nil {
		t.Fatal("duplicate SLA period settlement was accepted, want PRIMARY KEY violation")
	}
	mustExec(t, ctx, db, `INSERT INTO migration_offers (id, lease_id, node_id, outage_started_at, target_node_id, reason, offered_at)
		VALUES ('mo_1', 'ls_1', 'nd_1', now(), 'nd_1', 'SITE_OUTAGE', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO migration_offers (id, lease_id, node_id, outage_started_at, reason, offered_at)
		VALUES ('mo_dup', 'ls_1', 'nd_1', (SELECT outage_started_at FROM migration_offers WHERE id = 'mo_1'), 'SITE_OUTAGE', now())`); err == nil {
		t.Fatal("duplicate migration offer for same lease/node/outage was accepted, want UNIQUE violation")
	}

	// B1-02 schema: token flow generalization (IMPLEMENTATION.md §5). The
	// legacy ct_1 contract was seeded at 0021 with the pre-0022 columns;
	// 0022 must have backfilled its owner columns from lease ls_1.
	var ctWallet, ctAgent, ctRegion, ctKind string
	if err := db.QueryRowContext(ctx, `SELECT wallet_id, agent_id, region_id, kind FROM contracts WHERE id = 'ct_1'`).Scan(&ctWallet, &ctAgent, &ctRegion, &ctKind); err != nil {
		t.Fatalf("query backfilled lease contract: %v", err)
	}
	if ctWallet != "w_1" || ctAgent != "ag_1" || ctRegion != "cn-gd" || ctKind != "lease" {
		t.Fatalf("backfilled lease contract = %s/%s/%s/%s, want w_1/ag_1/cn-gd/lease", ctWallet, ctAgent, ctRegion, ctKind)
	}
	// A flow contract carries no lease; a lease contract requires one;
	// 'plan' is schema-valid now (its product behaviour lands in B2).
	mustExec(t, ctx, db, `INSERT INTO contracts (id, kind, wallet_id, agent_id, region_id, body, body_hash) VALUES ('ct_flow', 'flow', 'w_1', 'ag_1', 'cn-gd', '{}', '\x00')`)
	mustExec(t, ctx, db, `INSERT INTO contracts (id, kind, wallet_id, agent_id, region_id, body, body_hash) VALUES ('ct_plan', 'plan', 'w_1', 'ag_1', 'cn-gd', '{}', '\x00')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash) VALUES ('ct_flow_ls', 'ls_1', 'flow', 'w_1', 'ag_1', 'cn-gd', '{}', '\x00')`); err == nil {
		t.Fatal("flow contract with a lease_id was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO contracts (id, kind, wallet_id, agent_id, region_id, body, body_hash) VALUES ('ct_lease_nls', 'lease', 'w_1', 'ag_1', 'cn-gd', '{}', '\x00')`); err == nil {
		t.Fatal("lease contract without a lease_id was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash) VALUES ('ct_bogus', 'ls_1', 'bogus', 'w_1', 'ag_1', 'cn-gd', '{}', '\x00')`); err == nil {
		t.Fatal("contract with invalid kind was accepted, want CHECK violation")
	}
	// charges: exactly one of lease_id/contract_id is set.
	mustExec(t, ctx, db, `INSERT INTO charges (id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_cf', 'ct_flow', 'usage', 1.00, 'CNY', '2026-12-19T00:00:00Z', '2026-12-19T00:00:01Z', 10)`)
	if _, err := db.ExecContext(ctx, `INSERT INTO charges (id, lease_id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_both', 'ls_1', 'ct_flow', 'usage', 1.00, 'CNY', now(), now() + interval '1 hour', 11)`); err == nil {
		t.Fatal("charge with both lease_id and contract_id was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO charges (id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES ('ch_none', 'usage', 1.00, 'CNY', now(), now() + interval '1 hour', 12)`); err == nil {
		t.Fatal("charge without an owner was accepted, want CHECK violation")
	}
	// endpoint_keys: scope_kind and exactly one owner.
	mustExec(t, ctx, db, `INSERT INTO endpoint_keys (id, contract_id, scope_kind, key_hash, last4, created_at) VALUES ('ek_flow', 'ct_flow', 'flow', '\x02', 'wxyz', now())`)
	mustExec(t, ctx, db, `INSERT INTO endpoint_keys (id, contract_id, scope_kind, key_hash, last4, created_at) VALUES ('ek_plan', 'ct_plan', 'plan', '\x07', 'pqrs', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO endpoint_keys (id, lease_id, contract_id, scope_kind, key_hash, last4, created_at) VALUES ('ek_lease_contract', 'ls_1', 'ct_flow', 'lease', '\x03', 'abcd', now())`); err == nil {
		t.Fatal("lease-scope key with a contract_id was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO endpoint_keys (id, lease_id, scope_kind, key_hash, last4, created_at) VALUES ('ek_flow_lease', 'ls_1', 'flow', '\x04', 'abcd', now())`); err == nil {
		t.Fatal("flow-scope key with a lease_id was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO endpoint_keys (id, contract_id, scope_kind, key_hash, last4, created_at) VALUES ('ek_bogus', 'ct_flow', 'bogus', '\x05', 'abcd', now())`); err == nil {
		t.Fatal("endpoint key with invalid scope_kind was accepted, want CHECK violation")
	}
	// pool deployments (one per node) and token sessions.
	mustExec(t, ctx, db, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status) VALUES ('nd_2', 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', 'cert-fp-pool', 'active')`)
	mustExec(t, ctx, db, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at) VALUES ('pd_1', 'nd_2', 'cn-gd', 'dgx-spark-128g', 'rc_1', 'DeepSeek-V4.1-Flash', 'active', now(), now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at) VALUES ('pd_bad', 'nd_2', 'cn-gd', 'dgx-spark-128g', 'rc_1', 'DeepSeek-V4.1-Flash', 'bogus', now(), now())`); err == nil {
		t.Fatal("invalid pool deployment status was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at) VALUES ('pd_dup', 'nd_2', 'cn-gd', 'dgx-spark-128g', 'rc_1', 'DeepSeek-V4.1-Flash', 'active', now(), now())`); err == nil {
		t.Fatal("second pool deployment on the same node was accepted, want UNIQUE violation")
	}
	mustExec(t, ctx, db, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at) VALUES ('ts_1', 'ct_flow', 'ek_flow', 'pd_1', '\x06', 'wxyz', 'cn-gd', now(), now() + interval '1 hour')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at) VALUES ('ts_dup', 'ct_flow', 'ek_flow', 'pd_1', '\x06', 'wxyz', 'cn-gd', now(), now())`); err == nil {
		t.Fatal("duplicate token session key hash was accepted, want UNIQUE violation")
	}
	// usage_batches: exactly one of lease_id/contract_id is set.
	mustExec(t, ctx, db, `INSERT INTO usage_batches (node_id, batch_id, contract_id, session_id, tokens_in, tokens_out, tokens_cache, window_start, window_end) VALUES ('nd_2', 'b_cf', 'ct_flow', 'ts_1', 5, 10, 0, now(), now() + interval '1 minute')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO usage_batches (node_id, batch_id, lease_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end) VALUES ('nd_2', 'b_both', 'ls_1', 'ct_flow', 1, 1, 0, now(), now() + interval '1 minute')`); err == nil {
		t.Fatal("usage batch with both lease_id and contract_id was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO usage_batches (node_id, batch_id, tokens_in, tokens_out, tokens_cache, window_start, window_end) VALUES ('nd_2', 'b_none', 1, 1, 0, now(), now() + interval '1 minute')`); err == nil {
		t.Fatal("usage batch without an owner was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO usage_batches (node_id, batch_id, lease_id, session_id, tokens_in, tokens_out, tokens_cache, window_start, window_end) VALUES ('nd_2', 'b_session_lease', 'ls_1', 'ts_1', 1, 1, 0, now(), now() + interval '1 minute')`); err == nil {
		t.Fatal("lease-owned usage batch with a session_id was accepted, want CHECK violation")
	}
	// The 0022 indexes exist.
	var flowIdxCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_indexes WHERE schemaname = 'public' AND indexname IN (
		'contracts_wallet_id_kind_idx', 'contracts_kind_idx',
		'charges_contract_id_window_start_idx', 'endpoint_keys_contract_id_idx',
		'usage_batches_contract_id_ingested_at_idx',
		'pool_deployments_region_model_status_idx',
		'token_sessions_contract_expires_idx', 'token_sessions_deployment_expires_idx')`).Scan(&flowIdxCount); err != nil {
		t.Fatalf("count 0022 indexes: %v", err)
	}
	if flowIdxCount != 8 {
		t.Fatalf("0022 indexes present = %d, want 8", flowIdxCount)
	}

	// B2-02 schema: prepaid plan quotas, gateway-measured throughput
	// fields, plan purchase charges and guarantee credits
	// (IMPLEMENTATION.md §5, migration 0023). ct_plan (kind 'plan') was
	// seeded above and owns the quota row; ct_plan2 is a spare plan
	// contract for the negative cases (each rejected INSERT writes no row).
	mustExec(t, ctx, db, `INSERT INTO contracts (id, kind, wallet_id, agent_id, region_id, body, body_hash) VALUES ('ct_plan2', 'plan', 'w_1', 'ag_1', 'cn-gd', '{}', '\x00')`)
	mustExec(t, ctx, db, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan', 1000, 2000, 300, 1000, 2000, 300, now() + interval '30 days', 4, 300000, 'flow', 99.999999, 'CNY', now())`)
	var quotaPolicy, quotaCurrency, quotaGuaranteeWindow string
	if err := db.QueryRowContext(ctx, `SELECT overflow_policy, currency, guarantee_window_minutes FROM plan_quotas WHERE contract_id = 'ct_plan'`).Scan(&quotaPolicy, &quotaCurrency, &quotaGuaranteeWindow); err != nil {
		t.Fatalf("query plan quotas: %v", err)
	}
	if quotaPolicy != "flow" || quotaCurrency != "CNY" || quotaGuaranteeWindow != "60" {
		t.Fatalf("plan quota row = %s/%s/%s, want flow/CNY/60", quotaPolicy, quotaCurrency, quotaGuaranteeWindow)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan2', 1, 1, 0, 1, 1, 0, now(), 1, 1, 'bogus', 1, 'CNY', now())`); err == nil {
		t.Fatal("plan quota with invalid overflow_policy was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan2', -1, 0, 0, 0, 0, 0, now(), 1, 1, 'flow', 1, 'CNY', now())`); err == nil {
		t.Fatal("plan quota with negative tokens_in_total was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan2', 1000, 2000, 300, 1000, 2001, 300, now(), 1, 1, 'flow', 1, 'CNY', now())`); err == nil {
		t.Fatal("plan quota with tokens_out_remaining > tokens_out_total was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan2', 0, 0, 0, 0, 0, 0, now(), 1, 1, 'flow', -1, 'CNY', now())`); err == nil {
		t.Fatal("plan quota with negative price was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at, refund_amount)
		VALUES ('ct_plan2', 0, 0, 0, 0, 0, 0, now(), 1, 1, 'flow', 1, 'CNY', now(), -1)`); err == nil {
		t.Fatal("plan quota with negative refund_amount was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan2', 0, 0, 0, 0, 0, 0, now(), 0, 1, 'flow', 1, 'CNY', now())`); err == nil {
		t.Fatal("plan quota with max_concurrency = 0 was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan2', 0, 0, 0, 0, 0, 0, now(), 1, 0, 'flow', 1, 'CNY', now())`); err == nil {
		t.Fatal("plan quota with max_context = 0 was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total, tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at)
		VALUES ('ct_plan', 0, 0, 0, 0, 0, 0, now(), 1, 1, 'hard_stop', 1, 'CNY', now())`); err == nil {
		t.Fatal("second plan quota for the same contract was accepted, want PRIMARY KEY violation")
	}
	// Guarantee measurement columns on usage batches (gateway-measured).
	mustExec(t, ctx, db, `INSERT INTO usage_batches (node_id, batch_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, duration_ms, ttft_ms)
		VALUES ('nd_2', 'b_plan', 'ct_plan', 100, 500, 10, now(), now() + interval '1 minute', 2500, 800)`)
	assertUsageBatchMeasurementColumns(t, ctx, db, true)
	if _, err := db.ExecContext(ctx, `INSERT INTO usage_batches (node_id, batch_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, duration_ms)
		VALUES ('nd_2', 'b_plan_neg_dur', 'ct_plan2', 1, 1, 0, now(), now() + interval '1 minute', -1)`); err == nil {
		t.Fatal("usage batch with negative duration_ms was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO usage_batches (node_id, batch_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ttft_ms)
		VALUES ('nd_2', 'b_plan_neg_ttft', 'ct_plan2', 1, 1, 0, now(), now() + interval '1 minute', -1)`); err == nil {
		t.Fatal("usage batch with negative ttft_ms was accepted, want CHECK violation")
	}
	// charges: plan_purchase is the purchase kind (monthly cap, B2-05);
	// credits/refunds stay excluded kinds, and no other kind is added.
	mustExec(t, ctx, db, `INSERT INTO charges (id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ('ch_pp', 'ct_plan', 'plan_purchase', 99.999999, 'CNY', '2026-12-20T00:00:00Z', '2026-12-20T00:00:01Z', 20)`)
	// Post-up constraint definition: the re-added kind CHECK allows plan_purchase.
	assertChargesKindCheck(t, ctx, db, true)
	if _, err := db.ExecContext(ctx, `INSERT INTO charges (id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ('ch_pp_bad', 'ct_plan2', 'plan_refund', 1.00, 'CNY', now(), now() + interval '1 hour', 21)`); err == nil {
		t.Fatal("charge with kind plan_refund was accepted, want CHECK violation")
	}
	// Guarantee credits: one row per (contract, window), PK-deduped.
	mustExec(t, ctx, db, `INSERT INTO plan_guarantee_credits (contract_id, window_start, window_end, observed_decode_tok_s, observed_ttft_ms, tokens_out, tier_percent, credit_amount, currency, ledger_seq, created_at)
		VALUES ('ct_plan', '2026-12-20T00:00:00Z', '2026-12-20T01:00:00Z', 50, 1600, 150000, 25, 4.166667, 'CNY', 42, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_guarantee_credits (contract_id, window_start, window_end, tokens_out, credit_amount, currency, ledger_seq, created_at)
		VALUES ('ct_plan', '2026-12-20T00:00:00Z', '2026-12-20T01:00:00Z', 150000, 1.00, 'CNY', 43, now())`); err == nil {
		t.Fatal("duplicate plan guarantee credit for the same contract/window was accepted, want PRIMARY KEY violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_guarantee_credits (contract_id, window_start, window_end, tokens_out, credit_amount, currency, ledger_seq, created_at)
		VALUES ('ct_plan2', '2026-12-20T00:00:00Z', '2026-12-20T01:00:00Z', -1, 1.00, 'CNY', 44, now())`); err == nil {
		t.Fatal("plan guarantee credit with negative tokens_out was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plan_guarantee_credits (contract_id, window_start, window_end, tokens_out, credit_amount, currency, ledger_seq, created_at)
		VALUES ('ct_plan2', '2026-12-20T01:00:00Z', '2026-12-20T02:00:00Z', 100000, -1, 'CNY', 45, now())`); err == nil {
		t.Fatal("plan guarantee credit with negative credit_amount was accepted, want CHECK violation")
	}
	// The 0023 partial indexes exist and carry the refunded_at IS NULL predicate.
	for _, name := range []string{"plan_quotas_valid_until_idx", "plan_quotas_throttled_idx"} {
		var indexDef string
		if err := db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1`, name).Scan(&indexDef); err != nil {
			t.Fatalf("query 0023 index %s: %v", name, err)
		}
		if !strings.Contains(indexDef, "WHERE (refunded_at IS NULL)") {
			t.Fatalf("index %s missing the refunded_at IS NULL predicate: %s", name, indexDef)
		}
	}

	// B3-02 schema: lessor supply — roles, profiles, node ownership, sale
	// calendar, reputation, owner revenue account, ledger owner index, payout
	// stub and retirement (IMPLEMENTATION.md §5, migration 0024). All rows
	// below seed the 0024 down path: every new table is dropped WITH its rows.
	// decision L: the lessor is an existing user (u_1), not a new principal.
	mustExec(t, ctx, db, `INSERT INTO user_roles (user_id, role, granted_at, granted_by) VALUES ('u_1', 'lessor', now(), 'u_1')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (user_id, role, granted_at) VALUES ('u_1', 'bogus', now())`); err == nil {
		t.Fatal("user_roles row with invalid role was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (user_id, role, granted_at) VALUES ('u_1', 'lessor', now())`); err == nil {
		t.Fatal("duplicate user_roles (user_id, role) row was accepted, want PRIMARY KEY violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_roles (user_id, role, granted_at) VALUES ('u_missing', 'lessor', now())`); err == nil {
		t.Fatal("user_roles row for a missing user was accepted, want FOREIGN KEY violation")
	}
	// u_2 has no profile yet: its rows exercise the profile CHECKs without a
	// same-PK collision with the valid u_1 profile inserted below.
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_2', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status) VALUES ('u_2', 'Lessor Two', 'cn-gd', 'bogus')`); err == nil {
		t.Fatal("lessor_profile with invalid status was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, reputation_score, uptime_pct) VALUES ('u_2', 'Lessor Two', 'cn-gd', 150, 100)`); err == nil {
		t.Fatal("lessor_profile with reputation_score > 100 was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, uptime_pct) VALUES ('u_2', 'Lessor Two', 'cn-gd', -1)`); err == nil {
		t.Fatal("lessor_profile with uptime_pct < 0 was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, hardware_summary, created_at, updated_at)
		VALUES ('u_1', 'Lessor One', 'cn-gd', 'active', '2x DGX Spark, 128 GB each', now(), now())`)
	// Node ownership: the community node belongs to u_1; platform nodes (nd_1/nd_2)
	// keep owner_id NULL — today's behaviour.
	mustExec(t, ctx, db, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ('nd_3', 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-owner', 'active', 'u_1')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ('nd_bad_owner', 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-bad', 'active', 'u_missing')`); err == nil {
		t.Fatal("node with owner_id of a missing user was accepted, want FOREIGN KEY violation")
	}
	var ownerCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM nodes WHERE owner_id IS NULL`).Scan(&ownerCount); err != nil {
		t.Fatalf("count platform nodes: %v", err)
	}
	if ownerCount != 2 {
		t.Fatalf("nodes with NULL owner_id = %d, want 2 (platform nodes untouched)", ownerCount)
	}
	// Sale calendar: weekly recurring window + ad-hoc self_use and sold
	// windows on the owned node.
	mustExec(t, ctx, db, `INSERT INTO node_availability (id, node_id, owner_id, kind, weekday, start_local, end_local, min_lead_hours, created_at, updated_at)
		VALUES ('na_weekly', 'nd_3', 'u_1', 'weekly', 1, '09:00', '17:00', 24, now(), now())`)
	mustExec(t, ctx, db, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, min_lead_hours, created_at, updated_at)
		VALUES ('na_self', 'nd_3', 'u_1', 'self_use', now() + interval '48 hours', now() + interval '50 hours', 24, now(), now())`)
	mustExec(t, ctx, db, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, created_at, updated_at)
		VALUES ('na_sold', 'nd_3', 'u_1', 'sold', now() + interval '72 hours', now() + interval '78 hours', now(), now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, created_at, updated_at)
		VALUES ('na_bad_kind', 'nd_3', 'u_1', 'bogus', now(), now())`); err == nil {
		t.Fatal("node_availability row with invalid kind was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, weekday, start_local, end_local, status, created_at, updated_at)
		VALUES ('na_bad_status', 'nd_3', 'u_1', 'weekly', 2, '09:00', '10:00', 'bogus', now(), now())`); err == nil {
		t.Fatal("node_availability row with invalid status was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, weekday, start_local, end_local, created_at, updated_at)
		VALUES ('na_bad_weekday', 'nd_3', 'u_1', 'weekly', 7, '09:00', '10:00', now(), now())`); err == nil {
		t.Fatal("node_availability row with weekday 7 was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, created_at, updated_at)
		VALUES ('na_weekly_nocal', 'nd_3', 'u_1', 'weekly', now(), now())`); err == nil {
		t.Fatal("weekly node_availability row without weekday/start_local/end_local was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, created_at, updated_at)
		VALUES ('na_self_reversed', 'nd_3', 'u_1', 'self_use', now() + interval '5 hours', now(), now(), now())`); err == nil {
		t.Fatal("self_use window with ends_at <= starts_at was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, created_at, updated_at)
		VALUES ('na_sold_no_end', 'nd_3', 'u_1', 'sold', now(), now(), now())`); err == nil {
		t.Fatal("sold window without ends_at was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, created_at, updated_at)
		VALUES ('na_bad_node', 'nd_missing', 'u_1', 'self_use', now(), now() + interval '2 hours', now(), now())`); err == nil {
		t.Fatal("node_availability row for a missing node was accepted, want FOREIGN KEY violation")
	}
	// Reputation event with the fixed B3-01 weights (no_show = -5).
	mustExec(t, ctx, db, `INSERT INTO lessor_reputation_events (owner_id, node_id, kind, delta, ref_id, created_at)
		VALUES ('u_1', 'nd_3', 'no_show', -5, 'na_self', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_reputation_events (owner_id, node_id, kind, delta, created_at)
		VALUES ('u_1', 'nd_3', 'bogus', 1, now())`); err == nil {
		t.Fatal("lessor_reputation_events row with invalid kind was accepted, want CHECK violation")
	}
	// Owner revenue account: NO zero floor — a negative balance is a tracked
	// owner liability (DECISIONS B3-01 ruling 3), so this INSERT must succeed.
	mustExec(t, ctx, db, `INSERT INTO lessor_accounts (owner_id, region_id, currency, balance, updated_at)
		VALUES ('u_1', 'cn-gd', 'CNY', -5.123456, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_accounts (owner_id, region_id, currency, balance, updated_at)
		VALUES ('u_1', 'cn-gd', 'CNY', 1, now())`); err == nil {
		t.Fatal("duplicate lessor_accounts (owner_id, region_id, currency) row was accepted, want PRIMARY KEY violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_accounts (owner_id, region_id, currency, balance, updated_at)
		VALUES ('u_1', 'xx-00', 'CNY', 1, now())`); err == nil {
		t.Fatal("lessor_accounts row for a missing region was accepted, want FOREIGN KEY violation")
	}
	// Ledger owner attribution: additive-nullable, append-only trigger intact.
	mustExec(t, ctx, db, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id)
		VALUES ('cn-gd', 2, 'owner.revenue_accrual', 'ch_1', '{}', '\x01', '\x02', now(), 'u_1')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id)
		VALUES ('cn-gd', 3, 'owner.revenue_accrual', 'ch_1', '{}', '\x02', '\x03', now(), 'u_missing')`); err == nil {
		t.Fatal("ledger entry with owner_id of a missing user was accepted, want FOREIGN KEY violation")
	}
	if _, err := db.ExecContext(ctx, `UPDATE ledger_entries SET ref_id = ref_id WHERE region_id = 'cn-gd' AND seq = 1`); err == nil {
		t.Fatal("ledger_entries UPDATE was accepted after 0024, want the append-only trigger to reject it")
	}
	// Payout stub: records requests only (pending), amount non-negative.
	mustExec(t, ctx, db, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, status, created_at)
		VALUES ('po_1', 'u_1', 'cn-gd', 'CNY', 42.50, 'pending', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, status, created_at)
		VALUES ('po_neg', 'u_1', 'cn-gd', 'CNY', -1, 'pending', now())`); err == nil {
		t.Fatal("payout with negative amount was accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, status, created_at)
		VALUES ('po_bad', 'u_1', 'cn-gd', 'CNY', 1, 'bogus', now())`); err == nil {
		t.Fatal("payout with invalid status was accepted, want CHECK violation")
	}
	// Retirement: 30-day notice, server-computed effective_at.
	mustExec(t, ctx, db, `INSERT INTO node_retirements (node_id, announced_at, effective_at, status, created_at, updated_at)
		VALUES ('nd_3', now(), now() + interval '30 days', 'notice', now(), now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO node_retirements (node_id, announced_at, effective_at, status, created_at, updated_at)
		VALUES ('nd_2', now(), now() + interval '30 days', 'bogus', now(), now())`); err == nil {
		t.Fatal("node_retirements row with invalid status was accepted, want CHECK violation")
	}
	// The 0024 indexes exist.
	var lessorIdxCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_indexes WHERE schemaname = 'public' AND indexname IN (
		'nodes_owner_region_idx',
		'node_availability_node_window_idx', 'node_availability_owner_idx',
		'lessor_reputation_events_owner_idx',
		'ledger_entries_owner_region_seq_idx',
		'payouts_owner_idx')`).Scan(&lessorIdxCount); err != nil {
		t.Fatalf("count 0024 indexes: %v", err)
	}
	if lessorIdxCount != 6 {
		t.Fatalf("0024 indexes present = %d, want 6", lessorIdxCount)
	}
	assertLessorSupplyColumns(t, ctx, db, true)

	// 0023 down with a surviving plan_purchase row: the guarded DO block must
	// skip restoring the pre-0023 kind CHECK (the restored CHECK would reject
	// the row) and leave the five-kind CHECK in place. DownContext rolls back
	// a SINGLE migration (pinned goose v3.30.2), so DownToContext is used for
	// every rollback below. The 0024 down runs first and must succeed with
	// every new table seeded above.
	if err := goose.DownToContext(ctx, db, dir, 22); err != nil {
		t.Fatalf("goose down to 22 (plan_purchase + lessor rows present): %v", err)
	}
	assertGooseVersion(t, ctx, db, 22)
	assertTableExists(t, ctx, db, "plan_quotas", false)
	assertTableExists(t, ctx, db, "plan_guarantee_credits", false)
	assertTableExists(t, ctx, db, "user_roles", false)
	assertTableExists(t, ctx, db, "lessor_profiles", false)
	assertTableExists(t, ctx, db, "node_availability", false)
	assertTableExists(t, ctx, db, "lessor_reputation_events", false)
	assertTableExists(t, ctx, db, "lessor_accounts", false)
	assertTableExists(t, ctx, db, "payouts", false)
	assertTableExists(t, ctx, db, "node_retirements", false)
	assertLessorSupplyColumns(t, ctx, db, false)
	assertUsageBatchMeasurementColumns(t, ctx, db, false)
	assertChargesKindCheck(t, ctx, db, true)

	// Re-apply 0023+0024+0025, remove the plan_purchase row, then down again:
	// the guards must now restore the 0005 four-kind charges CHECK and the
	// five-kind confirmations CHECK (no lessor_onboarding rows exist).
	if err := goose.UpContext(ctx, db, dir); err != nil {
		t.Fatalf("goose up to head: %v", err)
	}
	assertUsageBatchMeasurementColumns(t, ctx, db, true)
	assertLessorSupplyColumns(t, ctx, db, true)
	mustExec(t, ctx, db, `DELETE FROM charges WHERE id = 'ch_pp'`)
	if err := goose.DownToContext(ctx, db, dir, 22); err != nil {
		t.Fatalf("goose down to 22 (restore branch): %v", err)
	}
	assertGooseVersion(t, ctx, db, 22)
	assertChargesKindCheck(t, ctx, db, false)
	assertLessorSupplyColumns(t, ctx, db, false)
	assertConfirmationsKindCheck(t, ctx, db, false)

	// 0025: the confirmations kind CHECK is widened with lessor_onboarding;
	// the down restores the five-kind CHECK only when no such rows exist.
	if err := goose.UpToContext(ctx, db, dir, 25); err != nil {
		t.Fatalf("goose up to 25: %v", err)
	}
	assertGooseVersion(t, ctx, db, 25)
	assertConfirmationsKindCheck(t, ctx, db, true)
	// A kind outside the widened set is still rejected.
	if _, err := db.ExecContext(ctx, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at) VALUES ('cf_bogus25', 'ag_1', 'bogus', '{}', '\x00', 'pending', now(), now())`); err == nil {
		t.Fatal("confirmation with unknown kind was accepted, want CHECK violation")
	}
	// Seed a lessor_onboarding confirmation: the 0025 down guard must now
	// skip its restore because the pre-0025 CHECK cannot represent the row.
	mustExec(t, ctx, db, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at)
		VALUES ('cf_lessor', 'ag_1', 'lessor_onboarding',
			'{"action":"lessor_onboarding","application_id":"lo_1","agent_id":"ag_1","user_id":"u_1","region":"cn-gd","verification_path":"/confirm/cf_lessor"}',
			'\x00', 'pending', now() + interval '10 minutes', now())`)
	if err := goose.DownToContext(ctx, db, dir, 24); err != nil {
		t.Fatalf("goose down to 24 (skip-restore branch): %v", err)
	}
	assertGooseVersion(t, ctx, db, 24)
	assertConfirmationsKindCheck(t, ctx, db, true)
	// Continue to 22: the widened CHECK must still be present.
	if err := goose.DownToContext(ctx, db, dir, 22); err != nil {
		t.Fatalf("goose down to 22 (skip-restore branch): %v", err)
	}
	assertGooseVersion(t, ctx, db, 22)
	assertConfirmationsKindCheck(t, ctx, db, true)
	// Remove the row, re-apply, then down again: the guard must now restore
	// the 0005 five-kind CHECK and reject lessor_onboarding.
	mustExec(t, ctx, db, `DELETE FROM confirmations WHERE id = 'cf_lessor'`)
	if err := goose.UpToContext(ctx, db, dir, 25); err != nil {
		t.Fatalf("goose up to 25 again: %v", err)
	}
	assertGooseVersion(t, ctx, db, 25)
	assertConfirmationsKindCheck(t, ctx, db, true)
	if err := goose.DownToContext(ctx, db, dir, 24); err != nil {
		t.Fatalf("goose down to 24 (restore branch): %v", err)
	}
	assertGooseVersion(t, ctx, db, 24)
	assertConfirmationsKindCheck(t, ctx, db, false)
	if _, err := db.ExecContext(ctx, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at) VALUES ('cf_lessor2', 'ag_1', 'lessor_onboarding', '{}', '\x00', 'pending', now(), now())`); err == nil {
		t.Fatal("lessor_onboarding confirmation accepted after five-kind restore, want CHECK violation")
	}
	// Back to head so the full rollback below exercises the whole chain.
	if err := goose.UpToContext(ctx, db, dir, 25); err != nil {
		t.Fatalf("goose up to head: %v", err)
	}
	assertGooseVersion(t, ctx, db, 25)

	// 0026: leases gains the nullable period_hours column (B3-05 short
	// slots); the CHECK pins NULL (day-based) or >= 1, and the down drops
	// the column.
	if err := goose.UpToContext(ctx, db, dir, 26); err != nil {
		t.Fatalf("goose up to 26: %v", err)
	}
	assertGooseVersion(t, ctx, db, 26)
	assertLeasePeriodHoursColumn(t, ctx, db, true)
	// A day-based lease (NULL period_hours) must still be insertable.
	mustExec(t, ctx, db, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end, created_at)
		VALUES ('ls_slotday', 'w_1', 'ag_1', 'cn-gd', 'draft', now(), now() + interval '1 day', now())`)
	// The CHECK rejects 0 (a slot length is whole hours >= 1).
	if _, err := db.ExecContext(ctx, `UPDATE leases SET period_hours = 0 WHERE id = 'ls_slotday'`); err == nil {
		t.Fatal("period_hours = 0 accepted, want CHECK violation")
	}
	// A 1-hour slot is accepted.
	mustExec(t, ctx, db, `UPDATE leases SET period_hours = 1 WHERE id = 'ls_slotday'`)
	if err := goose.DownToContext(ctx, db, dir, 25); err != nil {
		t.Fatalf("goose down to 25 (drop period_hours): %v", err)
	}
	assertGooseVersion(t, ctx, db, 25)
	assertLeasePeriodHoursColumn(t, ctx, db, false)
	// Re-apply: the column and CHECK come back.
	if err := goose.UpToContext(ctx, db, dir, 26); err != nil {
		t.Fatalf("goose up to 26 again: %v", err)
	}
	assertGooseVersion(t, ctx, db, 26)
	assertLeasePeriodHoursColumn(t, ctx, db, true)

	// 0027: lessor owner console + audited admin actions (B3-09). payouts
	// gains the nullable idempotency_key + the UNIQUE (owner_id,
	// idempotency_key) index (the re-posted owner-console payout form
	// dedupes to the recorded row; NULL keys stay distinct), and
	// lessor_profiles.status gains 'rejected' (the admin deny closes the
	// application so the owner may re-apply).
	if err := goose.UpToContext(ctx, db, dir, 27); err != nil {
		t.Fatalf("goose up to 27: %v", err)
	}
	assertGooseVersion(t, ctx, db, 27)
	assertLessorConsoleSchema(t, ctx, db, true, true)
	// NULL keys stay distinct: two keyless payouts for the same owner (the
	// pre-0027 shape) never collide.
	mustExec(t, ctx, db, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, status, created_at)
		VALUES ('po_27_n1', 'u_1', 'cn-gd', 'CNY', 1, 'pending', now())`)
	mustExec(t, ctx, db, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, status, created_at)
		VALUES ('po_27_n2', 'u_1', 'cn-gd', 'CNY', 1, 'pending', now())`)
	// A keyed payout is recorded once; the same (owner, key) re-post is the
	// unique-index violation (the stub's fast path answers it by re-read;
	// the index is the concurrent backstop — never a second row).
	mustExec(t, ctx, db, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, idempotency_key, status, created_at)
		VALUES ('po_27_k1', 'u_1', 'cn-gd', 'CNY', 1, 'co_27', 'pending', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, idempotency_key, status, created_at)
		VALUES ('po_27_k2', 'u_1', 'cn-gd', 'CNY', 1, 'co_27', 'pending', now())`); err == nil {
		t.Fatal("duplicate (owner_id, idempotency_key) payout accepted, want the unique-index violation")
	}
	// The index is owner-scoped: another owner's same key is distinct.
	mustExec(t, ctx, db, `INSERT INTO payouts (id, owner_id, region_id, currency, amount, idempotency_key, status, created_at)
		VALUES ('po_27_k3', 'u_2', 'cn-gd', 'CNY', 1, 'co_27', 'pending', now())`)
	// 'rejected' is a legal profile status; 'bogus' is still rejected.
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_27r', now())`)
	mustExec(t, ctx, db, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, created_at, updated_at)
		VALUES ('u_27r', 'Rejected Lessor', 'cn-gd', 'rejected', now(), now())`)
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_27b', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, created_at, updated_at)
		VALUES ('u_27b', 'Bogus Lessor', 'cn-gd', 'bogus', now(), now())`); err == nil {
		t.Fatal("profile with status 'bogus' accepted, want CHECK violation")
	}

	// 0027 down with a surviving 'rejected' profile: the guarded DO block
	// must SKIP the status-CHECK restore (the pre-0027 CHECK cannot
	// represent the row) and leave the four-value CHECK in place; the
	// payout dedupe column/index are dropped either way.
	if err := goose.DownToContext(ctx, db, dir, 26); err != nil {
		t.Fatalf("goose down to 26 (rejected row present): %v", err)
	}
	assertGooseVersion(t, ctx, db, 26)
	assertLessorConsoleSchema(t, ctx, db, false, true)
	// The 'rejected' row still validates (the widened CHECK survived the
	// skip-restore down).
	var rejectedCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM lessor_profiles WHERE status = 'rejected'`).Scan(&rejectedCount); err != nil || rejectedCount != 1 {
		t.Fatalf("rejected profiles = %d err=%v, want 1 (the skip-restore down keeps the row valid)", rejectedCount, err)
	}
	// Remove the row, re-apply, then down again: the guard must now RESTORE
	// the 0024 three-value CHECK (rejecting 'rejected').
	mustExec(t, ctx, db, `DELETE FROM lessor_profiles WHERE user_id = 'u_27r'`)
	if err := goose.UpToContext(ctx, db, dir, 27); err != nil {
		t.Fatalf("goose up to 27 again: %v", err)
	}
	assertGooseVersion(t, ctx, db, 27)
	assertLessorConsoleSchema(t, ctx, db, true, true)
	if err := goose.DownToContext(ctx, db, dir, 26); err != nil {
		t.Fatalf("goose down to 26 (restore branch): %v", err)
	}
	assertGooseVersion(t, ctx, db, 26)
	assertLessorConsoleSchema(t, ctx, db, false, false)
	if _, err := db.ExecContext(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, created_at, updated_at)
		VALUES ('u_27r', 'Rejected Lessor', 'cn-gd', 'rejected', now(), now())`); err == nil {
		t.Fatal("'rejected' profile accepted after the three-value CHECK restore, want CHECK violation")
	}
	// 0028: B4 routing benchmarks + market-data reference prices (B4-03
	// schema, IMPLEMENTATION §5): benchmark_submissions (C-6 user-run
	// submissions — the service lands in B4-04), the immutable benchmark
	// record extension (engine_image/node_id/source) and market_price_refs
	// (C-7 versioned reference prices — REFERENCE DATA ONLY, never a
	// billing input).
	if err := goose.UpToContext(ctx, db, dir, 28); err != nil {
		t.Fatalf("goose up to 28: %v", err)
	}
	assertGooseVersion(t, ctx, db, 28)
	assertB4BenchmarkSchema(t, ctx, db, true)
	// C-6 submission smoke: an owner submission for an existing catalog
	// class/recipe; 'bogus' status is rejected; owner_id NULL = platform-run.
	mustExec(t, ctx, db, `INSERT INTO benchmark_submissions (id, owner_id, node_id, node_class, recipe_id, method, ctx_in, decode_tok_s, ttft_ms, status, created_at, updated_at)
		VALUES ('bsm_1', 'u_1', 'nd_1', 'dgx-spark-128g', 'rc_1', 'vllm-bench-serving', 300000, 55, 1400, 'submitted', now(), now())`)
	mustExec(t, ctx, db, `INSERT INTO benchmark_submissions (id, node_class, recipe_id, method, ctx_in, status, created_at, updated_at)
		VALUES ('bsm_p', 'dgx-spark-128g', 'rc_1', 'vllm-bench-serving', 300000, 'submitted', now(), now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO benchmark_submissions (id, node_class, recipe_id, method, ctx_in, status, created_at, updated_at)
		VALUES ('bsm_bad', 'dgx-spark-128g', 'rc_1', 'vllm-bench-serving', 300000, 'bogus', now(), now())`); err == nil {
		t.Fatal("submission with status 'bogus' accepted, want CHECK violation")
	}
	// C-6 record extension: an owner-sourced immutable record (the B4-04
	// service writes these after its validation gate); the source CHECK
	// pins platform|owner, and the pre-0028 seed row keeps its 'platform'
	// default.
	mustExec(t, ctx, db, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_image, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at, node_id, source)
		VALUES ('bm_28', 'dgx-spark-128g', 'rc_1', 'vllm/vllm-openai', '0.11.0', 'vllm-bench-serving', 128000, 60, 1300, now(), 'nd_1', 'owner')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at, source)
		VALUES ('bm_28bad', 'dgx-spark-128g', 'rc_1', '0.11.0', 'vllm-bench-serving', 64000, 60, 1300, now(), 'bogus')`); err == nil {
		t.Fatal("benchmark with source 'bogus' accepted, want CHECK violation")
	}
	var seedSource string
	if err := db.QueryRowContext(ctx, `SELECT source FROM benchmarks WHERE id = 'bm_1'`).Scan(&seedSource); err != nil || seedSource != "platform" {
		t.Fatalf("bm_1 source = %q err=%v, want the 'platform' default on the pre-0028 seed row", seedSource, err)
	}
	// C-7: one version per (version, region, model) — a second row of the
	// same version is the unique violation (an import writes a NEW version,
	// never mutating an existing one); prices are exact decimal, >= 0.
	mustExec(t, ctx, db, `INSERT INTO market_price_refs (id, version, source, as_of, region_id, model, price_in_1k, price_out_1k, imported_at)
		VALUES ('mpr_1', 1, 'official-api-prices-2026-12', '2026-12-01T00:00:00Z', 'cn-gd', 'DeepSeek-V4.1-Flash', 0.280000, 0.420000, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO market_price_refs (id, version, source, as_of, region_id, model, price_in_1k, price_out_1k, imported_at)
		VALUES ('mpr_dup', 1, 'official-api-prices-2026-12', '2026-12-01T00:00:00Z', 'cn-gd', 'DeepSeek-V4.1-Flash', 0.280000, 0.420000, now())`); err == nil {
		t.Fatal("duplicate (version, region_id, model) market ref accepted, want the unique-index violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO market_price_refs (id, version, source, as_of, region_id, model, price_in_1k, price_out_1k, imported_at)
		VALUES ('mpr_neg', 2, 's', '2026-12-01T00:00:00Z', 'cn-gd', 'DeepSeek-V4.1-Flash', -0.28, 0.42, now())`); err == nil {
		t.Fatal("negative market price accepted, want the >= 0 CHECK violation")
	}
	// 0028 down: the two new tables (with their rows and indexes) and the
	// benchmarks extension columns are dropped; the pre-0028 benchmark rows
	// survive the column drop (a plain drop never touches the 0020 data).
	if err := goose.DownToContext(ctx, db, dir, 27); err != nil {
		t.Fatalf("goose down to 27: %v", err)
	}
	assertGooseVersion(t, ctx, db, 27)
	assertB4BenchmarkSchema(t, ctx, db, false)
	var bmCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM benchmarks`).Scan(&bmCount); err != nil || bmCount < 1 {
		t.Fatalf("benchmarks after 0028 down = %d err=%v, want the pre-0028 rows to survive the column drop", bmCount, err)
	}
	// 0029: strategy router session routing (B4-02). token_sessions
	// records HOW each session was routed: strategy (NOT NULL, default
	// 'cheapest', three-value CHECK pinning the §6.18 vocabulary) plus the
	// exact-decimal top-3 score snapshot and the server-built degradation
	// reasons (nullable jsonb — pre-0029 rows keep NULL, no back-fill of
	// how old sessions were routed). The snapshot carries no key material
	// (hard rule 6): deployment ids, exact decimal strings, server
	// templates only.
	if err := goose.UpToContext(ctx, db, dir, 29); err != nil {
		t.Fatalf("goose up to 29: %v", err)
	}
	assertGooseVersion(t, ctx, db, 29)
	assertSessionRoutingColumns(t, ctx, db, true)
	// An explicitly routed session stores the strategy and the JSONB
	// snapshot; the pre-0029 row ts_1 keeps the 'cheapest' default and
	// NULL snapshots (the migration is additive on live data).
	mustExec(t, ctx, db, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, strategy, score_components, reasons)
		VALUES ('ts_29', 'ct_flow', 'ek_flow', 'pd_1', '\x29', 'wxyz', 'cn-gd', now(), now() + interval '1 hour',
			'best_value',
			'[{"deployment_id":"pd_1","score":"1.0000000000","terms":{"price":"1.000000"}}]',
			'[]')`)
	var strat string
	if err := db.QueryRowContext(ctx, `SELECT strategy FROM token_sessions WHERE id = 'ts_29'`).Scan(&strat); err != nil || strat != "best_value" {
		t.Fatalf("ts_29 strategy = %q err=%v, want best_value", strat, err)
	}
	var defaultStrat string
	if err := db.QueryRowContext(ctx, `SELECT strategy FROM token_sessions WHERE id = 'ts_1'`).Scan(&defaultStrat); err != nil || defaultStrat != "cheapest" {
		t.Fatalf("pre-0029 ts_1 strategy = %q err=%v, want the 'cheapest' default", defaultStrat, err)
	}
	// The CHECK pins the §6.18 vocabulary: an unknown strategy is rejected.
	if _, err := db.ExecContext(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, strategy)
		VALUES ('ts_29x', 'ct_flow', 'ek_flow', 'pd_1', '\x58', 'wxyz', 'cn-gd', now(), now() + interval '1 hour', 'bogus')`); err == nil {
		t.Fatal("token session with strategy 'bogus' accepted, want CHECK violation")
	}
	// 0029 down: the routing columns are dropped; the session rows (and
	// their deployment binding — the snapshot is report evidence only)
	// survive.
	if err := goose.DownToContext(ctx, db, dir, 28); err != nil {
		t.Fatalf("goose down to 28: %v", err)
	}
	assertGooseVersion(t, ctx, db, 28)
	assertSessionRoutingColumns(t, ctx, db, false)
	var sessionCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM token_sessions`).Scan(&sessionCount); err != nil || sessionCount < 2 {
		t.Fatalf("token_sessions after 0029 down = %d err=%v, want the rows to survive the column drop", sessionCount, err)
	}
	// Back to 35 so the next sections can step through 0030..0037.
	if err := goose.UpToContext(ctx, db, dir, 35); err != nil {
		t.Fatalf("goose up to 35: %v", err)
	}
	assertGooseVersion(t, ctx, db, 35)

	// 0030: node claim codes. Only a 32-byte hash fits the column.
	if _, err := db.ExecContext(ctx, `INSERT INTO node_claim_codes (node_id, code_hash, created_at, expires_at)
		VALUES ('nd_1', 'qnc_plaintext', now(), now() + interval '15 minutes')`); err == nil {
		t.Fatal("node_claim_codes accepted a value that is not a SHA-256 hash, want CHECK violation")
	}

	// 0032: perf_samples is append-only (rows may be inserted, never updated).
	mustExec(t, ctx, db, `INSERT INTO perf_samples (
		round_at, request_type, deployment_id, node_id, offer_id, region_id, recipe_id, model,
		outcome, started_at, first_token_ms, total_ms, tokens_in, tokens_out, output_chars,
		http_status, prober
	) VALUES (
		'2026-12-21T10:00:00Z', 'chat', 'pd_1', 'nd_2', 'of_migration_test', 'cn-gd', 'rc_1',
		'DeepSeek-V4.1-Flash', 'ok', '2026-12-21T10:00:00Z', 100, 500, 1000, 300, 1200, 200, 'probe_a'
	)`)
	if _, err := db.ExecContext(ctx, `UPDATE perf_samples SET total_ms = 501 WHERE offer_id = 'of_migration_test'`); err == nil {
		t.Fatal("UPDATE perf_samples accepted, want append-only trigger rejection")
	}
	mustExec(t, ctx, db, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ('pd_1', true, 0, 1, '2026-12-21T10:00:00Z', '2026-12-21T10:00:00Z')`)

	// 0033: board trail is append-only and non-updatable.
	var snapshotID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO board_snapshots
		(region_id, recipe_id, model, request_type, computed_at, window_start, settings_version, seed, body)
		VALUES ('cn-gd', 'rc_1', 'DeepSeek-V4.1-Flash', 'chat', now(), now() - interval '1 day', '2026-12-1', 1, '{}')
		RETURNING id`).Scan(&snapshotID); err != nil {
		t.Fatalf("insert board_snapshot: %v", err)
	}
	mustExec(t, ctx, db, `INSERT INTO board_changes
		(region_id, recipe_id, model, request_type, kind, reason_code, reason_text, reason_params, snapshot_after, created_at)
		VALUES ('cn-gd', 'rc_1', 'DeepSeek-V4.1-Flash', 'chat', 'leader_changed', 'first_leader', 'A is the first.', '{"to":"A"}', $1, now())`, snapshotID)
	if _, err := db.ExecContext(ctx, `UPDATE board_changes SET reason_text = 'x' WHERE snapshot_after = $1`, snapshotID); err == nil {
		t.Fatal("UPDATE board_changes accepted, want append-only trigger rejection")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM board_changes WHERE snapshot_after = $1`, snapshotID); err == nil {
		t.Fatal("DELETE board_changes accepted, want append-only trigger rejection")
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE board_changes`); err == nil {
		t.Fatal("TRUNCATE board_changes accepted, want append-only trigger rejection")
	}
	if _, err := db.ExecContext(ctx, `UPDATE board_snapshots SET model = 'x' WHERE id = $1`, snapshotID); err == nil {
		t.Fatal("UPDATE board_snapshots accepted, want append-only trigger rejection")
	}

	// 0034: saved route choice + contract route trail (B5-11). route_preferences
	// validates mode/offer pairing; route_changes is append-only; token_sessions
	// gains offer_id/board_snapshot_id and the two new strategies (fastest,
	// pinned).
	mustExec(t, ctx, db, `INSERT INTO route_preferences
		(contract_id, mode, offer_id, fallback, request_type, owner_locked, version, set_by_kind, set_by_id, updated_at)
		VALUES ('ct_flow', 'pinned', 'of_34', 'stop', 'coding', false, 1, 'agent', 'ag_1', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO route_preferences
		(contract_id, mode, offer_id, fallback, request_type, owner_locked, version, set_by_kind, set_by_id, updated_at)
		VALUES ('ct_flow_ls', 'pinned', NULL, 'next_best', 'chat', false, 1, 'agent', 'ag_1', now())`); err == nil {
		t.Fatal("route_preferences accepted mode=pinned without offer_id, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO route_preferences
		(contract_id, mode, offer_id, fallback, request_type, owner_locked, version, set_by_kind, set_by_id, updated_at)
		VALUES ('ct_flow_ls', 'auto', 'of_x', 'next_best', 'chat', false, 1, 'agent', 'ag_1', now())`); err == nil {
		t.Fatal("route_preferences accepted mode=auto with offer_id, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO route_changes
		(contract_id, wallet_id, region_id, kind, actor_kind, actor_id, from_offer_id, to_offer_id,
		 before, after, reason_code, reason_text, reason_params, note, board_snapshot_id, created_at)
		VALUES ('ct_flow', 'w_1', 'cn-gd', 'preference_changed', 'agent', 'ag_1', 'of_1', 'of_34',
		 '{"mode":"pinned","offer_id":"of_1","fallback":"next_best","request_type":"chat","owner_locked":false}',
		 '{"mode":"pinned","offer_id":"of_34","fallback":"stop","request_type":"coding","owner_locked":false}',
		 'pinned_by_request', 'Choice changed to always use A.', '{"to":"A","to_rank_text":"not ranked"}',
		 'my note', $1, now())`, snapshotID)
	// A system actor needs no actor_id; an agent actor does.
	mustExec(t, ctx, db, `INSERT INTO route_changes
		(contract_id, wallet_id, region_id, kind, actor_kind, reason_code, reason_text, reason_params, created_at)
		VALUES ('ct_flow', 'w_1', 'cn-gd', 'provider_changed', 'system', 'strategy_order',
		 'Changed by rule', '{"from":"A","to":"B","strategy":"fastest"}', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO route_changes
		(contract_id, wallet_id, region_id, kind, actor_kind, reason_code, reason_text, reason_params, created_at)
		VALUES ('ct_flow', 'w_1', 'cn-gd', 'provider_changed', 'agent', 'strategy_order',
		 'Changed by rule', '{"from":"A","to":"B","strategy":"fastest"}', now())`); err == nil {
		t.Fatal("route_changes accepted actor_kind=agent without actor_id, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO route_changes
		(contract_id, wallet_id, region_id, kind, actor_kind, actor_id, reason_code, reason_text, reason_params, note, created_at)
		VALUES ('ct_flow', 'w_1', 'cn-gd', 'bogus', 'agent', 'ag_1', 'x', 'x', '{}', repeat('x', 301), now())`); err == nil {
		t.Fatal("route_changes accepted kind=bogus / 301-char note, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO route_changes
		(contract_id, wallet_id, region_id, kind, actor_kind, actor_id, reason_code, reason_text, reason_params, note, created_at)
		VALUES ('ct_flow', 'w_1', 'cn-gd', 'preference_changed', 'agent', 'ag_1', 'pinned_by_request', 'x', '{}', repeat('x', 301), now())`); err == nil {
		t.Fatal("route_changes accepted a 301-character note, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `UPDATE route_changes SET reason_text = 'x' WHERE contract_id = 'ct_flow'`); err == nil {
		t.Fatal("UPDATE route_changes accepted, want append-only trigger rejection")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM route_changes WHERE contract_id = 'ct_flow'`); err == nil {
		t.Fatal("DELETE route_changes accepted, want append-only trigger rejection")
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE route_changes`); err == nil {
		t.Fatal("TRUNCATE route_changes accepted, want append-only trigger rejection")
	}
	mustExec(t, ctx, db, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, strategy, offer_id, board_snapshot_id)
		VALUES ('ts_34', 'ct_flow', 'ek_flow', 'pd_1', '\x34', 'wxyz', 'cn-gd', now(), now() + interval '1 hour', 'fastest', 'of_34', $1)`, snapshotID)
	if _, err := db.ExecContext(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, strategy)
		VALUES ('ts_34x', 'ct_flow', 'ek_flow', 'pd_1', '\x44', 'wxyz', 'cn-gd', now(), now() + interval '1 hour', 'bogus')`); err == nil {
		t.Fatal("token session strategy 'bogus' accepted after 0034, want CHECK violation")
	}
	// 0034 down: route tables dropped, the new session columns dropped, and
	// the two new strategies folded back to cheapest under the old CHECK.
	if err := goose.DownToContext(ctx, db, dir, 33); err != nil {
		t.Fatalf("goose down to 33: %v", err)
	}
	assertGooseVersion(t, ctx, db, 33)
	assertTableExists(t, ctx, db, "route_preferences", false)
	assertTableExists(t, ctx, db, "route_changes", false)
	var hasOfferID, hasBoardSnapshot bool
	if err := db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='token_sessions' AND column_name='offer_id'),
		EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='token_sessions' AND column_name='board_snapshot_id')`).Scan(&hasOfferID, &hasBoardSnapshot); err != nil {
		t.Fatalf("query token_sessions 0034 columns: %v", err)
	}
	if hasOfferID || hasBoardSnapshot {
		t.Fatalf("token_sessions columns after 0034 down: offer_id=%v board_snapshot_id=%v, want false/false", hasOfferID, hasBoardSnapshot)
	}
	var folded string
	if err := db.QueryRowContext(ctx, `SELECT strategy FROM token_sessions WHERE id = 'ts_34'`).Scan(&folded); err != nil || folded != "cheapest" {
		t.Fatalf("ts_34 strategy after 0034 down = %q err=%v, want cheapest", folded, err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, strategy)
		VALUES ('ts_34y', 'ct_flow', 'ek_flow', 'pd_1', '\x45', 'wxyz', 'cn-gd', now(), now() + interval '1 hour', 'fastest')`); err == nil {
		t.Fatal("token session strategy 'fastest' accepted after 0034 down, want old CHECK violation")
	}
	// Back to 35 so the next sections can step through 0035..0038.
	if err := goose.UpToContext(ctx, db, dir, 35); err != nil {
		t.Fatalf("goose up to 35 after 0034 down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 35)

	// 0035: AUTH-X recovery codes (hashed at rest, unique hash, user FK).
	if err := goose.UpToContext(ctx, db, dir, 35); err != nil {
		t.Fatalf("goose up to 35: %v", err)
	}
	assertGooseVersion(t, ctx, db, 35)
	mustExec(t, ctx, db, `INSERT INTO recovery_codes (user_id, code_hash, created_at)
		VALUES ('u_1', '\x3535353535353535353535353535353535353535353535353535353535353535', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash, created_at)
		VALUES ('u_1', '\x3535353535353535353535353535353535353535353535353535353535353535', now())`); err == nil {
		t.Fatal("duplicate recovery code hash accepted, want UNIQUE violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash, created_at)
		VALUES ('u_missing', '\x3636363636363636363636363636363636363636363636363636363636363636', now())`); err == nil {
		t.Fatal("recovery code for missing user accepted, want FK violation")
	}
	if err := goose.DownToContext(ctx, db, dir, 34); err != nil {
		t.Fatalf("goose down to 34: %v", err)
	}
	assertGooseVersion(t, ctx, db, 34)
	assertTableExists(t, ctx, db, "recovery_codes", false)
	if err := goose.UpToContext(ctx, db, dir, 35); err != nil {
		t.Fatalf("goose up to 35 after 0035 down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 35)
	assertTableExists(t, ctx, db, "recovery_codes", true)

	// 0036: audit M4 per-node tunnel credentials (hashed token, node FK,
	// version check, revoked_at).
	if err := goose.UpToContext(ctx, db, dir, 36); err != nil {
		t.Fatalf("goose up to 36: %v", err)
	}
	assertGooseVersion(t, ctx, db, 36)
	assertTableExists(t, ctx, db, "node_tunnel_credentials", true)
	mustExec(t, ctx, db, `INSERT INTO node_tunnel_credentials (node_id, token_hash, credential_version, issued_at)
		VALUES ('nd_1', '\x3636363636363636363636363636363636363636363636363636363636363636', 1, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO node_tunnel_credentials (node_id, token_hash, credential_version, issued_at)
		VALUES ('nd_1', '\x3737373737373737373737373737373737373737373737373737373737373737', 2, now())`); err == nil {
		t.Fatal("second tunnel credential for same node accepted, want PRIMARY KEY violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_tunnel_credentials (node_id, token_hash, credential_version, issued_at)
		VALUES ('nd_missing', '\x3838383838383838383838383838383838383838383838383838383838383838', 1, now())`); err == nil {
		t.Fatal("tunnel credential for missing node accepted, want FK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_tunnel_credentials (node_id, token_hash, credential_version, issued_at)
		VALUES ('nd_badver', '\x3939393939393939393939393939393939393939393939393939393939393939', 0, now())`); err == nil {
		t.Fatal("tunnel credential with version 0 accepted, want CHECK violation")
	}

	// 0037: audit M5 webhook secret envelope encryption. The legacy plaintext
	// secret_key column is gone; only ciphertext + KEK metadata remain.
	if err := goose.UpToContext(ctx, db, dir, 37); err != nil {
		t.Fatalf("goose up to 37: %v", err)
	}
	assertGooseVersion(t, ctx, db, 37)
	var legacySecretCol, encryptedCols int
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*)::int FROM information_schema.columns WHERE table_name='webhook_subscriptions' AND column_name='secret_key'),
		(SELECT count(*)::int FROM information_schema.columns WHERE table_name='webhook_subscriptions' AND column_name IN ('secret_ciphertext','secret_wrapped_key','secret_key_id','secret_key_version'))`).
		Scan(&legacySecretCol, &encryptedCols); err != nil {
		t.Fatalf("inspect webhook subscription columns: %v", err)
	}
	if legacySecretCol != 0 || encryptedCols != 4 {
		t.Fatalf("webhook secret columns legacy=%d encrypted=%d, want 0/4", legacySecretCol, encryptedCols)
	}
	mustExec(t, ctx, db, `INSERT INTO webhook_subscriptions (id, wallet_id, agent_id, url, secret_hash, secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version, event_globs, status, after_event_id, created_at)
		VALUES ('whs_env', 'w_1', 'ag_1', 'https://example.com/hook', '\x00', decode(repeat('aa', 32), 'hex'), decode(repeat('bb', 32), 'hex'), 'dev-key', 1, ARRAY['lease.*'], 'active', 0, now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO webhook_subscriptions (id, wallet_id, agent_id, url, secret_hash, secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version, event_globs, status, after_event_id, created_at)
		VALUES ('whs_plain', 'w_1', 'ag_1', 'https://example.com/hook', '\x00', '\x01', '\x02', 'dev-key', 1, ARRAY['*'], 'active', 0, now())`); err == nil {
		t.Fatal("short webhook secret envelope accepted, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO webhook_subscriptions (id, wallet_id, agent_id, url, secret_hash, secret_key, event_globs, status, after_event_id, created_at)
		VALUES ('whs_legacy', 'w_1', 'ag_1', 'https://example.com/hook', '\x00', '\x01', ARRAY['*'], 'active', 0, now())`); err == nil {
		t.Fatal("legacy plaintext secret_key column still accepted")
	}
	if err := goose.DownToContext(ctx, db, dir, 36); err != nil {
		t.Fatalf("goose down to 36: %v", err)
	}
	assertGooseVersion(t, ctx, db, 36)
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*)::int FROM information_schema.columns WHERE table_name='webhook_subscriptions' AND column_name='secret_key'),
		(SELECT count(*)::int FROM information_schema.columns WHERE table_name='webhook_subscriptions' AND column_name IN ('secret_ciphertext','secret_wrapped_key','secret_key_id','secret_key_version'))`).
		Scan(&legacySecretCol, &encryptedCols); err != nil {
		t.Fatalf("inspect webhook columns after 0037 down: %v", err)
	}
	if legacySecretCol != 1 || encryptedCols != 0 {
		t.Fatalf("after 0037 down legacy=%d encrypted=%d, want 1/0", legacySecretCol, encryptedCols)
	}
	if err := goose.UpToContext(ctx, db, dir, 37); err != nil {
		t.Fatalf("goose up to 37 after 0037 down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 37)

	// 0038: B5-15 model checks (append-only per-check rows; inconclusive is a
	// valid result, unknown results and UPDATE/DELETE are refused).
	if err := goose.UpToContext(ctx, db, dir, 38); err != nil {
		t.Fatalf("goose up to 38: %v", err)
	}
	assertGooseVersion(t, ctx, db, 38)
	assertTableExists(t, ctx, db, "model_checks", true)
	mustExec(t, ctx, db, `INSERT INTO model_checks
		(deployment_id, offer_id, recipe_id, test_version, result, scores, checked_at)
		VALUES ('pd_1', 'of_migration_test', 'rc_1', 'v1', 'pass', '{"correct":24}', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO model_checks
		(deployment_id, offer_id, recipe_id, test_version, result, scores, checked_at)
		VALUES ('pd_1', 'of_migration_test', 'rc_1', 'v1', 'bogus', '{}', now())`); err == nil {
		t.Fatal("model_checks accepted unknown result, want CHECK violation")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO model_checks
		(deployment_id, offer_id, recipe_id, test_version, result, scores, checked_at)
		VALUES ('pd_missing', 'of_migration_test', 'rc_1', 'v1', 'pass', '{}', now())`); err == nil {
		t.Fatal("model_checks accepted missing deployment, want FK violation")
	}
	if _, err := db.ExecContext(ctx, `UPDATE model_checks SET result = 'fail'`); err == nil {
		t.Fatal("model_checks UPDATE succeeded, want append-only refusal")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM model_checks`); err == nil {
		t.Fatal("model_checks DELETE succeeded, want append-only refusal")
	}
	if err := goose.DownToContext(ctx, db, dir, 37); err != nil {
		t.Fatalf("goose down to 37: %v", err)
	}
	assertGooseVersion(t, ctx, db, 37)
	assertTableExists(t, ctx, db, "model_checks", false)
	if err := goose.UpToContext(ctx, db, dir, 38); err != nil {
		t.Fatalf("goose up to 38 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 38)
	assertTableExists(t, ctx, db, "model_checks", true)

	// 0039: contract proposal flow (confirmations kind widened with
	// contract_change; one pending contract proposal per lease).
	if err := goose.UpToContext(ctx, db, dir, 39); err != nil {
		t.Fatalf("goose up to 39: %v", err)
	}
	assertGooseVersion(t, ctx, db, 39)
	var checkDef string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'confirmations_kind_check'`).Scan(&checkDef); err != nil || !strings.Contains(checkDef, "contract_change") {
		t.Fatalf("0039 confirmations kind check = %q err=%v, want contract_change", checkDef, err)
	}
	var pendingIndex int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_indexes WHERE tablename = 'contract_proposals' AND indexname = 'contract_proposals_one_pending_idx'`).Scan(&pendingIndex); err != nil || pendingIndex != 1 {
		t.Fatalf("0039 pending proposal index = %d err=%v, want 1", pendingIndex, err)
	}
	if err := goose.DownToContext(ctx, db, dir, 38); err != nil {
		t.Fatalf("goose down to 38: %v", err)
	}
	assertGooseVersion(t, ctx, db, 38)
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'confirmations_kind_check'`).Scan(&checkDef); err != nil || strings.Contains(checkDef, "contract_change") {
		t.Fatalf("0039 down confirmations kind check = %q err=%v, want contract_change removed", checkDef, err)
	}
	if err := goose.UpToContext(ctx, db, dir, 39); err != nil {
		t.Fatalf("goose up to 39 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 39)

	// 0040: usage ingest dead-letter columns + constraints.
	if err := goose.UpToContext(ctx, db, dir, 40); err != nil {
		t.Fatalf("goose up to 40: %v", err)
	}
	assertGooseVersion(t, ctx, db, 40)
	var deadLetterCols int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'usage_batches' AND column_name IN ('ingest_attempts','dead_lettered_at','dead_letter_reason')`).Scan(&deadLetterCols); err != nil || deadLetterCols != 3 {
		t.Fatalf("0040 dead-letter columns = %d err=%v, want 3", deadLetterCols, err)
	}
	if err := goose.DownToContext(ctx, db, dir, 39); err != nil {
		t.Fatalf("goose down to 39: %v", err)
	}
	assertGooseVersion(t, ctx, db, 39)
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'usage_batches' AND column_name IN ('ingest_attempts','dead_lettered_at','dead_letter_reason')`).Scan(&deadLetterCols); err != nil || deadLetterCols != 0 {
		t.Fatalf("0040 down dead-letter columns = %d err=%v, want 0", deadLetterCols, err)
	}
	if err := goose.UpToContext(ctx, db, dir, 40); err != nil {
		t.Fatalf("goose up to 40 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 40)

	// 0041: migration placement accepted_at/placed_at columns + CHECK.
	if err := goose.UpToContext(ctx, db, dir, 41); err != nil {
		t.Fatalf("goose up to 41: %v", err)
	}
	assertGooseVersion(t, ctx, db, 41)
	var placementCols int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'migration_offers' AND column_name IN ('accepted_at','placed_at')`).Scan(&placementCols); err != nil || placementCols != 2 {
		t.Fatalf("0041 placement columns = %d err=%v, want 2", placementCols, err)
	}
	if err := goose.DownToContext(ctx, db, dir, 40); err != nil {
		t.Fatalf("goose down to 40: %v", err)
	}
	assertGooseVersion(t, ctx, db, 40)
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'migration_offers' AND column_name IN ('accepted_at','placed_at')`).Scan(&placementCols); err != nil || placementCols != 0 {
		t.Fatalf("0041 down placement columns = %d err=%v, want 0", placementCols, err)
	}
	if err := goose.UpToContext(ctx, db, dir, 41); err != nil {
		t.Fatalf("goose up to 41 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 41)

	// 0042: audit_log wallet_id scope column + index.
	if err := goose.UpToContext(ctx, db, dir, 42); err != nil {
		t.Fatalf("goose up to 42: %v", err)
	}
	assertGooseVersion(t, ctx, db, 42)
	var auditWalletCol int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'audit_log' AND column_name = 'wallet_id'`).Scan(&auditWalletCol); err != nil || auditWalletCol != 1 {
		t.Fatalf("0042 audit_log.wallet_id columns = %d err=%v, want 1", auditWalletCol, err)
	}
	if err := goose.DownToContext(ctx, db, dir, 41); err != nil {
		t.Fatalf("goose down to 41: %v", err)
	}
	assertGooseVersion(t, ctx, db, 41)
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'audit_log' AND column_name = 'wallet_id'`).Scan(&auditWalletCol); err != nil || auditWalletCol != 0 {
		t.Fatalf("0042 down audit_log.wallet_id columns = %d err=%v, want 0", auditWalletCol, err)
	}
	if err := goose.UpToContext(ctx, db, dir, 42); err != nil {
		t.Fatalf("goose up to 42 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 42)

	// 0043: notify_nightly_deliveries table.
	if err := goose.UpToContext(ctx, db, dir, 43); err != nil {
		t.Fatalf("goose up to 43: %v", err)
	}
	assertGooseVersion(t, ctx, db, 43)
	assertTableExists(t, ctx, db, "notify_nightly_deliveries", true)
	if err := goose.DownToContext(ctx, db, dir, 42); err != nil {
		t.Fatalf("goose down to 42: %v", err)
	}
	assertGooseVersion(t, ctx, db, 42)
	assertTableExists(t, ctx, db, "notify_nightly_deliveries", false)
	if err := goose.UpToContext(ctx, db, dir, 43); err != nil {
		t.Fatalf("goose up to 43 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 43)

	// 0044: benchmarks measurement-identity unique index (append-only
	// corrections with a newer measured_at remain legal).
	if err := goose.UpToContext(ctx, db, dir, 44); err != nil {
		t.Fatalf("goose up to 44: %v", err)
	}
	assertGooseVersion(t, ctx, db, 44)
	var benchIdentityIdx int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_indexes
		WHERE schemaname = 'public' AND indexname = 'benchmarks_measurement_identity_idx'`).Scan(&benchIdentityIdx); err != nil || benchIdentityIdx != 1 {
		t.Fatalf("0044 benchmarks_measurement_identity_idx indexes = %d err=%v, want 1", benchIdentityIdx, err)
	}
	mustExec(t, ctx, db, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_image, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at, node_id, source)
		VALUES ('bm_44_a', 'dgx-spark-128g', 'rc_1', 'vllm/vllm-openai', '0.11.0', 'vllm-bench-serving', 128000, 60, 1300, '2026-12-01T00:00:00Z', NULL, 'platform')`)
	if _, err := db.ExecContext(ctx, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_image, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at, node_id, source)
		VALUES ('bm_44_b', 'dgx-spark-128g', 'rc_1', 'vllm/vllm-openai', '0.11.0', 'vllm-bench-serving', 128000, 60, 1300, '2026-12-01T00:00:00Z', NULL, 'platform')`); err == nil {
		t.Fatal("duplicate benchmark measurement identity was accepted, want UNIQUE violation")
	}
	mustExec(t, ctx, db, `INSERT INTO benchmarks (id, node_class, recipe_id, engine_image, engine_version, method, ctx_in, decode_tok_s, ttft_ms, measured_at, node_id, source)
		VALUES ('bm_44_c', 'dgx-spark-128g', 'rc_1', 'vllm/vllm-openai', '0.11.0', 'vllm-bench-serving', 128000, 61, 1290, '2026-12-02T00:00:00Z', NULL, 'platform')`)
	if err := goose.DownToContext(ctx, db, dir, 43); err != nil {
		t.Fatalf("goose down to 43: %v", err)
	}
	assertGooseVersion(t, ctx, db, 43)
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_indexes
		WHERE schemaname = 'public' AND indexname = 'benchmarks_measurement_identity_idx'`).Scan(&benchIdentityIdx); err != nil || benchIdentityIdx != 0 {
		t.Fatalf("0044 down benchmarks_measurement_identity_idx indexes = %d err=%v, want 0", benchIdentityIdx, err)
	}
	if err := goose.UpToContext(ctx, db, dir, 44); err != nil {
		t.Fatalf("goose up to 44 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 44)

	// 0045: wallet_topups opening rows + append-only triggers + lease_app
	// privilege revoke.
	if err := goose.UpToContext(ctx, db, dir, 45); err != nil {
		t.Fatalf("goose up to 45: %v", err)
	}
	assertGooseVersion(t, ctx, db, 45)
	assertTableExists(t, ctx, db, "wallet_topups", true)
	var openingRows int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM wallet_topups WHERE kind = 'opening'`).Scan(&openingRows); err != nil || openingRows == 0 {
		t.Fatalf("0045 wallet_topups opening rows = %d err=%v, want > 0 for existing wallets", openingRows, err)
	}
	var wtInsert, wtUpdate, wtDelete bool
	if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('lease_app','wallet_topups','INSERT'),
		has_table_privilege('lease_app','wallet_topups','UPDATE'),
		has_table_privilege('lease_app','wallet_topups','DELETE')`).Scan(&wtInsert, &wtUpdate, &wtDelete); err != nil {
		t.Fatalf("0045 wallet_topups privileges: %v", err)
	}
	if !wtInsert || wtUpdate || wtDelete {
		t.Fatalf("0045 lease_app wallet_topups insert=%v update=%v delete=%v, want insert true, update/delete false", wtInsert, wtUpdate, wtDelete)
	}
	// A wallet inserted after the migration gets its opening row via trigger.
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_45_open', '2026-01-01T00:00:00Z')`)
	mustExec(t, ctx, db, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ('w_45_open', 'u_45_open', 'cn-gd', 'CNY', 12.5, 2.5)`)
	var openAmount string
	if err := db.QueryRowContext(ctx, `SELECT amount::text FROM wallet_topups WHERE wallet_id = 'w_45_open' AND kind = 'opening'`).Scan(&openAmount); err != nil || openAmount != "15.000000" {
		t.Fatalf("0045 trigger opening amount = %q err=%v, want 15.000000", openAmount, err)
	}
	for _, q := range []string{
		`UPDATE wallet_topups SET amount = amount WHERE wallet_id = 'w_45_open'`,
		`DELETE FROM wallet_topups WHERE wallet_id = 'w_45_open'`,
		`TRUNCATE wallet_topups`,
	} {
		if _, err := db.ExecContext(ctx, q); err == nil {
			t.Fatalf("0045 wallet_topups accepted %q, want append-only trigger rejection", q)
		}
	}
	if err := goose.DownToContext(ctx, db, dir, 44); err != nil {
		t.Fatalf("goose down to 44: %v", err)
	}
	assertGooseVersion(t, ctx, db, 44)
	assertTableExists(t, ctx, db, "wallet_topups", false)
	var funcCount int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_proc WHERE proname = 'wallet_opening_row'`).Scan(&funcCount); err != nil || funcCount != 0 {
		t.Fatalf("0045 down wallet_opening_row functions = %d err=%v, want 0", funcCount, err)
	}
	if err := goose.UpToContext(ctx, db, dir, 45); err != nil {
		t.Fatalf("goose up to 45 after down: %v", err)
	}
	assertGooseVersion(t, ctx, db, 45)

	// Full rollback: every migration down to version 0.
	if err := goose.DownToContext(ctx, db, dir, 0); err != nil {
		t.Fatalf("goose down to 0: %v", err)
	}
	assertGooseVersion(t, ctx, db, 0)
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, false)
	}

	// Up/down must be repeatable.
	if err := goose.UpContext(ctx, db, dir); err != nil {
		t.Fatalf("goose up after down: %v", err)
	}
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, true)
	}
	if err := goose.DownToContext(ctx, db, dir, 0); err != nil {
		t.Fatalf("second goose down to 0: %v", err)
	}
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, false)
	}
}

func mustExec(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func assertTableExists(t *testing.T, ctx context.Context, db *sql.DB, table string, want bool) {
	t.Helper()
	var regclass sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)`, "public."+table).Scan(&regclass); err != nil {
		t.Fatalf("to_regclass(%s): %v", table, err)
	}
	if regclass.Valid != want {
		t.Fatalf("table %s exists = %v, want %v", table, regclass.Valid, want)
	}
}

func assertGooseVersion(t *testing.T, ctx context.Context, db *sql.DB, want int64) {
	t.Helper()
	got, err := goose.GetDBVersionContext(ctx, db)
	if err != nil {
		t.Fatalf("goose version: %v", err)
	}
	if got != want {
		t.Fatalf("goose version = %d, want %d", got, want)
	}
}

// assertChargesKindCheck pins the definition of charges_kind_check: the four
// 0005 kinds are always present; plan_purchase is present only after 0023 up
// (and only while the 0023 down guard skipped its restore).
func assertChargesKindCheck(t *testing.T, ctx context.Context, db *sql.DB, wantPlanPurchase bool) {
	t.Helper()
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.charges'::regclass AND conname = 'charges_kind_check'`).Scan(&def); err != nil {
		t.Fatalf("charges_kind_check constraint missing: %v", err)
	}
	for _, kind := range []string{"rental_hour", "usage", "credit", "refund"} {
		if !strings.Contains(def, "'"+kind+"'") {
			t.Fatalf("charges_kind_check missing kind %s: %s", kind, def)
		}
	}
	if hasPlanPurchase := strings.Contains(def, "'plan_purchase'"); hasPlanPurchase != wantPlanPurchase {
		t.Fatalf("charges_kind_check plan_purchase = %v, want %v: %s", hasPlanPurchase, wantPlanPurchase, def)
	}
}

// assertConfirmationsKindCheck pins the definition of
// confirmations_kind_check: the five 0005 kinds are always present;
// lessor_onboarding is present only after 0025 up (or while the 0025 down
// guard skipped its restore because a row still exists).
func assertConfirmationsKindCheck(t *testing.T, ctx context.Context, db *sql.DB, wantLessorOnboarding bool) {
	t.Helper()
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.confirmations'::regclass AND conname = 'confirmations_kind_check'`).Scan(&def); err != nil {
		t.Fatalf("confirmations_kind_check constraint missing: %v", err)
	}
	for _, kind := range []string{"create_lease", "renew", "topup", "policy_change", "cap_raise"} {
		if !strings.Contains(def, "'"+kind+"'") {
			t.Fatalf("confirmations_kind_check missing kind %s: %s", kind, def)
		}
	}
	if hasLessor := strings.Contains(def, "'lessor_onboarding'"); hasLessor != wantLessorOnboarding {
		t.Fatalf("confirmations_kind_check lessor_onboarding = %v, want %v: %s", hasLessor, wantLessorOnboarding, def)
	}
}

func assertUsageBatchMeasurementColumns(t *testing.T, ctx context.Context, db *sql.DB, want bool) {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'usage_batches' AND column_name IN ('duration_ms', 'ttft_ms')`).Scan(&n); err != nil {
		t.Fatalf("count usage_batches measurement columns: %v", err)
	}
	if want {
		if n != 2 {
			t.Fatalf("usage_batches measurement columns present = %d, want 2", n)
		}
		return
	}
	if n != 0 {
		t.Fatalf("usage_batches still has %d of duration_ms/ttft_ms after 0023 down, want 0", n)
	}
}

// assertLessorSupplyColumns pins the 0024 column additions (nodes.owner_id,
// ledger_entries.owner_id, lessor_profiles.reputation_score + uptime_pct):
// present after up, all gone after the 0024 down.
func assertLessorSupplyColumns(t *testing.T, ctx context.Context, db *sql.DB, want bool) {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM information_schema.columns
		WHERE table_schema = 'public' AND (
			(table_name = 'nodes' AND column_name = 'owner_id')
			OR (table_name = 'ledger_entries' AND column_name = 'owner_id')
			OR (table_name = 'lessor_profiles' AND column_name IN ('reputation_score', 'uptime_pct')))
	`).Scan(&n); err != nil {
		t.Fatalf("count 0024 supply columns: %v", err)
	}
	if want && n != 4 {
		t.Fatalf("0024 supply columns present = %d, want 4", n)
	}
	if !want && n != 0 {
		t.Fatalf("0024 supply columns still present after down = %d, want 0", n)
	}
}

// assertLeasePeriodHoursColumn pins the 0026 column addition
// (leases.period_hours, B3-05 short slots): present with its NULL-or->=1
// CHECK after up, gone after the 0026 down.
func assertLeasePeriodHoursColumn(t *testing.T, ctx context.Context, db *sql.DB, want bool) {
	t.Helper()
	var col sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT max(column_name) FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'leases' AND column_name = 'period_hours'`).Scan(&col); err != nil {
		t.Fatalf("query leases.period_hours: %v", err)
	}
	if col.Valid != want {
		t.Fatalf("leases.period_hours exists = %v, want %v", col.Valid, want)
	}
	if !want {
		return
	}
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conrelid = 'public.leases'::regclass AND conname = 'leases_period_hours_check'`).Scan(&def); err != nil {
		t.Fatalf("leases_period_hours_check missing: %v", err)
	}
	if !strings.Contains(def, "(period_hours IS NULL) OR") || !strings.Contains(def, ">= 1") {
		t.Fatalf("leases_period_hours_check def = %q, want a nullable CHECK (>= 1)", def)
	}
}

// assertLessorConsoleSchema pins the 0027 shape (B3-09 owner console): the
// payouts.idempotency_key column + UNIQUE payouts_owner_idem_idx index
// (wantDedupe) and the 'rejected' value in lessor_profiles_status_check
// (wantRejected). After the 0027 up both hold; after the (guarded) 0027
// down the column and index are gone, and the status CHECK reverts to the
// 0024 three values — or stays four-valued when the guard skipped its
// restore because a 'rejected' row still exists.
func assertLessorConsoleSchema(t *testing.T, ctx context.Context, db *sql.DB, wantDedupe, wantRejected bool) {
	t.Helper()
	var col sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT max(column_name) FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'payouts' AND column_name = 'idempotency_key'`).Scan(&col); err != nil {
		t.Fatalf("query payouts.idempotency_key: %v", err)
	}
	if col.Valid != wantDedupe {
		t.Fatalf("payouts.idempotency_key exists = %v, want %v", col.Valid, wantDedupe)
	}
	var idx int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_indexes
		WHERE schemaname = 'public' AND indexname = 'payouts_owner_idem_idx'`).Scan(&idx); err != nil {
		t.Fatalf("count payouts_owner_idem_idx: %v", err)
	}
	if (idx == 1) != wantDedupe {
		t.Fatalf("payouts_owner_idem_idx present = %d, want %v", idx, wantDedupe)
	}
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conrelid = 'public.lessor_profiles'::regclass AND conname = 'lessor_profiles_status_check'`).Scan(&def); err != nil {
		t.Fatalf("lessor_profiles_status_check missing: %v", err)
	}
	for _, status := range []string{"'pending'", "'active'", "'suspended'"} {
		if !strings.Contains(def, status) {
			t.Fatalf("lessor_profiles_status_check missing %s: %s", status, def)
		}
	}
	if hasRejected := strings.Contains(def, "'rejected'"); hasRejected != wantRejected {
		t.Fatalf("lessor_profiles_status_check 'rejected' = %v, want %v: %s", hasRejected, wantRejected, def)
	}
}

// assertB4BenchmarkSchema pins the 0028 B4 benchmark/market-data schema
// (B4-03, IMPLEMENTATION §5): the two new tables with their indexes and the
// additive benchmarks columns. want=false after the 0028 down: everything 0028
// added is gone, and the pre-0028 benchmarks rows survive the column drop.
func assertB4BenchmarkSchema(t *testing.T, ctx context.Context, db *sql.DB, want bool) {
	assertTableExists(t, ctx, db, "benchmark_submissions", want)
	assertTableExists(t, ctx, db, "market_price_refs", want)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'benchmarks'
		AND column_name IN ('engine_image','node_id','source')`).Scan(&n); err != nil {
		t.Fatalf("count benchmarks 0028 columns: %v", err)
	}
	if want && n != 3 {
		t.Fatalf("benchmarks 0028 columns = %d, want 3 (engine_image, node_id, source)", n)
	}
	if !want && n != 0 {
		t.Fatalf("benchmarks 0028 columns = %d after down, want 0", n)
	}
	for _, idx := range []string{"benchmark_submissions_owner_idx", "market_price_refs_region_model_idx"} {
		var m int
		if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM pg_indexes
			WHERE schemaname = 'public' AND indexname = $1`, idx).Scan(&m); err != nil {
			t.Fatalf("count index %s: %v", idx, err)
		}
		if (want && m != 1) || (!want && m != 0) {
			t.Fatalf("index %s present = %d, want %v", idx, m, want)
		}
	}
}

// assertSessionRoutingColumns pins the 0029 shape (B4-02 session routing):
// token_sessions.strategy (NOT NULL, default 'cheapest', the three-value
// §6.18 CHECK) plus the nullable jsonb snapshot columns score_components
// and reasons. Present after up, all gone after the 0029 down.
func assertSessionRoutingColumns(t *testing.T, ctx context.Context, db *sql.DB, want bool) {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*)::int FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'token_sessions'
		AND column_name IN ('strategy','score_components','reasons')`).Scan(&n); err != nil {
		t.Fatalf("count token_sessions routing columns: %v", err)
	}
	if want && n != 3 {
		t.Fatalf("token_sessions routing columns present = %d, want 3", n)
	}
	if !want && n != 0 {
		t.Fatalf("token_sessions routing columns still present after down = %d, want 0", n)
	}
	if !want {
		return
	}
	var def string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conrelid = 'public.token_sessions'::regclass AND conname = 'token_sessions_strategy_check'`).Scan(&def); err != nil {
		t.Fatalf("token_sessions_strategy_check missing: %v", err)
	}
	for _, s := range []string{"'cheapest'", "'best_value'", "'strongest'"} {
		if !strings.Contains(def, s) {
			t.Fatalf("token_sessions_strategy_check missing %s: %s", s, def)
		}
	}
	var dflt sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT column_default FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'token_sessions' AND column_name = 'strategy'`).Scan(&dflt); err != nil {
		t.Fatalf("query token_sessions.strategy default: %v", err)
	}
	if !dflt.Valid || !strings.Contains(dflt.String, "'cheapest'") {
		t.Fatalf("token_sessions.strategy default = %q, want 'cheapest'", dflt.String)
	}
}
