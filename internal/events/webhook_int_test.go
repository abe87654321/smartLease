package events_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"bytes"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/secretenc"
)

type intResolver struct{}

func (intResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

type intRoundTrip func(*http.Request) (*http.Response, error)

func (f intRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInt_WebhookSubscriptionDeliveryPersistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, sqlDB := openEventsTestPool(t)

	suffix := time.Now().UnixNano()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	userID := fmt.Sprintf("u_whint_%d", suffix)
	walletID := fmt.Sprintf("w_whint_%d", suffix)
	agentID := fmt.Sprintf("ag_whint_%d", suffix)
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 0, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'webhook integration agent', $3, 'ed25519:00000009', 'active', now())`, agentID, walletID, []byte{9}); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	// An old event before subscription creation must not be delivered.
	oldEventID := insertEvent(t, ctx, sqlDB, walletID, agentID, "lease.signed", `{"lease_id":"ls_old"}`, time.Now().UTC().Add(-time.Minute))

	now := time.Now().UTC().Truncate(time.Microsecond)
	calls := 0
	var deliveryEventID string
	client := &http.Client{Transport: intRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		deliveryEventID = r.Header.Get(events.WebhookEventIDHeader)
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(r.Header.Get(events.WebhookSignatureHeader), "t=") {
			return nil, fmt.Errorf("missing signature header")
		}
		if len(body) == 0 {
			return nil, fmt.Errorf("empty webhook body")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}
	keyID := secretenc.KeyID{ID: "int-webhook-key", Version: 1}
	cipher, err := secretenc.NewLocalKeyCipherFromRing(keyID, map[secretenc.KeyID][]byte{
		keyID: bytes.Repeat([]byte{0x24}, secretenc.KeySize),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := events.NewWebhookService(db.NewStore(pool), events.WebhookConfig{
		Now: func() time.Time { return now }, Resolver: intResolver{}, HTTPClient: client,
		Encrypter: cipher, Decrypter: cipher,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.CreateSubscription(ctx, events.CreateSubscriptionInput{
		WalletID: walletID, AgentID: agentID,
		URL: "https://hooks.example.com/events", EventGlobs: []string{"lease.*"},
	})
	if err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}
	// DB stores secret hash + envelope ciphertext (never plaintext), and the
	// cursor starts at the max event id.
	var storedHash, storedCiphertext, storedWrapped []byte
	var storedKeyID string
	var storedKeyVersion int
	var afterID int64
	if err := sqlDB.QueryRowContext(ctx, `SELECT secret_hash, secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version, after_event_id FROM webhook_subscriptions WHERE id = $1`, res.Subscription.ID).
		Scan(&storedHash, &storedCiphertext, &storedWrapped, &storedKeyID, &storedKeyVersion, &afterID); err != nil {
		t.Fatalf("query subscription: %v", err)
	}
	wantHash := sha256.Sum256([]byte(res.Secret))
	if string(storedHash) != string(wantHash[:]) {
		t.Fatal("stored secret hash mismatch")
	}
	if len(storedCiphertext) == 0 || len(storedWrapped) == 0 || storedKeyID != keyID.ID || storedKeyVersion != keyID.Version {
		t.Fatalf("stored secret envelope missing: key=%s/%d ct=%d wrap=%d", storedKeyID, storedKeyVersion, len(storedCiphertext), len(storedWrapped))
	}
	if bytes.Contains(storedCiphertext, []byte(res.Secret)) || bytes.Contains(storedWrapped, []byte(res.Secret)) {
		t.Fatal("DB stored plaintext webhook secret bytes")
	}
	plain, err := cipher.Decrypt(ctx, secretenc.Encrypted{Ciphertext: storedCiphertext, WrappedKey: storedWrapped, KeyID: storedKeyID, KeyVersion: storedKeyVersion})
	if err != nil || string(plain) != res.Secret {
		t.Fatalf("stored envelope decrypt = %q err=%v", plain, err)
	}
	clear(plain)
	if afterID != oldEventID {
		t.Fatalf("after_event_id = %d, want %d (old event not backfilled)", afterID, oldEventID)
	}
	var auditCount int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'webhook.subscription.created'`, agentID).
		Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("subscription audit rows = %d err=%v, want 1", auditCount, err)
	}

	// New matching + non-matching events.
	insertEvent(t, ctx, sqlDB, walletID, agentID, "lease.ready", `{"lease_id":"ls_new"}`, now)
	lastID := insertEvent(t, ctx, sqlDB, walletID, agentID, "wallet.topup", `{"amount":"100.00"}`, now)

	run, err := svc.RunDeliveries(ctx)
	if err != nil {
		t.Fatalf("RunDeliveries: %v", err)
	}
	if run.Enqueued != 1 || run.Delivered != 1 || calls != 1 {
		t.Fatalf("run=%+v calls=%d, want enqueued 1 delivered 1 calls 1", run, calls)
	}
	var eventID int64
	var status string
	var attempts int
	if err := sqlDB.QueryRowContext(ctx, `SELECT event_id, status, attempts FROM webhook_deliveries WHERE subscription_id = $1`, res.Subscription.ID).
		Scan(&eventID, &status, &attempts); err != nil {
		t.Fatalf("query delivery: %v", err)
	}
	if eventID != oldEventID+1 || status != events.WebhookDeliveryDelivered || attempts != 1 || deliveryEventID != fmt.Sprintf("%d", eventID) {
		t.Fatalf("delivery event_id=%d status=%s attempts=%d header=%s", eventID, status, attempts, deliveryEventID)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT after_event_id FROM webhook_subscriptions WHERE id = $1`, res.Subscription.ID).Scan(&afterID); err != nil || afterID != lastID {
		t.Fatalf("cursor after delivery = %d err=%v, want %d", afterID, err, lastID)
	}

	// List is secret-free.
	listed, err := svc.ListSubscriptions(ctx, walletID)
	if err != nil || len(listed) != 1 || len(listed[0].SecretHash) != 0 || len(listed[0].SecretCiphertext) != 0 ||
		len(listed[0].SecretWrappedKey) != 0 || listed[0].SecretKeyID != "" {
		t.Fatalf("ListSubscriptions = %+v err=%v", listed, err)
	}
	var payload []byte
	if err := sqlDB.QueryRowContext(ctx, `SELECT payload FROM events WHERE id = $1`, eventID).Scan(&payload); err != nil {
		t.Fatalf("query event payload: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(payload, &parsed); err != nil || parsed["lease_id"] != "ls_new" {
		t.Fatalf("event payload = %s err=%v", payload, err)
	}

	// Cross-wallet event must never be delivered to this subscription.
	insertEvent(t, ctx, sqlDB, "w_other_whint", "ag_other_whint", "lease.signed", `{"lease_id":"ls_other"}`, now)
	run, err = svc.RunDeliveries(ctx)
	if err != nil || calls != 1 {
		t.Fatalf("cross-wallet run=%+v err=%v calls=%d, want no extra delivery", run, err, calls)
	}

	// UpdateWebhookDelivery only affects pending rows.
	dbStore := db.NewStore(pool)
	if err := dbStore.UpdateWebhookDelivery(ctx, res.Subscription.ID, eventID, 99, events.WebhookDeliveryFailed, now); err != nil {
		t.Fatalf("UpdateWebhookDelivery on delivered row: %v", err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT status, attempts FROM webhook_deliveries WHERE subscription_id = $1 AND event_id = $2`,
		res.Subscription.ID, eventID).Scan(&status, &attempts); err != nil || status != events.WebhookDeliveryDelivered || attempts != 1 {
		t.Fatalf("delivered row changed by guard: status=%s attempts=%d err=%v", status, attempts, err)
	}

	// Per-wallet active subscription cap is enforced atomically in the DB.
	for i := 1; i < events.MaxWebhookSubscriptionsPerWallet; i++ {
		if _, err := svc.CreateSubscription(ctx, events.CreateSubscriptionInput{
			WalletID: walletID, AgentID: agentID,
			URL: fmt.Sprintf("https://hooks.example.com/events/%d", i), EventGlobs: []string{"lease.*"},
		}); err != nil {
			t.Fatalf("create subscription %d: %v", i, err)
		}
	}
	if _, err := svc.CreateSubscription(ctx, events.CreateSubscriptionInput{
		WalletID: walletID, AgentID: agentID,
		URL: "https://hooks.example.com/over-limit", EventGlobs: []string{"lease.*"},
	}); !errors.Is(err, events.ErrWebhookSubscriptionLimit) {
		t.Fatalf("over-cap create error = %v, want ErrWebhookSubscriptionLimit", err)
	}
	revoked, err := svc.RevokeSubscription(ctx, walletID, res.Subscription.ID)
	if err != nil || revoked.Status != events.WebhookSubscriptionRevoked {
		t.Fatalf("RevokeSubscription = %+v err=%v", revoked, err)
	}
	if _, err := svc.CreateSubscription(ctx, events.CreateSubscriptionInput{
		WalletID: walletID, AgentID: agentID,
		URL: "https://hooks.example.com/after-revoke", EventGlobs: []string{"lease.*"},
	}); err != nil {
		t.Fatalf("create after revoke: %v", err)
	}

	// Resolved deliveries older than retention are pruned; pending/recent kept.
	for _, row := range []struct {
		eventID int64
		status  string
		created time.Time
	}{
		{9001, events.WebhookDeliveryDelivered, now.Add(-8 * 24 * time.Hour)},
		{9002, events.WebhookDeliveryFailed, now.Add(-8 * 24 * time.Hour)},
		{9003, events.WebhookDeliveryPending, now.Add(-8 * 24 * time.Hour)},
		{9004, events.WebhookDeliveryDelivered, now.Add(-24 * time.Hour)},
	} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO webhook_deliveries (event_id, subscription_id, attempts, next_at, status, created_at)
			VALUES ($1, $2, 1, $3, $4, $3)`, row.eventID, res.Subscription.ID, row.created, row.status); err != nil {
			t.Fatalf("seed delivery row %d: %v", row.eventID, err)
		}
	}
	pruner, err := events.NewService(dbStore, nil, events.Config{})
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := pruner.PruneWebhookDeliveries(ctx, now.Add(-events.Retention))
	if err != nil || pruned != 2 {
		t.Fatalf("PruneWebhookDeliveries = %d err=%v, want 2", pruned, err)
	}
	var kept int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM webhook_deliveries WHERE subscription_id = $1 AND event_id IN (9003, 9004)`,
		res.Subscription.ID).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("kept delivery rows = %d err=%v, want 2", kept, err)
	}
}

func TestInt_WebhookSecretRotationAndDecryptFailureAudit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, sqlDB := openEventsTestPool(t)
	// ReencryptSecrets scans every subscription in the database; start from a
	// clean webhook table so a shared TEST_DATABASE_URL run is deterministic.
	if _, err := sqlDB.ExecContext(ctx, `TRUNCATE webhook_deliveries, webhook_subscriptions`); err != nil {
		t.Fatalf("truncate webhook tables: %v", err)
	}

	suffix := time.Now().UnixNano()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	userID := fmt.Sprintf("u_whrot_%d", suffix)
	walletID := fmt.Sprintf("w_whrot_%d", suffix)
	agentID := fmt.Sprintf("ag_whrot_%d", suffix)
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 0, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'rotation agent', $3, 'ed25519:00000010', 'active', now())`, agentID, walletID, []byte{10}); err != nil {
		t.Fatal(err)
	}

	id1 := secretenc.KeyID{ID: "whk", Version: 1}
	id2 := secretenc.KeyID{ID: "whk", Version: 2}
	key1 := bytes.Repeat([]byte{0x31}, secretenc.KeySize)
	key2 := bytes.Repeat([]byte{0x32}, secretenc.KeySize)
	oldCipher, err := secretenc.NewLocalKeyCipherFromRing(id1, map[secretenc.KeyID][]byte{id1: key1})
	if err != nil {
		t.Fatal(err)
	}
	newCipher, err := secretenc.NewLocalKeyCipherFromRing(id2, map[secretenc.KeyID][]byte{id1: key1, id2: key2})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	resolver := intResolver{}
	oldSvc, err := events.NewWebhookService(db.NewStore(pool), events.WebhookConfig{
		Now: func() time.Time { return now }, Resolver: resolver,
		Encrypter: oldCipher, Decrypter: oldCipher,
	})
	if err != nil {
		t.Fatal(err)
	}
	good, err := oldSvc.CreateSubscription(ctx, events.CreateSubscriptionInput{
		WalletID: walletID, AgentID: agentID,
		URL: "https://hooks.example.com/good", EventGlobs: []string{"lease.*"},
	})
	if err != nil {
		t.Fatalf("create good subscription: %v", err)
	}
	bad, err := oldSvc.CreateSubscription(ctx, events.CreateSubscriptionInput{
		WalletID: walletID, AgentID: agentID,
		URL: "https://hooks.example.com/bad", EventGlobs: []string{"lease.*"},
	})
	if err != nil {
		t.Fatalf("create bad subscription: %v", err)
	}
	// Corrupt the second row's envelope so it fails to decrypt/authenticate.
	if _, err := sqlDB.ExecContext(ctx, `UPDATE webhook_subscriptions
		SET secret_ciphertext = decode(repeat('ff', 32), 'hex')
		WHERE id = $1`, bad.Subscription.ID); err != nil {
		t.Fatalf("corrupt envelope: %v", err)
	}
	insertEvent(t, ctx, sqlDB, walletID, agentID, "lease.signed", `{"lease_id":"ls_rot"}`, now)

	var calls int
	client := &http.Client{Transport: intRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}
	newSvc, err := events.NewWebhookService(db.NewStore(pool), events.WebhookConfig{
		Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client,
		Encrypter: newCipher, Decrypter: newCipher,
	})
	if err != nil {
		t.Fatal(err)
	}
	rot, err := newSvc.ReencryptSecrets(ctx)
	if err != nil {
		t.Fatalf("ReencryptSecrets: %v", err)
	}
	if rot.Scanned != 2 || rot.Reencrypted != 1 || rot.Failed != 1 {
		t.Fatalf("reencrypt = %+v, want scanned 2 reencrypted 1 failed 1", rot)
	}
	var keyID string
	var keyVersion int
	var ciphertext, wrapped []byte
	if err := sqlDB.QueryRowContext(ctx, `SELECT secret_ciphertext, secret_wrapped_key, secret_key_id, secret_key_version
		FROM webhook_subscriptions WHERE id = $1`, good.Subscription.ID).Scan(&ciphertext, &wrapped, &keyID, &keyVersion); err != nil {
		t.Fatal(err)
	}
	if keyID != id2.ID || keyVersion != id2.Version {
		t.Fatalf("good row key after rotation = %s/%d, want %s", keyID, keyVersion, id2)
	}
	plain, err := newCipher.Decrypt(ctx, secretenc.Encrypted{Ciphertext: ciphertext, WrappedKey: wrapped, KeyID: keyID, KeyVersion: keyVersion})
	if err != nil || string(plain) != good.Secret {
		t.Fatalf("rotated envelope decrypt = %q err=%v", plain, err)
	}
	clear(plain)
	// The audit row records the decrypt failure with reason only.
	var auditReason string
	if err := sqlDB.QueryRowContext(ctx, `SELECT result FROM audit_log
		WHERE agent_id = $1 AND action = 'webhook.secret_decrypt_failed' ORDER BY created_at DESC, id DESC LIMIT 1`, agentID).Scan(&auditReason); err != nil {
		t.Fatalf("query decrypt failure audit: %v", err)
	}
	if auditReason != "decrypt_failed" {
		t.Fatalf("decrypt failure audit result = %q, want decrypt_failed", auditReason)
	}

	// Delivery of the good row succeeds; the corrupt row fails closed without
	// any outbound HTTP and is audited again.
	run, err := newSvc.RunDeliveries(ctx)
	if err != nil {
		t.Fatalf("RunDeliveries: %v", err)
	}
	if run.Delivered != 1 || run.Failed != 1 || calls != 1 {
		t.Fatalf("delivery run = %+v calls=%d, want delivered 1 failed 1 calls 1", run, calls)
	}
	var failedStatus string
	if err := sqlDB.QueryRowContext(ctx, `SELECT status FROM webhook_deliveries WHERE subscription_id = $1`, bad.Subscription.ID).Scan(&failedStatus); err != nil {
		t.Fatalf("query bad delivery: %v", err)
	}
	if failedStatus != events.WebhookDeliveryFailed {
		t.Fatalf("bad delivery status = %q, want failed", failedStatus)
	}
	var auditCount int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM audit_log
		WHERE agent_id = $1 AND action = 'webhook.secret_decrypt_failed' AND result = 'decrypt_failed'`, agentID).Scan(&auditCount); err != nil {
		t.Fatalf("count decrypt failure audit rows: %v", err)
	}
	if auditCount != 2 {
		t.Fatalf("decrypt failure audit rows = %d, want 2", auditCount)
	}
}
