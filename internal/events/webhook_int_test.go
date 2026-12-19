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

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/events"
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
	svc, err := events.NewWebhookService(db.NewStore(pool), events.WebhookConfig{
		Now: func() time.Time { return now }, Resolver: intResolver{}, HTTPClient: client,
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
	// DB stores secret hash + retrievable signing key, and cursor starts at max event id.
	var storedHash, storedKey []byte
	var afterID int64
	if err := sqlDB.QueryRowContext(ctx, `SELECT secret_hash, secret_key, after_event_id FROM webhook_subscriptions WHERE id = $1`, res.Subscription.ID).
		Scan(&storedHash, &storedKey, &afterID); err != nil {
		t.Fatalf("query subscription: %v", err)
	}
	wantHash := sha256.Sum256([]byte(res.Secret))
	if string(storedHash) != string(wantHash[:]) || string(storedKey) != res.Secret {
		t.Fatalf("stored secret material mismatch")
	}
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
	if err != nil || len(listed) != 1 || len(listed[0].Secret) != 0 || len(listed[0].SecretHash) != 0 {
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
