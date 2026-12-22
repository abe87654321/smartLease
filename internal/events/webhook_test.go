package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/secretenc"
)

var testWebhookCipher = func() *secretenc.LocalKeyCipher {
	id := secretenc.KeyID{ID: "test-webhook-key", Version: 1}
	c, err := secretenc.NewLocalKeyCipherFromRing(id, map[secretenc.KeyID][]byte{id: bytes.Repeat([]byte{0x42}, secretenc.KeySize)})
	if err != nil {
		panic(err)
	}
	return c
}()

type fakeWebhookStore struct {
	mu             sync.Mutex
	subs           map[string]WebhookSubscription
	events         []Event
	deliveries     map[string]*WebhookDelivery
	maxEventID     int64
	auditCalled    int
	updateErr      error
	decryptAudits  []string
	reencryptCalls int
}

func newFakeWebhookStore() *fakeWebhookStore {
	return &fakeWebhookStore{
		subs:       make(map[string]WebhookSubscription),
		deliveries: make(map[string]*WebhookDelivery),
	}
}

func deliveryKey(subID string, eventID int64) string {
	return fmt.Sprintf("%s:%d", subID, eventID)
}

func (f *fakeWebhookStore) CreateWebhookSubscription(_ context.Context, sub WebhookSubscription) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	active := 0
	for _, existing := range f.subs {
		if existing.WalletID == sub.WalletID && existing.Status == WebhookSubscriptionActive {
			active++
		}
	}
	if active >= MaxWebhookSubscriptionsPerWallet {
		return 0, ErrWebhookSubscriptionLimit
	}
	for _, ev := range f.events {
		if ev.ID > f.maxEventID {
			f.maxEventID = ev.ID
		}
	}
	sub.AfterEventID = f.maxEventID
	f.subs[sub.ID] = sub
	f.auditCalled++
	return sub.AfterEventID, nil
}

func (f *fakeWebhookStore) RevokeWebhookSubscription(_ context.Context, walletID, subscriptionID string, _ time.Time) (WebhookSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sub, ok := f.subs[subscriptionID]
	if !ok || sub.WalletID != walletID {
		return WebhookSubscription{}, ErrWebhookSubscriptionNotFound
	}
	if sub.Status == WebhookSubscriptionActive {
		sub.Status = WebhookSubscriptionRevoked
		f.subs[subscriptionID] = sub
		for _, d := range f.deliveries {
			if d.SubscriptionID == subscriptionID && d.Status == WebhookDeliveryPending {
				d.Status = WebhookDeliveryFailed
			}
		}
	}
	return sub, nil
}

func (f *fakeWebhookStore) ListWebhookSubscriptions(_ context.Context, walletID string) ([]WebhookSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []WebhookSubscription
	for _, sub := range f.subs {
		if sub.WalletID == walletID {
			stripWebhookSecrets(&sub)
			out = append(out, sub)
		}
	}
	return out, nil
}

func (f *fakeWebhookStore) ListActiveWebhookSubscriptions(context.Context) ([]WebhookSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []WebhookSubscription
	for _, sub := range f.subs {
		if sub.Status == WebhookSubscriptionActive {
			out = append(out, sub)
		}
	}
	return out, nil
}

func (f *fakeWebhookStore) ListEventsAfterForWebhook(_ context.Context, walletID string, afterID int64, limit int) ([]Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Event
	for _, ev := range f.events {
		if ev.WalletID == walletID && ev.ID > afterID {
			out = append(out, ev)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeWebhookStore) AdvanceWebhookCursorAndEnqueue(_ context.Context, subscriptionID string, expectedAfter, newAfter int64, eventIDs []int64, now time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sub, ok := f.subs[subscriptionID]
	if !ok || sub.AfterEventID != expectedAfter {
		return false, nil
	}
	sub.AfterEventID = newAfter
	f.subs[subscriptionID] = sub
	for _, eventID := range eventIDs {
		key := deliveryKey(subscriptionID, eventID)
		if _, exists := f.deliveries[key]; exists {
			continue
		}
		f.deliveries[key] = &WebhookDelivery{
			EventID: eventID, SubscriptionID: subscriptionID,
			Attempts: 0, NextAt: now, Status: WebhookDeliveryPending, CreatedAt: now,
		}
	}
	return true, nil
}

func (f *fakeWebhookStore) ListDueWebhookDeliveries(_ context.Context, now time.Time, limit int) ([]WebhookDelivery, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []WebhookDelivery
	for _, d := range f.deliveries {
		if d.Status != WebhookDeliveryPending || d.NextAt.After(now) {
			continue
		}
		sub, ok := f.subs[d.SubscriptionID]
		if !ok || sub.Status != WebhookSubscriptionActive {
			continue
		}
		var ev *Event
		for i := range f.events {
			if f.events[i].ID == d.EventID {
				ev = &f.events[i]
				break
			}
		}
		if ev == nil {
			continue
		}
		item := *d
		item.URL = sub.URL
		item.SecretCiphertext = append([]byte(nil), sub.SecretCiphertext...)
		item.SecretWrappedKey = append([]byte(nil), sub.SecretWrappedKey...)
		item.SecretKeyID = sub.SecretKeyID
		item.SecretKeyVersion = sub.SecretKeyVersion
		item.Event = *ev
		out = append(out, item)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

func (f *fakeWebhookStore) UpdateWebhookDelivery(_ context.Context, subscriptionID string, eventID int64, attempts int, status string, nextAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return f.updateErr
	}
	d, ok := f.deliveries[deliveryKey(subscriptionID, eventID)]
	if !ok || d.Status != WebhookDeliveryPending {
		return nil
	}
	d.Attempts = attempts
	d.Status = status
	d.NextAt = nextAt
	return nil
}

func (f *fakeWebhookStore) ListWebhookSubscriptionsNeedingReencrypt(_ context.Context, activeKeyID string, activeKeyVersion int, afterID string, limit int) ([]WebhookSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reencryptCalls++
	ids := make([]string, 0, len(f.subs))
	for id, sub := range f.subs {
		if id <= afterID {
			continue
		}
		if sub.SecretKeyID == activeKeyID && sub.SecretKeyVersion == activeKeyVersion {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]WebhookSubscription, 0, len(ids))
	for _, id := range ids {
		sub := f.subs[id]
		out = append(out, WebhookSubscription{
			ID: sub.ID, SecretCiphertext: append([]byte(nil), sub.SecretCiphertext...),
			SecretWrappedKey: append([]byte(nil), sub.SecretWrappedKey...),
			SecretKeyID:      sub.SecretKeyID, SecretKeyVersion: sub.SecretKeyVersion,
		})
	}
	return out, nil
}

func (f *fakeWebhookStore) UpdateWebhookSubscriptionSecret(_ context.Context, subscriptionID, oldKeyID string, oldKeyVersion int, enc secretenc.Encrypted) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sub, ok := f.subs[subscriptionID]
	if !ok || sub.SecretKeyID != oldKeyID || sub.SecretKeyVersion != oldKeyVersion {
		return false, nil
	}
	sub.SecretCiphertext = append([]byte(nil), enc.Ciphertext...)
	sub.SecretWrappedKey = append([]byte(nil), enc.WrappedKey...)
	sub.SecretKeyID = enc.KeyID
	sub.SecretKeyVersion = enc.KeyVersion
	f.subs[subscriptionID] = sub
	return true, nil
}

func (f *fakeWebhookStore) AuditWebhookDecryptFailure(_ context.Context, _ string, _ time.Time, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decryptAudits = append(f.decryptAudits, reason)
	return nil
}

func (f *fakeWebhookStore) delivery(subID string, eventID int64) WebhookDelivery {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d, ok := f.deliveries[deliveryKey(subID, eventID)]; ok {
		return *d
	}
	return WebhookDelivery{}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func webhookResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func testSubscription(id string) WebhookSubscription {
	enc, err := testWebhookCipher.Encrypt(context.Background(), []byte("whsec_test_secret"))
	if err != nil {
		panic(err)
	}
	return WebhookSubscription{
		ID: id, WalletID: "w_wh", AgentID: "ag_wh",
		URL:              "https://hooks.example.com/events",
		SecretCiphertext: enc.Ciphertext, SecretWrappedKey: enc.WrappedKey,
		SecretKeyID: enc.KeyID, SecretKeyVersion: enc.KeyVersion,
		EventGlobs: []string{"lease.*"}, Status: WebhookSubscriptionActive,
		CreatedAt: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
	}
}

func TestCreateWebhookSubscriptionValidatesAndHashesSecret(t *testing.T) {
	store := newFakeWebhookStore()
	store.events = []Event{{ID: 41, WalletID: "w_wh", Type: "lease.signed", CreatedAt: time.Now().UTC()}}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher,
		Now:      func() time.Time { return time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC) },
		Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.CreateSubscription(context.Background(), CreateSubscriptionInput{
		WalletID: "w_wh", AgentID: "ag_wh",
		URL:        "https://hooks.example.com/events?token=abc",
		EventGlobs: []string{" lease.* ", "invoice.issued", "lease.*"},
	})
	if err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}
	if !strings.HasPrefix(res.Subscription.ID, "whs_") || len(res.Subscription.ID) <= len("whs_") {
		t.Fatalf("subscription id = %q", res.Subscription.ID)
	}
	if !strings.HasPrefix(res.Secret, "whsec_") || len(res.Secret) < 40 {
		t.Fatalf("secret shape = %q", res.Secret)
	}
	if res.Subscription.Status != WebhookSubscriptionActive || res.Subscription.AfterEventID != 41 {
		t.Fatalf("subscription = %+v", res.Subscription)
	}
	if len(res.Subscription.EventGlobs) != 2 || res.Subscription.EventGlobs[0] != "lease.*" || res.Subscription.EventGlobs[1] != "invoice.issued" {
		t.Fatalf("globs = %v", res.Subscription.EventGlobs)
	}
	stored := store.subs[res.Subscription.ID]
	wantHash := sha256.Sum256([]byte(res.Secret))
	if string(stored.SecretHash) != string(wantHash[:]) {
		t.Fatal("stored secret hash does not match sha256(secret)")
	}
	if len(stored.SecretCiphertext) == 0 || len(stored.SecretWrappedKey) == 0 || stored.SecretKeyID == "" || stored.SecretKeyVersion < 1 {
		t.Fatalf("stored secret envelope missing: %+v", stored)
	}
	if bytes.Contains(stored.SecretCiphertext, []byte(res.Secret)) || bytes.Contains(stored.SecretWrappedKey, []byte(res.Secret)) {
		t.Fatal("stored signing secret is not encrypted")
	}
	plain, err := testWebhookCipher.Decrypt(context.Background(), secretenc.Encrypted{
		Ciphertext: stored.SecretCiphertext, WrappedKey: stored.SecretWrappedKey,
		KeyID: stored.SecretKeyID, KeyVersion: stored.SecretKeyVersion,
	})
	if err != nil || string(plain) != res.Secret {
		t.Fatalf("stored ciphertext decrypt = %q err=%v, want returned secret", plain, err)
	}
	clear(plain)
	listed, err := svc.ListSubscriptions(context.Background(), "w_wh")
	if err != nil || len(listed) != 1 || len(listed[0].SecretHash) != 0 ||
		len(listed[0].SecretCiphertext) != 0 || len(listed[0].SecretWrappedKey) != 0 || listed[0].SecretKeyID != "" {
		t.Fatalf("ListSubscriptions = %+v err=%v, secret must not be returned", listed, err)
	}
}

func TestCreateWebhookSubscriptionRejectsBadInputs(t *testing.T) {
	store := newFakeWebhookStore()
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		in   CreateSubscriptionInput
		want error
	}{
		{"missing wallet", CreateSubscriptionInput{AgentID: "ag", URL: "https://hooks.example.com/x", EventGlobs: []string{"*"}}, ErrInvalidWallet},
		{"missing agent", CreateSubscriptionInput{WalletID: "w", URL: "https://hooks.example.com/x", EventGlobs: []string{"*"}}, ErrInvalidInput},
		{"bad url", CreateSubscriptionInput{WalletID: "w", AgentID: "ag", URL: "http://hooks.example.com/x", EventGlobs: []string{"*"}}, ErrWebhookURLRejected},
		{"no globs", CreateSubscriptionInput{WalletID: "w", AgentID: "ag", URL: "https://hooks.example.com/x"}, ErrInvalidEventGlobs},
		{"too many globs", CreateSubscriptionInput{WalletID: "w", AgentID: "ag", URL: "https://hooks.example.com/x", EventGlobs: make([]string, MaxWebhookEventGlobs+1)}, ErrInvalidEventGlobs},
		{"unsupported glob char", CreateSubscriptionInput{WalletID: "w", AgentID: "ag", URL: "https://hooks.example.com/x", EventGlobs: []string{"lease.?"}}, ErrInvalidEventGlobs},
		{"empty glob", CreateSubscriptionInput{WalletID: "w", AgentID: "ag", URL: "https://hooks.example.com/x", EventGlobs: []string{"   "}}, ErrInvalidEventGlobs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.CreateSubscription(context.Background(), tc.in); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRunWebhookDeliveriesSignsAndAdvancesCursor(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_1")
	sub.AfterEventID = 0
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 3, 4, 5, 0, time.UTC)
	store.events = []Event{
		{ID: 1, WalletID: "w_wh", AgentID: "ag_wh", Type: "lease.signed", Payload: json.RawMessage(`{"lease_id":"ls_1","amount":"69.00"}`), CreatedAt: now.Add(-time.Minute)},
		{ID: 2, WalletID: "w_wh", Type: "wallet.topup", Payload: json.RawMessage(`{"amount":"100.00"}`), CreatedAt: now.Add(-30 * time.Second)},
	}
	var requests []struct {
		method, url, sig, eventID, contentType string
		body                                   []byte
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		requests = append(requests, struct {
			method, url, sig, eventID, contentType string
			body                                   []byte
		}{r.Method, r.URL.String(), r.Header.Get(WebhookSignatureHeader), r.Header.Get(WebhookEventIDHeader), r.Header.Get("Content-Type"), body})
		return webhookResponse(204, ""), nil
	})}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher,
		Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil {
		t.Fatalf("RunDeliveries: %v", err)
	}
	if res.Enqueued != 1 || res.Delivered != 1 || res.Retried != 0 || res.Failed != 0 {
		t.Fatalf("result = %+v, want enqueued 1 delivered 1", res)
	}
	if len(requests) != 1 {
		t.Fatalf("requests = %d, want 1: %+v", len(requests), requests)
	}
	req := requests[0]
	if req.method != http.MethodPost || req.url != "https://hooks.example.com/events" ||
		req.eventID != "1" || req.contentType != "application/json" {
		t.Fatalf("request = %+v", req)
	}
	var ts int64
	var sigHex string
	if _, err := fmt.Sscanf(req.sig, "t=%d,v1=%s", &ts, &sigHex); err != nil || ts != now.Unix() {
		t.Fatalf("signature header = %q err=%v", req.sig, err)
	}
	wantMAC := hmac.New(sha256.New, []byte("whsec_test_secret"))
	_, _ = fmt.Fprintf(wantMAC, "%d.", ts)
	wantMAC.Write(req.body)
	if sigHex != hex.EncodeToString(wantMAC.Sum(nil)) {
		t.Fatalf("signature = %s, want %s (body=%s)", sigHex, hex.EncodeToString(wantMAC.Sum(nil)), req.body)
	}
	var body struct {
		SpecVersion string          `json:"spec_version"`
		ID          int64           `json:"id"`
		Type        string          `json:"type"`
		AgentID     string          `json:"agent_id"`
		Payload     json.RawMessage `json:"payload"`
		CreatedAt   time.Time       `json:"created_at"`
	}
	if err := json.Unmarshal(req.body, &body); err != nil {
		t.Fatalf("body JSON: %v (%s)", err, req.body)
	}
	if body.SpecVersion != "1.1" || body.ID != 1 || body.Type != "lease.signed" ||
		body.AgentID != "ag_wh" || !strings.Contains(string(body.Payload), `"amount":"69.00"`) {
		t.Fatalf("body = %+v payload=%s", body, body.Payload)
	}
	d := store.delivery(sub.ID, 1)
	if d.Status != WebhookDeliveryDelivered || d.Attempts != 1 {
		t.Fatalf("delivery = %+v", d)
	}
	if store.subs[sub.ID].AfterEventID != 2 {
		t.Fatalf("cursor = %d, want 2 (scanned non-matching event too)", store.subs[sub.ID].AfterEventID)
	}
	// Second run has no new events and no due deliveries.
	res2, err := svc.RunDeliveries(context.Background())
	if err != nil || res2.Enqueued != 0 || res2.Delivered != 0 || len(requests) != 1 {
		t.Fatalf("second run = %+v err=%v requests=%d", res2, err, len(requests))
	}
}

func TestRunWebhookDeliveriesRetriesWithBackoffThenSucceeds(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_retry")
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	store.events = []Event{{ID: 5, WalletID: "w_wh", Type: "lease.signed", Payload: json.RawMessage(`{}`), CreatedAt: now}}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return webhookResponse(500, "server error"), nil
		}
		return webhookResponse(200, "ok"), nil
	})}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	clock := now
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher,
		Now: func() time.Time { return clock }, Resolver: resolver, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil || res.Enqueued != 1 || res.Retried != 1 || res.Delivered != 0 {
		t.Fatalf("first run = %+v err=%v", res, err)
	}
	d := store.delivery(sub.ID, 5)
	if d.Attempts != 1 || d.Status != WebhookDeliveryPending || !d.NextAt.Equal(now.Add(WebhookInitialBackoff)) {
		t.Fatalf("failed delivery = %+v, want attempts=1 pending next=%s", d, now.Add(WebhookInitialBackoff))
	}
	if calls != 1 {
		t.Fatalf("calls=%d, want 1", calls)
	}
	// Before next_at nothing is attempted.
	clock = now.Add(WebhookInitialBackoff - time.Second)
	res, err = svc.RunDeliveries(context.Background())
	if err != nil || res.Retried != 0 || res.Delivered != 0 || calls != 1 {
		t.Fatalf("early run = %+v err=%v calls=%d", res, err, calls)
	}
	clock = now.Add(WebhookInitialBackoff)
	res, err = svc.RunDeliveries(context.Background())
	if err != nil || res.Delivered != 1 || res.Retried != 0 {
		t.Fatalf("retry run = %+v err=%v", res, err)
	}
	if calls != 2 {
		t.Fatalf("calls=%d, want 2", calls)
	}
	d = store.delivery(sub.ID, 5)
	if d.Attempts != 2 || d.Status != WebhookDeliveryDelivered {
		t.Fatalf("delivered = %+v", d)
	}
}

func TestRunWebhookDeliveriesStopsAtMaxRetriesAndWindow(t *testing.T) {
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return webhookResponse(500, "fail"), nil
	})}

	t.Run("exhausted retries becomes failed", func(t *testing.T) {
		store := newFakeWebhookStore()
		sub := testSubscription("whs_max")
		store.subs[sub.ID] = sub
		store.events = []Event{{ID: 1, WalletID: "w_wh", Type: "lease.signed", CreatedAt: now}}
		store.deliveries[deliveryKey(sub.ID, 1)] = &WebhookDelivery{
			EventID: 1, SubscriptionID: sub.ID, Attempts: WebhookMaxRetries, NextAt: now, Status: WebhookDeliveryPending,
		}
		sub.AfterEventID = 1
		store.subs[sub.ID] = sub
		svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: failing})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.RunDeliveries(context.Background())
		if err != nil || res.Failed != 1 || res.Retried != 0 {
			t.Fatalf("run = %+v err=%v", res, err)
		}
		d := store.delivery(sub.ID, 1)
		if d.Status != WebhookDeliveryFailed || d.Attempts != WebhookMaxRetries+1 {
			t.Fatalf("delivery = %+v", d)
		}
	})
	t.Run("outside 24h window becomes failed", func(t *testing.T) {
		store := newFakeWebhookStore()
		sub := testSubscription("whs_window")
		store.subs[sub.ID] = sub
		store.events = []Event{{ID: 2, WalletID: "w_wh", Type: "lease.signed", CreatedAt: now.Add(-WebhookRetryWindow - time.Hour)}}
		store.deliveries[deliveryKey(sub.ID, 2)] = &WebhookDelivery{
			EventID: 2, SubscriptionID: sub.ID, Attempts: 0, NextAt: now, Status: WebhookDeliveryPending,
		}
		svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: failing})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.RunDeliveries(context.Background())
		if err != nil || res.Failed != 1 || res.Retried != 0 {
			t.Fatalf("run = %+v err=%v", res, err)
		}
		if d := store.delivery(sub.ID, 2); d.Status != WebhookDeliveryFailed {
			t.Fatalf("delivery = %+v", d)
		}
	})
}

func TestRunWebhookDeliveriesRejectsDNSRebindingWithoutHTTP(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_rebind")
	sub.URL = "https://rebind.example.com/hook"
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	store.events = []Event{{ID: 9, WalletID: "w_wh", Type: "lease.signed", CreatedAt: now}}
	// Resolver flipped to a private address after registration (DNS rebinding).
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	})
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return webhookResponse(200, "ok"), nil
	})}
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil || res.Failed != 1 || calls != 0 {
		t.Fatalf("run = %+v err=%v calls=%d, want failed 1 no HTTP calls", res, err, calls)
	}
	d := store.delivery(sub.ID, 9)
	if d.Status != WebhookDeliveryFailed || d.Attempts != 1 {
		t.Fatalf("delivery = %+v, want failed attempts=1", d)
	}
}

func TestRunWebhookDeliveriesDoesNotFollowRedirects(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_redirect")
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	store.events = []Event{{ID: 7, WalletID: "w_wh", Type: "lease.signed", CreatedAt: now}}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		resp := webhookResponse(302, "")
		resp.Header.Set("Location", "https://127.0.0.1/evil")
		return resp, nil
	})}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil || res.Retried != 1 || calls != 1 {
		t.Fatalf("run = %+v err=%v calls=%d, want one request and retry (redirect not followed)", res, err, calls)
	}
	if d := store.delivery(sub.ID, 7); d.Status != WebhookDeliveryPending || d.Attempts != 1 {
		t.Fatalf("delivery = %+v", d)
	}
}

func TestRunWebhookDeliveriesRetriesTransientDNSFailure(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_dns")
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC)
	store.events = []Event{{ID: 3, WalletID: "w_wh", Type: "lease.signed", Payload: json.RawMessage(`{}`), CreatedAt: now}}
	var failLookup func() bool
	failLookup = func() bool { return true }
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		if failLookup() {
			return nil, errors.New("temporary resolver timeout")
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return webhookResponse(200, "ok"), nil
	})}
	clock := now
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher,
		Now: func() time.Time { return clock }, Resolver: resolver, HTTPClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil || res.Retried != 1 || res.Failed != 0 || res.Delivered != 0 || calls != 0 {
		t.Fatalf("DNS failure run = %+v err=%v calls=%d, want retried 1 no HTTP", res, err, calls)
	}
	d := store.delivery(sub.ID, 3)
	if d.Status != WebhookDeliveryPending || d.Attempts != 1 || !d.NextAt.Equal(now.Add(WebhookInitialBackoff)) {
		t.Fatalf("after transient DNS failure delivery = %+v", d)
	}
	failLookup = func() bool { return false }
	clock = now.Add(WebhookInitialBackoff)
	res, err = svc.RunDeliveries(context.Background())
	if err != nil || res.Delivered != 1 || res.Retried != 0 || calls != 1 {
		t.Fatalf("recovered DNS run = %+v err=%v calls=%d", res, err, calls)
	}
	if d := store.delivery(sub.ID, 3); d.Status != WebhookDeliveryDelivered || d.Attempts != 2 {
		t.Fatalf("after DNS recovery delivery = %+v", d)
	}
}

func TestRunWebhookDeliveriesIsolatesWallets(t *testing.T) {
	store := newFakeWebhookStore()
	subA := testSubscription("whs_a")
	subB := testSubscription("whs_b")
	subB.WalletID = "w_other"
	store.subs[subA.ID] = subA
	store.subs[subB.ID] = subB
	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	store.events = []Event{
		{ID: 1, WalletID: "w_wh", Type: "lease.signed", Payload: json.RawMessage(`{"w":"a"}`), CreatedAt: now},
		{ID: 2, WalletID: "w_other", Type: "lease.signed", Payload: json.RawMessage(`{"w":"b"}`), CreatedAt: now},
	}
	var seen []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Header.Get(WebhookEventIDHeader))
		return webhookResponse(200, "ok"), nil
	})}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil || res.Enqueued != 2 || res.Delivered != 2 {
		t.Fatalf("run = %+v err=%v", res, err)
	}
	if len(seen) != 2 {
		t.Fatalf("deliveries = %+v, want 2", seen)
	}
	if store.delivery(subA.ID, 1).Status != WebhookDeliveryDelivered {
		t.Fatal("wallet A event not delivered to wallet A subscription")
	}
	if store.delivery(subB.ID, 2).Status != WebhookDeliveryDelivered {
		t.Fatal("wallet B event not delivered to wallet B subscription")
	}
	if store.delivery(subA.ID, 2).Status != "" || store.delivery(subB.ID, 1).Status != "" {
		t.Fatal("cross-wallet event delivered to wrong subscription")
	}
}

func TestWebhookSubscriptionCapAndRevoke(t *testing.T) {
	store := newFakeWebhookStore()
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	var firstID string
	for i := 0; i < MaxWebhookSubscriptionsPerWallet; i++ {
		res, err := svc.CreateSubscription(context.Background(), CreateSubscriptionInput{
			WalletID: "w_cap", AgentID: "ag_cap",
			URL: "https://hooks.example.com/events", EventGlobs: []string{"lease.*"},
		})
		if err != nil {
			t.Fatalf("create %d: %v", i+1, err)
		}
		if firstID == "" {
			firstID = res.Subscription.ID
		}
	}
	if _, err := svc.CreateSubscription(context.Background(), CreateSubscriptionInput{
		WalletID: "w_cap", AgentID: "ag_cap",
		URL: "https://hooks.example.com/events", EventGlobs: []string{"lease.*"},
	}); !errors.Is(err, ErrWebhookSubscriptionLimit) {
		t.Fatalf("over-cap create error = %v, want ErrWebhookSubscriptionLimit", err)
	}
	revoked, err := svc.RevokeSubscription(context.Background(), "w_cap", firstID)
	if err != nil || revoked.Status != WebhookSubscriptionRevoked || len(revoked.SecretCiphertext) != 0 || revoked.SecretKeyID != "" {
		t.Fatalf("revoke = %+v err=%v", revoked, err)
	}
	// Idempotent revoke keeps status revoked.
	again, err := svc.RevokeSubscription(context.Background(), "w_cap", firstID)
	if err != nil || again.Status != WebhookSubscriptionRevoked {
		t.Fatalf("second revoke = %+v err=%v", again, err)
	}
	if _, err := svc.RevokeSubscription(context.Background(), "w_cap", "whs_missing"); !errors.Is(err, ErrWebhookSubscriptionNotFound) {
		t.Fatalf("missing revoke error = %v, want ErrWebhookSubscriptionNotFound", err)
	}
	if _, err := svc.RevokeSubscription(context.Background(), "w_other", firstID); !errors.Is(err, ErrWebhookSubscriptionNotFound) {
		t.Fatalf("cross-wallet revoke error = %v, want ErrWebhookSubscriptionNotFound", err)
	}
	// Revoking frees one active slot.
	if _, err := svc.CreateSubscription(context.Background(), CreateSubscriptionInput{
		WalletID: "w_cap", AgentID: "ag_cap",
		URL: "https://hooks.example.com/events", EventGlobs: []string{"lease.*"},
	}); err != nil {
		t.Fatalf("create after revoke: %v", err)
	}
}

func TestRunWebhookDeliveriesStopsOnStoreUpdateError(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_storeerr")
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC)
	store.events = []Event{{ID: 4, WalletID: "w_wh", Type: "lease.signed", CreatedAt: now}}
	store.updateErr = errors.New("db update failed")
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return webhookResponse(200, "ok"), nil
	})}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	svc, err := NewWebhookService(store, WebhookConfig{Encrypter: testWebhookCipher, Decrypter: testWebhookCipher,
		Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client, DeliveryBatchSize: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunDeliveries(context.Background()); err == nil {
		t.Fatal("RunDeliveries succeeded despite store update error")
	}
	if calls != 1 {
		t.Fatalf("HTTP calls = %d, want 1 (tick must stop on persistent update failure)", calls)
	}
}

func TestSafeWebhookClientDialRejectsReboundPrivateIP(t *testing.T) {
	resolver := &flipResolver{ips: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}
	client := newSafeWebhookHTTPClient(resolver, time.Second)
	resolver.set("127.0.0.1")
	req, err := http.NewRequest(http.MethodPost, "https://rebind.example/hook", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Do(req)
	if err == nil || !errors.Is(err, ErrWebhookURLRejected) {
		t.Fatalf("client.Do error = %v, want ErrWebhookURLRejected from dial-time re-resolution", err)
	}
	if lookups := resolver.count(); lookups == 0 {
		t.Fatal("dial-time resolver check was not performed")
	}
}

type flipResolver struct {
	mu  sync.Mutex
	ips []netip.Addr
	n   int
}

func (r *flipResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	return append([]netip.Addr(nil), r.ips...), nil
}

func (r *flipResolver) set(ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ips = r.ips[:0]
	for _, raw := range ips {
		r.ips = append(r.ips, netip.MustParseAddr(raw))
	}
}

func (r *flipResolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

func TestNewWebhookServiceRequiresEncrypter(t *testing.T) {
	if _, err := NewWebhookService(newFakeWebhookStore(), WebhookConfig{}); !errors.Is(err, ErrWebhookSecretEncrypterRequired) {
		t.Fatalf("NewWebhookService without encrypter err = %v, want ErrWebhookSecretEncrypterRequired", err)
	}
}

func TestRunWebhookDeliveriesDecryptFailureFailsAndAuditsWithoutSecrets(t *testing.T) {
	store := newFakeWebhookStore()
	sub := testSubscription("whs_badkey")
	sub.SecretCiphertext = append([]byte(nil), sub.SecretCiphertext...)
	sub.SecretCiphertext[len(sub.SecretCiphertext)-1] ^= 0x01
	store.subs[sub.ID] = sub
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	store.events = []Event{{ID: 1, WalletID: "w_wh", Type: "lease.signed", CreatedAt: now}}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return webhookResponse(200, "ok"), nil
	})}
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	var logs bytes.Buffer
	svc, err := NewWebhookService(store, WebhookConfig{
		Encrypter: testWebhookCipher, Decrypter: testWebhookCipher,
		Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunDeliveries(context.Background())
	if err != nil || res.Failed != 1 || res.Delivered != 0 || calls != 0 {
		t.Fatalf("run = %+v err=%v calls=%d, want failed 1 no HTTP", res, err, calls)
	}
	if d := store.delivery(sub.ID, 1); d.Status != WebhookDeliveryFailed || d.Attempts != 1 {
		t.Fatalf("delivery = %+v, want failed attempts=1", d)
	}
	if len(store.decryptAudits) != 1 || store.decryptAudits[0] != "decrypt_failed" {
		t.Fatalf("decrypt audits = %v, want [decrypt_failed]", store.decryptAudits)
	}
	if !strings.Contains(logs.String(), "webhook secret decrypt failed") || !strings.Contains(logs.String(), "whs_badkey") {
		t.Fatalf("decrypt failure log missing expected fields: %s", logs.String())
	}
	// Secret plaintext and envelope bytes must never appear in logs.
	if strings.Contains(logs.String(), "whsec_") || strings.Contains(logs.String(), string(sub.SecretCiphertext)) {
		t.Fatal("decrypt failure log leaked secret material")
	}
}

func TestReencryptWebhookSecretsRotatesAndAuditsBadRows(t *testing.T) {
	id1 := secretenc.KeyID{ID: "whk", Version: 1}
	id2 := secretenc.KeyID{ID: "whk", Version: 2}
	key1 := bytes.Repeat([]byte{0x11}, secretenc.KeySize)
	key2 := bytes.Repeat([]byte{0x22}, secretenc.KeySize)
	oldCipher, err := secretenc.NewLocalKeyCipherFromRing(id1, map[secretenc.KeyID][]byte{id1: key1})
	if err != nil {
		t.Fatal(err)
	}
	newCipher, err := secretenc.NewLocalKeyCipherFromRing(id2, map[secretenc.KeyID][]byte{id1: key1, id2: key2})
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeWebhookStore()
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	oldEnc, err := oldCipher.Encrypt(context.Background(), []byte("whsec_reencrypt_me"))
	if err != nil {
		t.Fatal(err)
	}
	sub := testSubscription("whs_reenc")
	sub.SecretCiphertext, sub.SecretWrappedKey = oldEnc.Ciphertext, oldEnc.WrappedKey
	sub.SecretKeyID, sub.SecretKeyVersion = oldEnc.KeyID, oldEnc.KeyVersion
	store.subs[sub.ID] = sub
	// A second row references a key this provider does not hold: it must be
	// audited and skipped without blocking the first row.
	missing := testSubscription("whs_missingkey")
	missing.SecretKeyID, missing.SecretKeyVersion = "gone", 9
	store.subs[missing.ID] = missing
	svc, err := NewWebhookService(store, WebhookConfig{
		Encrypter: newCipher, Decrypter: newCipher,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.ReencryptSecrets(context.Background())
	if err != nil {
		t.Fatalf("ReencryptSecrets: %v", err)
	}
	if res.Scanned != 2 || res.Reencrypted != 1 || res.Failed != 1 {
		t.Fatalf("reencrypt result = %+v, want scanned 2 reencrypted 1 failed 1", res)
	}
	updated := store.subs[sub.ID]
	if updated.SecretKeyID != id2.ID || updated.SecretKeyVersion != id2.Version {
		t.Fatalf("reencrypted key = %s/%d, want %s", updated.SecretKeyID, updated.SecretKeyVersion, id2)
	}
	if bytes.Equal(updated.SecretCiphertext, oldEnc.Ciphertext) || bytes.Equal(updated.SecretWrappedKey, oldEnc.WrappedKey) {
		t.Fatal("reencrypt did not produce new envelope ciphertext")
	}
	plain, err := newCipher.Decrypt(context.Background(), secretenc.Encrypted{
		Ciphertext: updated.SecretCiphertext, WrappedKey: updated.SecretWrappedKey,
		KeyID: updated.SecretKeyID, KeyVersion: updated.SecretKeyVersion,
	})
	if err != nil || string(plain) != "whsec_reencrypt_me" {
		t.Fatalf("decrypt reencrypted = %q err=%v", plain, err)
	}
	clear(plain)
	if len(store.decryptAudits) != 1 || store.decryptAudits[0] != "unknown_key" {
		t.Fatalf("decrypt audits = %v, want [unknown_key]", store.decryptAudits)
	}
}

func TestRedactWebhookResponse(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "/v1/events/subscriptions", nil)
	out := RedactWebhookResponse(req, http.StatusCreated, []byte(`{"spec_version":"1.1","subscription":{"id":"whs_1"},"secret":"whsec_TOPSECRET"}`))
	if strings.Contains(string(out), "whsec_TOPSECRET") || !strings.Contains(string(out), `"secret":"[REDACTED]"`) {
		t.Fatalf("redacted body = %s", out)
	}
	// Other routes and malformed bodies are handled safely.
	listReq, _ := http.NewRequest(http.MethodGet, "/v1/events/subscriptions", nil)
	body := []byte(`{"secret":"visible"}`)
	if got := RedactWebhookResponse(listReq, http.StatusOK, body); string(got) != string(body) {
		t.Fatalf("GET body altered: %s", got)
	}
	if got := RedactWebhookResponse(req, http.StatusCreated, []byte("{not-json")); got != nil {
		t.Fatalf("malformed secret response should be dropped, got %s", got)
	}
}
