package security

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/secretenc"
)

type si18Resolver struct {
	mu  sync.Mutex
	ips []netip.Addr
}

func (r *si18Resolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netip.Addr(nil), r.ips...), nil
}

func (r *si18Resolver) set(ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ips = r.ips[:0]
	for _, raw := range ips {
		r.ips = append(r.ips, netip.MustParseAddr(raw))
	}
}

type si18Store struct {
	mu         sync.Mutex
	sub        events.WebhookSubscription
	events     []events.Event
	deliveries map[int64]*events.WebhookDelivery
}

func newSI18Store() *si18Store {
	return &si18Store{deliveries: map[int64]*events.WebhookDelivery{}}
}

func (s *si18Store) CreateWebhookSubscription(_ context.Context, sub events.WebhookSubscription) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub.AfterEventID = 0
	s.sub = sub
	return 0, nil
}

func (s *si18Store) ListWebhookSubscriptions(context.Context, string) ([]events.WebhookSubscription, error) {
	return nil, nil
}

func (s *si18Store) RevokeWebhookSubscription(_ context.Context, _, _ string, _ time.Time) (events.WebhookSubscription, error) {
	return events.WebhookSubscription{}, events.ErrWebhookSubscriptionNotFound
}

func (s *si18Store) ListActiveWebhookSubscriptions(context.Context) ([]events.WebhookSubscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.sub
	return []events.WebhookSubscription{out}, nil
}

func (s *si18Store) ListEventsAfterForWebhook(_ context.Context, _ string, afterID int64, limit int) ([]events.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []events.Event
	for _, ev := range s.events {
		if ev.ID > afterID {
			out = append(out, ev)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (s *si18Store) AdvanceWebhookCursorAndEnqueue(_ context.Context, subscriptionID string, _, newAfter int64, eventIDs []int64, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sub.AfterEventID = newAfter
	for _, id := range eventIDs {
		s.deliveries[id] = &events.WebhookDelivery{
			EventID: id, SubscriptionID: subscriptionID, NextAt: now, Status: events.WebhookDeliveryPending,
		}
	}
	return true, nil
}

func (s *si18Store) ListDueWebhookDeliveries(_ context.Context, now time.Time, _ int) ([]events.WebhookDelivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []events.WebhookDelivery
	for _, d := range s.deliveries {
		if d.Status != events.WebhookDeliveryPending || d.NextAt.After(now) {
			continue
		}
		var ev *events.Event
		for i := range s.events {
			if s.events[i].ID == d.EventID {
				ev = &s.events[i]
				break
			}
		}
		if ev == nil {
			continue
		}
		item := *d
		item.URL = s.sub.URL
		item.SecretCiphertext = append([]byte(nil), s.sub.SecretCiphertext...)
		item.SecretWrappedKey = append([]byte(nil), s.sub.SecretWrappedKey...)
		item.SecretKeyID = s.sub.SecretKeyID
		item.SecretKeyVersion = s.sub.SecretKeyVersion
		item.Event = *ev
		out = append(out, item)
	}
	return out, nil
}

func (s *si18Store) UpdateWebhookDelivery(_ context.Context, _ string, eventID int64, attempts int, status string, nextAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.deliveries[eventID]; ok {
		d.Attempts = attempts
		d.Status = status
		d.NextAt = nextAt
	}
	return nil
}

func (s *si18Store) ListWebhookSubscriptionsNeedingReencrypt(context.Context, string, int, string, int) ([]events.WebhookSubscription, error) {
	return nil, nil
}

func (s *si18Store) UpdateWebhookSubscriptionSecret(context.Context, string, string, int, secretenc.Encrypted) (bool, error) {
	return false, nil
}

func (s *si18Store) AuditWebhookDecryptFailure(context.Context, string, time.Time, string) error {
	return nil
}

func si18Cipher(t *testing.T) *secretenc.LocalKeyCipher {
	t.Helper()
	id := secretenc.KeyID{ID: "si18-webhook-key", Version: 1}
	key := make([]byte, secretenc.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := secretenc.NewLocalKeyCipherFromRing(id, map[secretenc.KeyID][]byte{id: key})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// SI-18: webhook SSRF is blocked at registration and at delivery. URLs to
// loopback, private, link-local and metadata ranges are rejected; a hostname
// that was public at registration but resolves to a private address at
// delivery time (DNS rebinding) must not cause any outbound HTTP request.
func TestSec_SI18_WebhookSSRFBlocked(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{
		"http://127.0.0.1/hook",
		"https://127.0.0.1/hook",
		"https://10.0.0.5/hook",
		"https://172.16.5.4/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/hook",
		"https://[::1]/hook",
		"https://[fc00::1]/hook",
		"https://localhost/hook",
		"https://user:pass@127.0.0.1/hook",
	} {
		if _, err := events.ValidateWebhookURL(ctx, raw, nil); !errors.Is(err, events.ErrWebhookURLRejected) {
			t.Errorf("ValidateWebhookURL(%q) err=%v, want ErrWebhookURLRejected", raw, err)
		}
	}

	// DNS fixture: public at registration, private at delivery (rebinding).
	resolver := &si18Resolver{}
	resolver.set("93.184.216.34")
	store := newSI18Store()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})}
	cipher := si18Cipher(t)
	svc, err := events.NewWebhookService(store, events.WebhookConfig{
		Now: func() time.Time { return now }, Resolver: resolver, HTTPClient: client,
		Encrypter: cipher, Decrypter: cipher,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.CreateSubscription(ctx, events.CreateSubscriptionInput{
		WalletID: "w_si18", AgentID: "ag_si18",
		URL: "https://rebind.example/hook", EventGlobs: []string{"lease.*"},
	})
	if err != nil {
		t.Fatalf("public registration rejected: %v", err)
	}
	store.mu.Lock()
	store.events = []events.Event{{
		ID: 1, WalletID: "w_si18", Type: "lease.signed",
		Payload: json.RawMessage(`{"lease_id":"ls_si18"}`), CreatedAt: now,
	}}
	store.mu.Unlock()

	// Rebind the hostname to loopback before the delivery tick.
	resolver.set("127.0.0.1")
	run, err := svc.RunDeliveries(ctx)
	if err != nil {
		t.Fatalf("RunDeliveries: %v", err)
	}
	if calls != 0 {
		t.Fatalf("DNS rebinding caused %d outbound HTTP request(s), want 0", calls)
	}
	if run.Failed != 1 {
		t.Fatalf("run result = %+v, want 1 failed delivery", run)
	}
	store.mu.Lock()
	delivery := *store.deliveries[1]
	store.mu.Unlock()
	if delivery.Status != events.WebhookDeliveryFailed || delivery.Attempts != 1 {
		t.Fatalf("delivery = %+v, want failed attempts=1", delivery)
	}
	if !strings.HasPrefix(res.Secret, "whsec_") {
		t.Fatalf("unexpected secret shape %q", res.Secret)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
