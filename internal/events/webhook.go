package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/secretenc"
)

const (
	// WebhookSecretPrefix identifies webhook HMAC signing secrets.
	WebhookSecretPrefix = "whsec_"
	// WebhookSignatureHeader carries t=<unix>,v1=<hex hmac>.
	WebhookSignatureHeader = "X-QL-Signature"
	// WebhookEventIDHeader carries the event id for receiver-side dedup.
	WebhookEventIDHeader = "X-QL-Event-ID"
	// MaxWebhookEventGlobs bounds event_globs per subscription.
	MaxWebhookEventGlobs = 32
	// MaxWebhookEventGlobLength bounds one glob pattern.
	MaxWebhookEventGlobLength = 128
	// MaxWebhookSubscriptionsPerWallet bounds active webhook subscriptions
	// per wallet so one wallet cannot impose unbounded worker/DB load.
	MaxWebhookSubscriptionsPerWallet = 20

	WebhookSubscriptionActive  = "active"
	WebhookSubscriptionRevoked = "revoked"
	WebhookDeliveryPending     = "pending"
	WebhookDeliveryDelivered   = "delivered"
	WebhookDeliveryFailed      = "failed"

	defaultWebhookDeliveryTimeout = 10 * time.Second
	defaultWebhookDeliveryBatch   = 100
	defaultWebhookEnqueueBatch    = 500
	maxWebhookEnqueuePages        = 1000
	maxWebhookDeliveryBatches     = 1000
)

var (
	// ErrInvalidEventGlobs is returned when event_globs is malformed.
	ErrInvalidEventGlobs = errors.New("events: invalid event globs")
	// ErrWebhookSubscriptionLimit is returned when a wallet has reached the
	// active webhook subscription cap.
	ErrWebhookSubscriptionLimit = errors.New("events: webhook subscription limit reached")
	// ErrWebhookSubscriptionNotFound is returned when a subscription does not
	// exist in the wallet.
	ErrWebhookSubscriptionNotFound = errors.New("events: webhook subscription not found")
	// ErrWebhookSecretEncrypterRequired is returned when no secret encryption
	// provider is configured (audit M5: plaintext storage is never allowed).
	ErrWebhookSecretEncrypterRequired = errors.New("events: webhook secret encrypter is required")
	// ErrWebhookSecretDecrypterRequired is returned when a worker operation
	// needs to decrypt webhook secrets without a configured decrypter.
	ErrWebhookSecretDecrypterRequired = errors.New("events: webhook secret decrypter is required")
)

// WebhookSubscription is a registered webhook endpoint. Secret material is
// stored only as envelope ciphertext (never plaintext) and is never returned
// by list/revoke APIs.
type WebhookSubscription struct {
	ID               string
	WalletID         string
	AgentID          string
	URL              string
	SecretHash       []byte
	SecretCiphertext []byte
	SecretWrappedKey []byte
	SecretKeyID      string
	SecretKeyVersion int
	EventGlobs       []string
	Status           string
	AfterEventID     int64
	CreatedAt        time.Time
}

// WebhookDelivery is a due outbox delivery joined with its subscription and
// event data. Secret fields carry the encrypted envelope; the worker decrypts
// immediately before HMAC computation and clears the plaintext buffer.
type WebhookDelivery struct {
	EventID          int64
	SubscriptionID   string
	Attempts         int
	NextAt           time.Time
	Status           string
	CreatedAt        time.Time
	URL              string
	SecretCiphertext []byte
	SecretWrappedKey []byte
	SecretKeyID      string
	SecretKeyVersion int
	Event            Event
}

// CreateSubscriptionInput registers one wallet webhook subscription.
type CreateSubscriptionInput struct {
	WalletID   string
	AgentID    string
	URL        string
	EventGlobs []string
}

// SubscriptionResult carries the created subscription and its show-once
// secret. Secret is returned to the client once and never stored in responses.
type SubscriptionResult struct {
	Subscription WebhookSubscription
	Secret       string
}

// WebhookRunResult summarizes one delivery worker tick.
type WebhookRunResult struct {
	Subscriptions int
	Enqueued      int64
	Delivered     int
	Retried       int
	Failed        int
}

// WebhookReencryptResult summarizes one key-rotation re-encryption pass.
type WebhookReencryptResult struct {
	Scanned     int
	Reencrypted int
	Failed      int
}

// WebhookStore is the persistence contract for webhook subscriptions and
// deliveries. Stores only ever see envelope ciphertext for signing secrets.
type WebhookStore interface {
	CreateWebhookSubscription(ctx context.Context, sub WebhookSubscription) (afterEventID int64, err error)
	ListWebhookSubscriptions(ctx context.Context, walletID string) ([]WebhookSubscription, error)
	RevokeWebhookSubscription(ctx context.Context, walletID, subscriptionID string, now time.Time) (WebhookSubscription, error)
	ListActiveWebhookSubscriptions(ctx context.Context) ([]WebhookSubscription, error)
	ListEventsAfterForWebhook(ctx context.Context, walletID string, afterID int64, limit int) ([]Event, error)
	AdvanceWebhookCursorAndEnqueue(ctx context.Context, subscriptionID string, expectedAfter, newAfter int64, eventIDs []int64, now time.Time) (bool, error)
	ListDueWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]WebhookDelivery, error)
	UpdateWebhookDelivery(ctx context.Context, subscriptionID string, eventID int64, attempts int, status string, nextAt time.Time) error
	ListWebhookSubscriptionsNeedingReencrypt(ctx context.Context, activeKeyID string, activeKeyVersion int, afterID string, limit int) ([]WebhookSubscription, error)
	UpdateWebhookSubscriptionSecret(ctx context.Context, subscriptionID, oldKeyID string, oldKeyVersion int, enc secretenc.Encrypted) (bool, error)
	AuditWebhookDecryptFailure(ctx context.Context, subscriptionID string, now time.Time, reason string) error
}

// WebhookConfig configures a WebhookService.
type WebhookConfig struct {
	Now               func() time.Time
	Resolver          IPResolver
	HTTPClient        *http.Client // optional test seam; redirects are always disabled
	Logger            *slog.Logger
	DeliveryTimeout   time.Duration
	DeliveryBatchSize int
	EnqueueBatchSize  int
	// Encrypter seals new webhook signing secrets (required).
	Encrypter secretenc.Encrypter
	// Decrypter opens stored envelopes on delivery/re-encryption. Only the
	// worker path needs it; the API read/create path can run without it.
	Decrypter secretenc.Decrypter
}

// WebhookService manages webhook subscriptions and signed outbox delivery.
type WebhookService struct {
	store             WebhookStore
	now               func() time.Time
	resolver          IPResolver
	client            *http.Client
	logger            *slog.Logger
	deliveryTimeout   time.Duration
	deliveryBatchSize int
	enqueueBatchSize  int
	encrypter         secretenc.Encrypter
	decrypter         secretenc.Decrypter
}

const webhookReencryptBatchSize = 100

// NewWebhookService builds the webhook subscription/delivery service.
func NewWebhookService(store WebhookStore, cfg WebhookConfig) (*WebhookService, error) {
	if store == nil {
		return nil, errors.New("events: webhook store is required")
	}
	if cfg.Encrypter == nil {
		return nil, ErrWebhookSecretEncrypterRequired
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Resolver == nil {
		cfg.Resolver = SystemResolver{}
	}
	if cfg.DeliveryTimeout <= 0 {
		cfg.DeliveryTimeout = defaultWebhookDeliveryTimeout
	}
	if cfg.DeliveryBatchSize <= 0 {
		cfg.DeliveryBatchSize = defaultWebhookDeliveryBatch
	}
	if cfg.EnqueueBatchSize <= 0 {
		cfg.EnqueueBatchSize = defaultWebhookEnqueueBatch
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	var client *http.Client
	if cfg.HTTPClient != nil {
		c := *cfg.HTTPClient
		c.CheckRedirect = noWebhookRedirect
		client = &c
	} else {
		client = newSafeWebhookHTTPClient(cfg.Resolver, cfg.DeliveryTimeout)
	}
	return &WebhookService{
		store:             store,
		now:               cfg.Now,
		resolver:          cfg.Resolver,
		client:            client,
		logger:            cfg.Logger,
		deliveryTimeout:   cfg.DeliveryTimeout,
		deliveryBatchSize: cfg.DeliveryBatchSize,
		enqueueBatchSize:  cfg.EnqueueBatchSize,
		encrypter:         cfg.Encrypter,
		decrypter:         cfg.Decrypter,
	}, nil
}

// NewPinnedWebhookHTTPClient returns the SSRF-safe HTTP client used for
// outbound webhook-style deliveries (hard rule 12): redirects are disabled
// and every connection is dialed only to public IPs resolved through
// resolver at dial time (no DNS-rebinding window). A nil resolver uses the
// system resolver.
func NewPinnedWebhookHTTPClient(resolver IPResolver, timeout time.Duration) *http.Client {
	return newSafeWebhookHTTPClient(resolver, timeout)
}

func noWebhookRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newSafeWebhookHTTPClient(resolver IPResolver, timeout time.Duration) *http.Client {
	if resolver == nil {
		resolver = SystemResolver{}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil, // never route webhook traffic through an env proxy
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: timeout,
		TLSHandshakeTimeout:   5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := resolvedAllowedIPs(ctx, host, resolver)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no allowed address")
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: noWebhookRedirect,
	}
}

func normalizeEventGlobs(in []string) ([]string, error) {
	if len(in) == 0 || len(in) > MaxWebhookEventGlobs {
		return nil, fmt.Errorf("%w: event_globs must contain 1..%d patterns", ErrInvalidEventGlobs, MaxWebhookEventGlobs)
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		pattern := strings.TrimSpace(raw)
		if pattern == "" || len(pattern) > MaxWebhookEventGlobLength {
			return nil, fmt.Errorf("%w: each glob must be 1..%d characters", ErrInvalidEventGlobs, MaxWebhookEventGlobLength)
		}
		for i := 0; i < len(pattern); i++ {
			c := pattern[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '-' || c == '*' {
				continue
			}
			return nil, fmt.Errorf("%w: globs may only use letters, digits, '.', '_', '-' and '*'", ErrInvalidEventGlobs)
		}
		if _, ok := seen[pattern]; ok {
			continue
		}
		seen[pattern] = struct{}{}
		out = append(out, pattern)
	}
	return out, nil
}

// MatchEventGlob matches an event type against a glob that supports '*'
// wildcards (for example lease.*, *warning, or *).
func MatchEventGlob(pattern, eventType string) bool {
	if pattern == "" || eventType == "" {
		return false
	}
	return matchGlob(pattern, eventType)
}

func matchGlob(pattern, s string) bool {
	pi, si := 0, 0
	star, match := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			match = si
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			si = match
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func globsMatch(globs []string, eventType string) bool {
	for _, glob := range globs {
		if MatchEventGlob(glob, eventType) {
			return true
		}
	}
	return false
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// CreateSubscription validates the URL/globs, creates a random show-once HMAC
// secret, stores only its hash and envelope ciphertext, and returns the
// plaintext secret once.
func (s *WebhookService) CreateSubscription(ctx context.Context, in CreateSubscriptionInput) (SubscriptionResult, error) {
	walletID := strings.TrimSpace(in.WalletID)
	agentID := strings.TrimSpace(in.AgentID)
	if walletID == "" {
		return SubscriptionResult{}, ErrInvalidWallet
	}
	if agentID == "" {
		return SubscriptionResult{}, fmt.Errorf("%w: agent_id is required", ErrInvalidInput)
	}
	if _, err := ValidateWebhookURL(ctx, in.URL, s.resolver); err != nil {
		return SubscriptionResult{}, err
	}
	globs, err := normalizeEventGlobs(in.EventGlobs)
	if err != nil {
		return SubscriptionResult{}, err
	}
	idSuffix, err := randomHex(12)
	if err != nil {
		return SubscriptionResult{}, fmt.Errorf("events: generate subscription id: %w", err)
	}
	secretRaw := make([]byte, 32)
	if _, err := rand.Read(secretRaw); err != nil {
		return SubscriptionResult{}, fmt.Errorf("events: generate webhook secret: %w", err)
	}
	secret := WebhookSecretPrefix + base64.RawURLEncoding.EncodeToString(secretRaw)
	clear(secretRaw)
	secretHash := sha256.Sum256([]byte(secret))
	plain := []byte(secret)
	enc, err := s.encrypter.Encrypt(ctx, plain)
	clear(plain)
	if err != nil {
		return SubscriptionResult{}, fmt.Errorf("events: encrypt webhook secret: %w", err)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	sub := WebhookSubscription{
		ID:               "whs_" + idSuffix,
		WalletID:         walletID,
		AgentID:          agentID,
		URL:              in.URL,
		SecretHash:       secretHash[:],
		SecretCiphertext: enc.Ciphertext,
		SecretWrappedKey: enc.WrappedKey,
		SecretKeyID:      enc.KeyID,
		SecretKeyVersion: enc.KeyVersion,
		EventGlobs:       globs,
		Status:           WebhookSubscriptionActive,
		CreatedAt:        now,
	}
	afterID, err := s.store.CreateWebhookSubscription(ctx, sub)
	if err != nil {
		return SubscriptionResult{}, err
	}
	sub.AfterEventID = afterID
	resultSub := sub
	stripWebhookSecrets(&resultSub)
	return SubscriptionResult{Subscription: resultSub, Secret: secret}, nil
}

func stripWebhookSecrets(sub *WebhookSubscription) {
	sub.SecretHash = nil
	sub.SecretCiphertext = nil
	sub.SecretWrappedKey = nil
	sub.SecretKeyID = ""
	sub.SecretKeyVersion = 0
}

// ListSubscriptions lists wallet subscriptions without any secret material.
func (s *WebhookService) ListSubscriptions(ctx context.Context, walletID string) ([]WebhookSubscription, error) {
	if strings.TrimSpace(walletID) == "" {
		return nil, ErrInvalidWallet
	}
	subs, err := s.store.ListWebhookSubscriptions(ctx, walletID)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookSubscription, 0, len(subs))
	for _, sub := range subs {
		stripWebhookSecrets(&sub)
		sub.EventGlobs = append([]string(nil), sub.EventGlobs...)
		out = append(out, sub)
	}
	return out, nil
}

// RevokeSubscription disables a wallet webhook subscription. Revocation is
// idempotent: revoking an already-revoked subscription returns it as revoked
// without writing a second audit row.
func (s *WebhookService) RevokeSubscription(ctx context.Context, walletID, subscriptionID string) (WebhookSubscription, error) {
	walletID = strings.TrimSpace(walletID)
	subscriptionID = strings.TrimSpace(subscriptionID)
	if walletID == "" {
		return WebhookSubscription{}, ErrInvalidWallet
	}
	if subscriptionID == "" {
		return WebhookSubscription{}, ErrWebhookSubscriptionNotFound
	}
	sub, err := s.store.RevokeWebhookSubscription(ctx, walletID, subscriptionID, s.now().UTC().Truncate(time.Microsecond))
	if err != nil {
		return WebhookSubscription{}, err
	}
	stripWebhookSecrets(&sub)
	sub.EventGlobs = append([]string(nil), sub.EventGlobs...)
	return sub, nil
}

// RunDeliveries enqueues new matching events for active subscriptions and
// processes due deliveries. Per-subscription/delivery errors are joined so one
// bad endpoint cannot block healthy deliveries.
func (s *WebhookService) RunDeliveries(ctx context.Context) (WebhookRunResult, error) {
	now := s.now().UTC()
	var res WebhookRunResult
	var errs []error
	subs, err := s.store.ListActiveWebhookSubscriptions(ctx)
	if err != nil {
		return res, err
	}
	res.Subscriptions = len(subs)
	for _, sub := range subs {
		if err := s.enqueueSubscription(ctx, sub, now, &res); err != nil {
			errs = append(errs, err)
		}
	}
	for page := 0; page < maxWebhookDeliveryBatches; page++ {
		due, err := s.store.ListDueWebhookDeliveries(ctx, now, s.deliveryBatchSize)
		if err != nil {
			errs = append(errs, err)
			break
		}
		if len(due) == 0 {
			break
		}
		storeErr := false
		for _, delivery := range due {
			if err := s.deliverOne(ctx, delivery, now, &res); err != nil {
				errs = append(errs, err)
				// A persistent result-update failure leaves rows due; stop this
				// tick instead of re-delivering the same page repeatedly.
				storeErr = true
				break
			}
		}
		if storeErr || len(due) < s.deliveryBatchSize {
			break
		}
	}
	return res, errors.Join(errs...)
}

func (s *WebhookService) enqueueSubscription(ctx context.Context, sub WebhookSubscription, now time.Time, res *WebhookRunResult) error {
	cursor := sub.AfterEventID
	for page := 0; page < maxWebhookEnqueuePages; page++ {
		events, err := s.store.ListEventsAfterForWebhook(ctx, sub.WalletID, cursor, s.enqueueBatchSize)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		matching := make([]int64, 0, len(events))
		lastID := cursor
		for _, ev := range events {
			if ev.ID > lastID {
				lastID = ev.ID
			}
			if globsMatch(sub.EventGlobs, ev.Type) {
				matching = append(matching, ev.ID)
			}
		}
		ok, err := s.store.AdvanceWebhookCursorAndEnqueue(ctx, sub.ID, cursor, lastID, matching, now)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		res.Enqueued += int64(len(matching))
		cursor = lastID
		if len(events) < s.enqueueBatchSize {
			return nil
		}
	}
	return nil
}

type webhookEventEnvelope struct {
	SpecVersion string          `json:"spec_version"`
	ID          int64           `json:"id"`
	Type        string          `json:"type"`
	AgentID     string          `json:"agent_id,omitempty"`
	Payload     json.RawMessage `json:"payload"`
	CreatedAt   time.Time       `json:"created_at"`
}

func marshalWebhookEvent(ev Event) ([]byte, error) {
	payload := ev.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	} else {
		payload = json.RawMessage(append([]byte(nil), payload...))
	}
	return json.Marshal(webhookEventEnvelope{
		SpecVersion: "1.1",
		ID:          ev.ID,
		Type:        ev.Type,
		AgentID:     ev.AgentID,
		Payload:     payload,
		CreatedAt:   ev.CreatedAt.UTC(),
	})
}

// ComputeWebhookSignature returns the hex HMAC-SHA256 of "<ts>.<body>" using
// the subscription secret as the key.
func ComputeWebhookSignature(secret []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "%d.", timestamp)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *WebhookService) deliverOne(ctx context.Context, d WebhookDelivery, now time.Time, res *WebhookRunResult) error {
	body, err := marshalWebhookEvent(d.Event)
	if err != nil {
		// Defensive: event payloads come from JSONB and should always marshal.
		attempts := d.Attempts + 1
		_ = s.store.UpdateWebhookDelivery(ctx, d.SubscriptionID, d.EventID, attempts, WebhookDeliveryFailed, now)
		res.Failed++
		return err
	}
	if _, err := ValidateWebhookURL(ctx, d.URL, s.resolver); err != nil {
		if errors.Is(err, ErrWebhookDNSFailure) {
			// Transient resolver failures (timeout, SERVFAIL) use the normal
			// retry schedule instead of dropping the event permanently.
			return s.recordFailure(ctx, d, now, res, err)
		}
		// DNS rebinding or invalid target at delivery time: fail closed without
		// making any outbound request.
		attempts := d.Attempts + 1
		if uerr := s.store.UpdateWebhookDelivery(ctx, d.SubscriptionID, d.EventID, attempts, WebhookDeliveryFailed, now); uerr != nil {
			return uerr
		}
		s.logDeliveryFailure(d, attempts, WebhookDeliveryFailed, err)
		res.Failed++
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(body))
	if err != nil {
		return s.recordFailure(ctx, d, now, res, err)
	}
	// Stamp each attempt at signing time so long ticks cannot push late
	// deliveries outside the receiver's 5-minute skew window. Decrypt the
	// envelope only here, immediately before HMAC computation, and clear the
	// plaintext key buffer right after signing (audit M5).
	if s.decrypter == nil {
		return s.failSecretDecrypt(ctx, d, now, res, "decrypter_unavailable")
	}
	secret, err := s.decrypter.Decrypt(ctx, secretenc.Encrypted{
		Ciphertext: d.SecretCiphertext, WrappedKey: d.SecretWrappedKey,
		KeyID: d.SecretKeyID, KeyVersion: d.SecretKeyVersion,
	})
	if err != nil {
		return s.failSecretDecrypt(ctx, d, now, res, secretDecryptReason(err))
	}
	ts := s.now().UTC().Unix()
	sig := ComputeWebhookSignature(secret, ts, body)
	clear(secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "compute-lease-webhook/1.1")
	req.Header.Set(WebhookSignatureHeader, fmt.Sprintf("t=%d,v1=%s", ts, sig))
	req.Header.Set(WebhookEventIDHeader, fmt.Sprintf("%d", d.EventID))
	resp, err := s.client.Do(req)
	delivered := false
	var deliveryErr error = err
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		delivered = resp.StatusCode >= 200 && resp.StatusCode < 300
		if !delivered {
			deliveryErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		}
	} else if err == nil && resp == nil {
		deliveryErr = errors.New("webhook returned an empty response")
	}
	attempts := d.Attempts + 1
	if delivered {
		if uerr := s.store.UpdateWebhookDelivery(ctx, d.SubscriptionID, d.EventID, attempts, WebhookDeliveryDelivered, now); uerr != nil {
			return uerr
		}
		res.Delivered++
		return nil
	}
	return s.recordFailure(ctx, d, now, res, deliveryErr)
}

func secretDecryptReason(err error) string {
	switch {
	case errors.Is(err, secretenc.ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, secretenc.ErrDecryptFailed):
		return "decrypt_failed"
	default:
		return "decrypt_error"
	}
}

func (s *WebhookService) failSecretDecrypt(ctx context.Context, d WebhookDelivery, now time.Time, res *WebhookRunResult, reason string) error {
	attempts := d.Attempts + 1
	if err := s.store.UpdateWebhookDelivery(ctx, d.SubscriptionID, d.EventID, attempts, WebhookDeliveryFailed, now); err != nil {
		return err
	}
	s.auditSecretDecryptFailure(ctx, d.SubscriptionID, now, reason)
	res.Failed++
	return nil
}

func (s *WebhookService) auditSecretDecryptFailure(ctx context.Context, subscriptionID string, now time.Time, reason string) {
	if s.logger != nil {
		s.logger.Warn("webhook secret decrypt failed",
			"subscription_id", subscriptionID,
			"reason", reason)
	}
	if err := s.store.AuditWebhookDecryptFailure(ctx, subscriptionID, now, reason); err != nil && s.logger != nil {
		s.logger.Warn("webhook secret decrypt failure audit write failed",
			"subscription_id", subscriptionID,
			"reason", reason,
			"error", redact.Redact(err.Error()))
	}
}

// ReencryptSecrets walks subscriptions whose envelope was sealed under an
// older KEK and re-encrypts them under the active key (key rotation path,
// audit M5). Rows that fail to decrypt are audited/logged without logging
// ciphertext or plaintext and left for operator inspection; the cursor still
// advances so one bad row cannot block the rotation pass.
func (s *WebhookService) ReencryptSecrets(ctx context.Context) (WebhookReencryptResult, error) {
	var res WebhookReencryptResult
	if s.decrypter == nil {
		return res, ErrWebhookSecretDecrypterRequired
	}
	active := s.encrypter.CurrentKey()
	afterID := ""
	for page := 0; page < maxWebhookEnqueuePages; page++ {
		subs, err := s.store.ListWebhookSubscriptionsNeedingReencrypt(ctx, active.ID, active.Version, afterID, webhookReencryptBatchSize)
		if err != nil {
			return res, err
		}
		if len(subs) == 0 {
			return res, nil
		}
		now := s.now().UTC().Truncate(time.Microsecond)
		for _, sub := range subs {
			res.Scanned++
			afterID = sub.ID
			plain, err := s.decrypter.Decrypt(ctx, secretenc.Encrypted{
				Ciphertext: sub.SecretCiphertext, WrappedKey: sub.SecretWrappedKey,
				KeyID: sub.SecretKeyID, KeyVersion: sub.SecretKeyVersion,
			})
			if err != nil {
				s.auditSecretDecryptFailure(ctx, sub.ID, now, secretDecryptReason(err))
				res.Failed++
				continue
			}
			enc, err := s.encrypter.Encrypt(ctx, plain)
			clear(plain)
			if err != nil {
				return res, fmt.Errorf("events: re-encrypt webhook secret %s: %w", sub.ID, err)
			}
			updated, err := s.store.UpdateWebhookSubscriptionSecret(ctx, sub.ID, sub.SecretKeyID, sub.SecretKeyVersion, enc)
			if err != nil {
				return res, err
			}
			if updated {
				res.Reencrypted++
			}
		}
		if len(subs) < webhookReencryptBatchSize {
			return res, nil
		}
	}
	return res, nil
}

func (s *WebhookService) recordFailure(ctx context.Context, d WebhookDelivery, now time.Time, res *WebhookRunResult, attemptErr error) error {
	attempts := d.Attempts + 1
	nextAt, retry := NextWebhookRetry(now, d.Event.CreatedAt, attempts)
	status := WebhookDeliveryPending
	if retry {
		res.Retried++
	} else {
		status = WebhookDeliveryFailed
		nextAt = now
		res.Failed++
	}
	s.logDeliveryFailure(d, attempts, status, attemptErr)
	return s.store.UpdateWebhookDelivery(ctx, d.SubscriptionID, d.EventID, attempts, status, nextAt)
}

func (s *WebhookService) logDeliveryFailure(d WebhookDelivery, attempts int, status string, attemptErr error) {
	if s.logger == nil {
		return
	}
	errText := ""
	if attemptErr != nil {
		errText = redact.Redact(attemptErr.Error())
	}
	s.logger.Warn("webhook delivery failed",
		"subscription_id", d.SubscriptionID,
		"event_id", d.EventID,
		"attempts", attempts,
		"status", status,
		"error", errText)
}
