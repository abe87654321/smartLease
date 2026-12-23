package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/events"
)

const (
	webhookChannelPrefix  = "webhook:"
	defaultWebhookTimeout = 10 * time.Second
	maxReturnedBodyBytes  = 4 << 10
)

func webhookPrefix(channelRef string) (string, bool) {
	ref := strings.TrimSpace(channelRef)
	if !strings.HasPrefix(ref, webhookChannelPrefix) {
		return "", false
	}
	return ref, true
}

// WebhookNotifier is the webhook-only IM stub. A channel_ref of
// "webhook:https://public.example/hook" is validated with the same HTTPS/SSRF
// rules as event webhooks (hard rule 12) at every delivery, then receives a
// JSON message. No secrets are sent in headers or URLs by this stub.
type WebhookNotifier struct {
	Client   *http.Client
	Resolver events.IPResolver
	Timeout  time.Duration
}

type webhookPayload struct {
	WalletID string `json:"wallet_id"`
	Event    string `json:"event"`
	Subject  string `json:"subject"`
	Text     string `json:"text"`
}

// Notify implements Notifier.
func (n *WebhookNotifier) Notify(ctx context.Context, msg Message) error {
	prefix, ok := webhookPrefix(msg.ChannelRef)
	if !ok {
		return errors.New("notify: webhook channel_ref must use the webhook: prefix")
	}
	rawURL := strings.TrimSpace(strings.TrimPrefix(prefix, webhookChannelPrefix))
	target, err := events.ValidateWebhookURL(ctx, rawURL, n.Resolver)
	if err != nil {
		return fmt.Errorf("notify: webhook target rejected: %w", err)
	}
	payload, err := json.Marshal(webhookPayload{
		WalletID: msg.WalletID, Event: msg.Event, Subject: msg.Subject, Text: msg.Text,
	})
	if err != nil {
		return err
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "smartLease-notify/1")
	client := n.Client
	if client == nil {
		// Default to the SSRF-safe client: dials only public IPs resolved at
		// dial time and never follows redirects (hard rule 12).
		client = events.NewPinnedWebhookHTTPClient(n.Resolver, timeout)
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("notify: webhook delivery failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReturnedBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notify: webhook returned status %d", resp.StatusCode)
	}
	return nil
}
