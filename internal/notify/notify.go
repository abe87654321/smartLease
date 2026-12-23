// Package notify provides the IM notification seam: a log-only notifier and a
// signed-URL-safe webhook notifier stub. Real IM providers (Feishu/DingTalk/
// WeCom/Slack/Telegram/email) remain behind this interface and require a
// human-approved integration; nothing here calls an external channel unless a
// channel_ref uses the explicit webhook: prefix.
package notify

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
)

// MaskChannelRef returns a log-safe form of a notification channel_ref: the
// secret-bearing part (a webhook URL path/query, or a provider channel id) is
// never logged. Webhook refs keep only scheme + host for routing diagnostics.
func MaskChannelRef(channelRef string) string {
	ref := strings.TrimSpace(channelRef)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(ref, webhookChannelPrefix) {
		raw := strings.TrimPrefix(ref, webhookChannelPrefix)
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "webhook:[redacted]"
		}
		return "webhook:" + u.Scheme + "://" + u.Host + "/[redacted]"
	}
	if scheme, _, ok := strings.Cut(ref, ":"); ok && strings.TrimSpace(scheme) != "" {
		return strings.TrimSpace(scheme) + ":[redacted]"
	}
	return "[redacted]"
}

// Message is one server-generated notification. Text is server-rendered
// report/event content (never agent-supplied instructions); channel consumers
// must treat it as data.
type Message struct {
	WalletID   string
	ChannelRef string
	Event      string
	Subject    string
	Text       string
}

// Notifier delivers one message to one channel.
type Notifier interface {
	Notify(ctx context.Context, msg Message) error
}

// LogNotifier is the default IM stub: it logs the notification through the
// provided (redacted) logger and performs no external delivery.
type LogNotifier struct {
	Logger *slog.Logger
}

// Notify implements Notifier.
func (n LogNotifier) Notify(_ context.Context, msg Message) error {
	logger := n.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("notify: message",
		"wallet_id", msg.WalletID,
		"channel_ref", MaskChannelRef(msg.ChannelRef),
		"event", msg.Event,
		"subject", msg.Subject,
		"text", msg.Text)
	return nil
}

// Service routes a Message to the webhook notifier for channel refs with the
// explicit webhook: prefix and to the log notifier otherwise. This keeps the
// default deployment log-only while allowing a webhook-stub integration.
type Service struct {
	Log     LogNotifier
	Webhook *WebhookNotifier
}

// NewService builds the default notifier service. A nil logger uses
// slog.Default(); webhook is optional.
func NewService(logger *slog.Logger, webhook *WebhookNotifier) (*Service, error) {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{Log: LogNotifier{Logger: logger}, Webhook: webhook}, nil
}

// Notify implements Notifier.
func (s *Service) Notify(ctx context.Context, msg Message) error {
	if s == nil {
		return errors.New("notify: service is required")
	}
	_, isWebhook := webhookPrefix(msg.ChannelRef)
	if !isWebhook {
		return s.Log.Notify(ctx, msg)
	}
	if s.Webhook == nil {
		return errors.New("notify: webhook notifier is not configured")
	}
	return s.Webhook.Notify(ctx, msg)
}
