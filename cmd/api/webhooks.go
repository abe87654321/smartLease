package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	eventbus "github.com/ql/compute-lease/internal/events"
)

type webhookService interface {
	CreateSubscription(ctx context.Context, in eventbus.CreateSubscriptionInput) (eventbus.SubscriptionResult, error)
	ListSubscriptions(ctx context.Context, walletID string) ([]eventbus.WebhookSubscription, error)
	RevokeSubscription(ctx context.Context, walletID, subscriptionID string) (eventbus.WebhookSubscription, error)
}

func apiEventSubscription(sub eventbus.WebhookSubscription) api.EventSubscription {
	globs := append([]string(nil), sub.EventGlobs...)
	if globs == nil {
		globs = []string{}
	}
	return api.EventSubscription{
		Id:         sub.ID,
		Url:        sub.URL,
		EventGlobs: globs,
		Status:     sub.Status,
		CreatedAt:  sub.CreatedAt.UTC(),
	}
}

// CreateEventSubscription implements POST /v1/events/subscriptions. The
// plaintext webhook secret is returned once; the idempotency middleware
// redacts it before persisting the response for replay.
func (s *apiServer) CreateEventSubscription(w http.ResponseWriter, r *http.Request, params api.CreateEventSubscriptionParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.webhooks == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.EventSubscriptionRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	res, err := s.webhooks.CreateSubscription(r.Context(), eventbus.CreateSubscriptionInput{
		WalletID:   p.WalletID,
		AgentID:    p.AgentID,
		URL:        req.Url,
		EventGlobs: req.EventGlobs,
	})
	if err != nil {
		switch {
		case errors.Is(err, eventbus.ErrWebhookURLRejected):
			apierr.WriteError(w, apierr.New(apierr.CodeWebhookURLRejected,
				"webhook URL rejected: HTTPS public address required",
				"use an HTTPS URL that resolves only to public internet addresses and retry; no subscription was created"))
		case errors.Is(err, eventbus.ErrWebhookSubscriptionLimit):
			apierr.WriteError(w, apierr.New(apierr.CodeRateLimited,
				"webhook subscription limit reached",
				"revoke an existing subscription with `butler events revoke <id>`; this is not a transient rate limit"))
		case errors.Is(err, eventbus.ErrInvalidWallet),
			errors.Is(err, eventbus.ErrInvalidInput),
			errors.Is(err, eventbus.ErrInvalidEventGlobs):
			apierr.WriteError(w, badRequest("invalid webhook subscription request"))
		default:
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, api.EventSubscriptionCreatedResponse{
		SpecVersion:  api.N11,
		Subscription: apiEventSubscription(res.Subscription),
		Secret:       res.Secret,
	})
}

// RevokeEventSubscription implements DELETE /v1/events/subscriptions/{id}.
func (s *apiServer) RevokeEventSubscription(w http.ResponseWriter, r *http.Request, id string, params api.RevokeEventSubscriptionParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.webhooks == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	sub, err := s.webhooks.RevokeSubscription(r.Context(), p.WalletID, strings.TrimSpace(id))
	if err != nil {
		switch {
		case errors.Is(err, eventbus.ErrWebhookSubscriptionNotFound):
			e := apierr.New(apierr.CodeInternal, "webhook subscription not found")
			e.HTTP = http.StatusNotFound
			apierr.Write(w, e)
		case errors.Is(err, eventbus.ErrInvalidWallet), errors.Is(err, eventbus.ErrInvalidInput):
			apierr.WriteError(w, badRequest("invalid webhook subscription request"))
		default:
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.EventSubscriptionResponse{
		SpecVersion:  api.N11,
		Subscription: apiEventSubscription(sub),
	})
}

// ListEventSubscriptions implements GET /v1/events/subscriptions.
func (s *apiServer) ListEventSubscriptions(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.webhooks == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	subs, err := s.webhooks.ListSubscriptions(r.Context(), p.WalletID)
	if err != nil {
		if errors.Is(err, eventbus.ErrInvalidWallet) {
			apierr.WriteError(w, badRequest("invalid wallet"))
			return
		}
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	out := make([]api.EventSubscription, 0, len(subs))
	for _, sub := range subs {
		out = append(out, apiEventSubscription(sub))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.EventSubscriptionListResponse{
		SpecVersion:   api.N11,
		Subscriptions: out,
	})
}
