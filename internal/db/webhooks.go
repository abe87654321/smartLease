package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/secretenc"
)

var _ events.WebhookStore = (*Store)(nil)

// CreateWebhookSubscription implements events.WebhookStore: it inserts the
// subscription and audit row in one tx, starting the delivery cursor at the
// current maximum event id so only future events are delivered. Only envelope
// ciphertext is persisted; plaintext signing secrets never reach the DB.
func (s *Store) CreateWebhookSubscription(ctx context.Context, sub events.WebhookSubscription) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	// Lock the wallet row so concurrent creations cannot exceed the per-wallet
	// active subscription cap.
	if _, err := q.GetWalletByIDForUpdate(ctx, sub.WalletID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, events.ErrInvalidWallet
		}
		return 0, err
	}
	active, err := q.CountActiveWebhookSubscriptions(ctx, sub.WalletID)
	if err != nil {
		return 0, err
	}
	if int(active) >= events.MaxWebhookSubscriptionsPerWallet {
		return 0, events.ErrWebhookSubscriptionLimit
	}
	maxID, err := q.MaxEventID(ctx)
	if err != nil {
		return 0, err
	}
	if err := q.InsertWebhookSubscription(ctx, InsertWebhookSubscriptionParams{
		ID:               sub.ID,
		WalletID:         sub.WalletID,
		AgentID:          sub.AgentID,
		Url:              sub.URL,
		SecretHash:       sub.SecretHash,
		SecretCiphertext: sub.SecretCiphertext,
		SecretWrappedKey: sub.SecretWrappedKey,
		SecretKeyID:      sub.SecretKeyID,
		SecretKeyVersion: int32(sub.SecretKeyVersion),
		EventGlobs:       sub.EventGlobs,
		Status:           sub.Status,
		AfterEventID:     maxID,
		CreatedAt:        ts(sub.CreatedAt),
	}); err != nil {
		return 0, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(sub.AgentID),
		UserID:       pgtype.Text{},
		Action:       "webhook.subscription.created",
		ParamsDigest: nil,
		Result:       nullableText("active"),
		LedgerSeq:    pgtype.Int8{},
		CreatedAt:    ts(sub.CreatedAt),
	}); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return maxID, nil
}

// ListWebhookSubscriptions implements events.WebhookStore (secret-free).
func (s *Store) ListWebhookSubscriptions(ctx context.Context, walletID string) ([]events.WebhookSubscription, error) {
	rows, err := s.q.ListWebhookSubscriptionsByWallet(ctx, walletID)
	if err != nil {
		return nil, err
	}
	out := make([]events.WebhookSubscription, 0, len(rows))
	for _, row := range rows {
		out = append(out, events.WebhookSubscription{
			ID:           row.ID,
			WalletID:     row.WalletID,
			AgentID:      row.AgentID,
			URL:          row.Url,
			EventGlobs:   append([]string(nil), row.EventGlobs...),
			Status:       row.Status,
			AfterEventID: row.AfterEventID,
			CreatedAt:    timeFrom(row.CreatedAt),
		})
	}
	return out, nil
}

// RevokeWebhookSubscription implements events.WebhookStore. Revoking an
// already-revoked subscription is idempotent and does not write a new audit row.
func (s *Store) RevokeWebhookSubscription(ctx context.Context, walletID, subscriptionID string, now time.Time) (events.WebhookSubscription, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return events.WebhookSubscription{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	row, err := q.GetWebhookSubscriptionForWalletForUpdate(ctx, GetWebhookSubscriptionForWalletForUpdateParams{
		ID: subscriptionID, WalletID: walletID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.WebhookSubscription{}, events.ErrWebhookSubscriptionNotFound
		}
		return events.WebhookSubscription{}, err
	}
	status := row.Status
	if status == events.WebhookSubscriptionActive {
		rows, err := q.RevokeWebhookSubscription(ctx, RevokeWebhookSubscriptionParams{ID: subscriptionID, WalletID: walletID})
		if err != nil {
			return events.WebhookSubscription{}, err
		}
		if rows != 1 {
			return events.WebhookSubscription{}, events.ErrWebhookSubscriptionNotFound
		}
		status = events.WebhookSubscriptionRevoked
		if err := q.CancelPendingWebhookDeliveries(ctx, CancelPendingWebhookDeliveriesParams{
			SubscriptionID: subscriptionID, NextAt: ts(now),
		}); err != nil {
			return events.WebhookSubscription{}, err
		}
		if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
			AgentID:      nullableText(row.AgentID),
			UserID:       pgtype.Text{},
			Action:       "webhook.subscription.revoked",
			ParamsDigest: nil,
			Result:       nullableText("revoked"),
			LedgerSeq:    pgtype.Int8{},
			CreatedAt:    ts(now),
		}); err != nil {
			return events.WebhookSubscription{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return events.WebhookSubscription{}, err
	}
	return events.WebhookSubscription{
		ID:           row.ID,
		WalletID:     row.WalletID,
		AgentID:      row.AgentID,
		URL:          row.Url,
		EventGlobs:   append([]string(nil), row.EventGlobs...),
		Status:       status,
		AfterEventID: row.AfterEventID,
		CreatedAt:    timeFrom(row.CreatedAt),
	}, nil
}

// DeleteResolvedWebhookDeliveriesBefore implements the events retention
// pruner for delivered/failed webhook delivery rows.
func (s *Store) DeleteResolvedWebhookDeliveriesBefore(ctx context.Context, before time.Time) (int64, error) {
	return s.q.DeleteResolvedWebhookDeliveriesBefore(ctx, ts(before))
}

// ListActiveWebhookSubscriptions implements events.WebhookStore (secret-free;
// enqueueing only needs cursor/globs).
func (s *Store) ListActiveWebhookSubscriptions(ctx context.Context) ([]events.WebhookSubscription, error) {
	rows, err := s.q.ListActiveWebhookSubscriptions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]events.WebhookSubscription, 0, len(rows))
	for _, row := range rows {
		out = append(out, events.WebhookSubscription{
			ID:           row.ID,
			WalletID:     row.WalletID,
			AgentID:      row.AgentID,
			URL:          row.Url,
			EventGlobs:   append([]string(nil), row.EventGlobs...),
			Status:       row.Status,
			AfterEventID: row.AfterEventID,
			CreatedAt:    timeFrom(row.CreatedAt),
		})
	}
	return out, nil
}

// ListEventsAfterForWebhook implements events.WebhookStore.
func (s *Store) ListEventsAfterForWebhook(ctx context.Context, walletID string, afterID int64, limit int) ([]events.Event, error) {
	return s.ListEventsAfter(ctx, walletID, afterID, limit)
}

// AdvanceWebhookCursorAndEnqueue implements events.WebhookStore atomically:
// it advances the subscription cursor only if it still matches the expected
// value and inserts pending deliveries for the matching event ids.
func (s *Store) AdvanceWebhookCursorAndEnqueue(ctx context.Context, subscriptionID string, expectedAfter, newAfter int64, eventIDs []int64, now time.Time) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	rows, err := q.AdvanceWebhookCursor(ctx, AdvanceWebhookCursorParams{
		NewAfterID:      newAfter,
		ID:              subscriptionID,
		ExpectedAfterID: expectedAfter,
	})
	if err != nil {
		return false, err
	}
	if rows != 1 {
		return false, nil
	}
	for _, eventID := range eventIDs {
		if err := q.InsertWebhookDelivery(ctx, InsertWebhookDeliveryParams{
			EventID:        eventID,
			SubscriptionID: subscriptionID,
			NextAt:         ts(now),
		}); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// ListDueWebhookDeliveries implements events.WebhookStore. Signing secrets are
// returned only as envelope ciphertext for the worker to decrypt at signing.
func (s *Store) ListDueWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]events.WebhookDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.q.ListDueWebhookDeliveries(ctx, ListDueWebhookDeliveriesParams{
		Now:      ts(now),
		RowLimit: int32(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]events.WebhookDelivery, 0, len(rows))
	for _, row := range rows {
		agentID := ""
		if row.AgentID.Valid {
			agentID = row.AgentID.String
		}
		out = append(out, events.WebhookDelivery{
			EventID:          row.EventID,
			SubscriptionID:   row.SubscriptionID,
			Attempts:         int(row.Attempts),
			NextAt:           timeFrom(row.NextAt),
			Status:           row.Status,
			CreatedAt:        timeFrom(row.DeliveryCreatedAt),
			URL:              row.Url,
			SecretCiphertext: append([]byte(nil), row.SecretCiphertext...),
			SecretWrappedKey: append([]byte(nil), row.SecretWrappedKey...),
			SecretKeyID:      row.SecretKeyID,
			SecretKeyVersion: int(row.SecretKeyVersion),
			Event: events.Event{
				ID:        row.EventID,
				WalletID:  row.WalletID,
				AgentID:   agentID,
				Type:      row.Type,
				Payload:   append([]byte(nil), row.Payload...),
				CreatedAt: timeFrom(row.EventCreatedAt),
			},
		})
	}
	return out, nil
}

// UpdateWebhookDelivery implements events.WebhookStore.
func (s *Store) UpdateWebhookDelivery(ctx context.Context, subscriptionID string, eventID int64, attempts int, status string, nextAt time.Time) error {
	_, err := s.q.UpdateWebhookDelivery(ctx, UpdateWebhookDeliveryParams{
		EventID:        eventID,
		SubscriptionID: subscriptionID,
		Attempts:       int32(attempts),
		Status:         status,
		NextAt:         ts(nextAt),
	})
	return err
}

// ListWebhookSubscriptionsNeedingReencrypt implements key rotation: it returns
// rows whose envelope key differs from the active KEK, ordered by id after
// afterID. Only envelope fields are returned.
func (s *Store) ListWebhookSubscriptionsNeedingReencrypt(ctx context.Context, activeKeyID string, activeKeyVersion int, afterID string, limit int) ([]events.WebhookSubscription, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.q.ListWebhookSubscriptionsNeedingReencrypt(ctx, ListWebhookSubscriptionsNeedingReencryptParams{
		ActiveKeyID:      activeKeyID,
		ActiveKeyVersion: int32(activeKeyVersion),
		AfterID:          afterID,
		RowLimit:         int32(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]events.WebhookSubscription, 0, len(rows))
	for _, row := range rows {
		out = append(out, events.WebhookSubscription{
			ID:               row.ID,
			SecretCiphertext: append([]byte(nil), row.SecretCiphertext...),
			SecretWrappedKey: append([]byte(nil), row.SecretWrappedKey...),
			SecretKeyID:      row.SecretKeyID,
			SecretKeyVersion: int(row.SecretKeyVersion),
		})
	}
	return out, nil
}

// UpdateWebhookSubscriptionSecret replaces the envelope only if the row still
// carries the expected old key id/version (guarded race with rotation).
func (s *Store) UpdateWebhookSubscriptionSecret(ctx context.Context, subscriptionID, oldKeyID string, oldKeyVersion int, enc secretenc.Encrypted) (bool, error) {
	rows, err := s.q.UpdateWebhookSubscriptionSecret(ctx, UpdateWebhookSubscriptionSecretParams{
		SecretCiphertext:    enc.Ciphertext,
		SecretWrappedKey:    enc.WrappedKey,
		SecretKeyID:         enc.KeyID,
		SecretKeyVersion:    int32(enc.KeyVersion),
		ID:                  subscriptionID,
		OldSecretKeyID:      oldKeyID,
		OldSecretKeyVersion: int32(oldKeyVersion),
	})
	if err != nil {
		return false, err
	}
	return rows == 1, nil
}

// AuditWebhookDecryptFailure records a decrypt failure without ciphertext or
// plaintext. The row is scoped to the subscription's agent when present.
func (s *Store) AuditWebhookDecryptFailure(ctx context.Context, subscriptionID string, now time.Time, reason string) error {
	agentID, err := s.q.GetWebhookSubscriptionAgentID(ctx, subscriptionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	return s.q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(agentID),
		UserID:       pgtype.Text{},
		Action:       "webhook.secret_decrypt_failed",
		ParamsDigest: nil,
		Result:       nullableText(reason),
		LedgerSeq:    pgtype.Int8{},
		CreatedAt:    ts(now),
	})
}

var _ = pgtype.Text{}
