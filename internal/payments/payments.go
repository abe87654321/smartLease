// Package payments defines the payment-rail interface and the dev-only Fake
// implementation. Real payment rails are stubbed behind Rail and are not
// implemented until a human-approved task (IMPLEMENTATION.md §1).
package payments

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

// ErrInvalidTopup is wrapped by top-up request validation errors.
var ErrInvalidTopup = errors.New("invalid topup request")

// TopupRequest is a request to settle a wallet top-up through a payment rail.
type TopupRequest struct {
	WalletID       string
	AgentID        string
	Amount         money.Amount
	IdempotencyKey string
}

// TopupReceipt is the rail's settlement receipt for a top-up.
type TopupReceipt struct {
	Rail       string
	PaymentRef string
	Amount     money.Amount
	SettledAt  time.Time
}

// Rail is the payment-rail contract. Implementations must not log or return
// payment credentials and must be idempotent on (agent, idempotency key) in
// production.
type Rail interface {
	Name() string
	Topup(ctx context.Context, req TopupRequest) (TopupReceipt, error)
}

// Fake is the dev-only payment rail: it settles instantly and never moves real
// money. It must only be wired when explicitly enabled in development.
type Fake struct {
	now func() time.Time
}

// NewFake returns a Fake rail. A nil clock uses time.Now.
func NewFake(now func() time.Time) *Fake {
	return &Fake{now: now}
}

// Name returns the rail identifier recorded in audit trails.
func (f *Fake) Name() string { return "fake" }

// Topup validates the request and returns a synthetic settlement receipt.
func (f *Fake) Topup(ctx context.Context, req TopupRequest) (TopupReceipt, error) {
	if err := ctx.Err(); err != nil {
		return TopupReceipt{}, err
	}
	if strings.TrimSpace(req.WalletID) == "" {
		return TopupReceipt{}, fmt.Errorf("%w: wallet id is required", ErrInvalidTopup)
	}
	if _, err := money.ParseCurrency(string(req.Amount.Currency())); err != nil {
		return TopupReceipt{}, fmt.Errorf("%w: %v", ErrInvalidTopup, err)
	}
	if !req.Amount.IsPositive() {
		return TopupReceipt{}, fmt.Errorf("%w: amount must be positive", ErrInvalidTopup)
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return TopupReceipt{}, fmt.Errorf("payments: generate payment reference: %w", err)
	}
	now := time.Now
	if f != nil && f.now != nil {
		now = f.now
	}
	return TopupReceipt{
		Rail:       f.Name(),
		PaymentRef: "fake_" + hex.EncodeToString(raw),
		Amount:     req.Amount,
		SettledAt:  now().UTC(),
	}, nil
}
