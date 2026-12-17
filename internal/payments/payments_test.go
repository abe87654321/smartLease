package payments

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

var _ Rail = (*Fake)(nil)

func TestFakeTopup(t *testing.T) {
	fixed := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	fake := NewFake(func() time.Time { return fixed })
	if fake.Name() != "fake" {
		t.Fatalf("Fake.Name() = %q, want fake", fake.Name())
	}

	amount := money.MustParse("100.00", "CNY")
	receipt, err := fake.Topup(context.Background(), TopupRequest{
		WalletID: "w_1", AgentID: "ag_1", Amount: amount, IdempotencyKey: "ag_1:key-1",
	})
	if err != nil {
		t.Fatalf("Topup: %v", err)
	}
	if receipt.Rail != "fake" || !strings.HasPrefix(receipt.PaymentRef, "fake_") || len(receipt.PaymentRef) <= len("fake_") {
		t.Errorf("receipt = %+v", receipt)
	}
	if receipt.Amount.Currency() != "CNY" || receipt.Amount.ValueString() != "100.00" {
		t.Errorf("receipt amount = %s, want 100.00 CNY", receipt.Amount)
	}
	if !receipt.SettledAt.Equal(fixed) || receipt.SettledAt.Location() != time.UTC {
		t.Errorf("settled_at = %v, want %v UTC", receipt.SettledAt, fixed)
	}

	again, err := fake.Topup(context.Background(), TopupRequest{WalletID: "w_1", Amount: amount})
	if err != nil {
		t.Fatalf("second Topup: %v", err)
	}
	if again.PaymentRef == receipt.PaymentRef {
		t.Errorf("payment refs are not unique: %q", again.PaymentRef)
	}
}

func TestFakeTopupValidation(t *testing.T) {
	fake := NewFake(nil)
	tests := []struct {
		name    string
		req     TopupRequest
		wantErr error
	}{
		{"missing wallet", TopupRequest{Amount: money.MustParse("1.00", "CNY")}, ErrInvalidTopup},
		{"zero amount", TopupRequest{WalletID: "w_1", Amount: money.MustParse("0.00", "CNY")}, ErrInvalidTopup},
		{"negative amount", TopupRequest{WalletID: "w_1", Amount: money.MustParse("-10.00", "CNY")}, ErrInvalidTopup},
		{"invalid currency", TopupRequest{WalletID: "w_1", Amount: money.Amount{}}, ErrInvalidTopup},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := fake.Topup(context.Background(), tt.req); !errors.Is(err, tt.wantErr) {
				t.Errorf("Topup error = %v, want %v", err, tt.wantErr)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fake.Topup(ctx, TopupRequest{WalletID: "w_1", Amount: money.MustParse("1.00", "CNY")}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context error = %v, want context.Canceled", err)
	}
}
