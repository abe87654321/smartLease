package billing

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

func validReserveInput() ReserveInput {
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	return ReserveInput{
		HoldID:      "hd_1",
		LeaseID:     "ls_1",
		WalletID:    "w_1",
		Amount:      money.MustParse("69.00", "CNY"),
		PeriodStart: start,
		PeriodEnd:   start.Add(24 * time.Hour),
	}
}

func TestValidateReserveInput(t *testing.T) {
	if err := validateReserveInput(validReserveInput()); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*ReserveInput)
	}{
		{"missing hold id", func(in *ReserveInput) { in.HoldID = "" }},
		{"missing lease id", func(in *ReserveInput) { in.LeaseID = "" }},
		{"missing wallet id", func(in *ReserveInput) { in.WalletID = "" }},
		{"zero amount", func(in *ReserveInput) { in.Amount = money.MustParse("0", "CNY") }},
		{"negative amount", func(in *ReserveInput) { in.Amount = money.MustParse("-1", "CNY") }},
		{"invalid amount", func(in *ReserveInput) { in.Amount = money.Amount{} }},
		{"zero period start", func(in *ReserveInput) { in.PeriodStart = time.Time{} }},
		{"zero period end", func(in *ReserveInput) { in.PeriodEnd = time.Time{} }},
		{"end before start", func(in *ReserveInput) { in.PeriodEnd = in.PeriodStart.Add(-time.Minute) }},
		{"end equal start", func(in *ReserveInput) { in.PeriodEnd = in.PeriodStart }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validReserveInput()
			tc.mutate(&in)
			if err := validateReserveInput(in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestReserveRequiresTransaction(t *testing.T) {
	if _, err := Reserve(context.Background(), nil, validReserveInput()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Reserve(nil tx) error = %v, want ErrInvalidInput", err)
	}
}
