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

func TestHasPlatformDownSample(t *testing.T) {
	// C-5 window matching: a charge window [start, end) is skipped only when
	// at least one platform down sample timestamp falls inside it.
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	min := time.Minute
	cases := []struct {
		name   string
		downAt []time.Time
		at     time.Duration // offset of the sample being tested
		want   bool
	}{
		{"no samples", nil, 30 * min, false},
		{"sample in first hour", []time.Time{start.Add(30 * min)}, 0, true},
		{"sample at window start counts", []time.Time{start}, 0, true},
		{"sample at window end belongs to next hour", []time.Time{start.Add(time.Hour)}, 0, false},
		{"sample in later hour", []time.Time{start.Add(time.Hour + 30*min)}, 0, false},
		{"sample before window", []time.Time{start.Add(-min)}, 0, false},
		{"many samples one in window", []time.Time{start.Add(-min), start.Add(15 * min), start.Add(2 * time.Hour)}, 0, true},
		{"second hour window", []time.Time{start.Add(90 * min)}, time.Hour, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hasPlatformDownSample(tc.downAt, start.Add(tc.at), start.Add(tc.at+time.Hour))
			if got != tc.want {
				t.Fatalf("hasPlatformDownSample = %v, want %v", got, tc.want)
			}
		})
	}
}
