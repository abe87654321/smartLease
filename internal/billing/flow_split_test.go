package billing

import (
	"errors"
	"testing"

	"github.com/ql/compute-lease/internal/money"
)

// TestFlowChargeSplit pins the B1-08 flow billing bound: charged =
// min(priced, monthlyRemaining, walletAvailable), absorbed = priced -
// charged. The wallet is never charged more than it has and never goes
// negative; overage above either bound is absorbed by the platform.
func TestFlowChargeSplit(t *testing.T) {
	mk := func(v, cur string) money.Amount { return money.MustParse(v, cur) }
	tests := []struct {
		name         string
		priced       money.Amount
		monthly      money.Amount
		wallet       money.Amount
		wantCharged  string
		wantAbsorbed string
		wantErr      bool
	}{
		{
			name: "within all bounds", priced: mk("10.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("100.00", "CNY"),
			wantCharged: "10.00", wantAbsorbed: "0.00",
		},
		{
			name: "bounded by monthly headroom", priced: mk("10.00", "CNY"), monthly: mk("3.25", "CNY"), wallet: mk("100.00", "CNY"),
			wantCharged: "3.25", wantAbsorbed: "6.75",
		},
		{
			name: "bounded by wallet balance", priced: mk("10.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("4.10", "CNY"),
			wantCharged: "4.10", wantAbsorbed: "5.90",
		},
		{
			name: "bounded by both bounds", priced: mk("10.00", "CNY"), monthly: mk("3.00", "CNY"), wallet: mk("2.00", "CNY"),
			wantCharged: "2.00", wantAbsorbed: "8.00",
		},
		{
			name: "zero priced charges nothing", priced: mk("0.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("100.00", "CNY"),
			wantCharged: "0.00", wantAbsorbed: "0.00",
		},
		{
			name: "exhausted monthly cap absorbs everything", priced: mk("10.00", "CNY"), monthly: mk("0.00", "CNY"), wallet: mk("100.00", "CNY"),
			wantCharged: "0.00", wantAbsorbed: "10.00",
		},
		{
			name: "empty wallet absorbs everything", priced: mk("10.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("0.00", "CNY"),
			wantCharged: "0.00", wantAbsorbed: "10.00",
		},
		{
			name: "sub-cent remainder stays exact", priced: mk("10.005", "CNY"), monthly: mk("10.001", "CNY"), wallet: mk("100.00", "CNY"),
			wantCharged: "10.001", wantAbsorbed: "0.004",
		},
		{
			name: "negative priced", priced: mk("-1.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("100.00", "CNY"), wantErr: true,
		},
		{
			name: "negative monthly headroom", priced: mk("10.00", "CNY"), monthly: mk("-1.00", "CNY"), wallet: mk("100.00", "CNY"), wantErr: true,
		},
		{
			name: "negative wallet balance", priced: mk("10.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("-1.00", "CNY"), wantErr: true,
		},
		{
			name: "invalid priced", priced: money.Amount{}, monthly: mk("100.00", "CNY"), wallet: mk("100.00", "CNY"), wantErr: true,
		},
		{
			name: "monthly headroom currency mismatch", priced: mk("10.00", "CNY"), monthly: mk("3.25", "USD"), wallet: mk("100.00", "CNY"), wantErr: true,
		},
		{
			name: "wallet balance currency mismatch", priced: mk("10.00", "CNY"), monthly: mk("100.00", "CNY"), wallet: mk("4.10", "USD"), wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			charged, absorbed, err := flowChargeSplit(tc.priced, tc.monthly, tc.wallet)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("error = %v, want ErrInvalidInput", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("flowChargeSplit: %v", err)
			}
			if charged.ValueString() != tc.wantCharged || charged.Currency() != "CNY" {
				t.Fatalf("charged = %s, want %s CNY", charged, tc.wantCharged)
			}
			if absorbed.ValueString() != tc.wantAbsorbed || absorbed.Currency() != "CNY" {
				t.Fatalf("absorbed = %s, want %s CNY", absorbed, tc.wantAbsorbed)
			}
			// Invariant: charged + absorbed == priced exactly (decimal).
			sum, err := charged.Add(absorbed)
			if err != nil {
				t.Fatal(err)
			}
			if cmp, err := tc.priced.Cmp(sum); err != nil || cmp != 0 {
				t.Fatalf("charged+absorbed = %s, want priced %s (err=%v)", sum, tc.priced, err)
			}
		})
	}
}
