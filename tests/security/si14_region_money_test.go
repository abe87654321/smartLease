package security

import (
	"errors"
	"testing"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

// SI-14 (money layer): cross-currency arithmetic, cross-region checks, and
// region-bound money operations must be rejected before any API handler or
// persistence layer sees them.
func TestSec_SI14_CrossCurrencyAndCrossRegionRejected(t *testing.T) {
	cny := money.MustParse("69.00", "CNY")
	usd := money.MustParse("69.00", "USD")

	if _, err := cny.Add(usd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Errorf("Add across currencies: error = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := cny.Sub(usd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Errorf("Sub across currencies: error = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := cny.Cmp(usd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Errorf("Cmp across currencies: error = %v, want ErrCurrencyMismatch", err)
	}
	var currencyMismatch *money.CurrencyMismatchError
	if _, err := cny.Add(usd); !errors.As(err, &currencyMismatch) {
		t.Errorf("currency mismatch is not a *money.CurrencyMismatchError: %v", err)
	}

	reg := region.DefaultRegistry()
	cn, err := reg.Get("cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	if err := cn.CheckAmount(cny); err != nil {
		t.Errorf("CNY amount in cn-gd rejected: %v", err)
	}
	if err := cn.CheckAmount(usd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Errorf("USD amount in cn-gd: error = %v, want ErrCurrencyMismatch", err)
	}

	// Region isolation applies even when both regions share a currency.
	if err := reg.EnsureSameRegion("cn-gd", "cn-bj"); !errors.Is(err, region.ErrRegionMismatch) {
		t.Errorf("EnsureSameRegion(cross-region): error = %v, want ErrRegionMismatch", err)
	}
	var regionMismatch *region.RegionMismatchError
	if err := reg.EnsureSameRegion("cn-gd", "cn-bj"); !errors.As(err, &regionMismatch) {
		t.Errorf("region mismatch is not a *region.RegionMismatchError: %v", err)
	}
	if err := reg.EnsureSameRegion("cn-gd", "cn-gd"); err != nil {
		t.Errorf("EnsureSameRegion(same): error = %v, want nil", err)
	}
	// Unknown or empty region IDs must never pass.
	for _, pair := range [][2]string{{"", ""}, {"bogus", "bogus"}, {"cn-gd", ""}} {
		if err := reg.EnsureSameRegion(pair[0], pair[1]); !errors.Is(err, region.ErrUnknownRegion) {
			t.Errorf("EnsureSameRegion(%q, %q) error = %v, want ErrUnknownRegion", pair[0], pair[1], err)
		}
	}

	// A real cross-region money operation must fail even with the same currency.
	cnBJ, err := reg.Get("cn-bj")
	if err != nil {
		t.Fatal(err)
	}
	gdMoney, err := cn.Money(cny)
	if err != nil {
		t.Fatal(err)
	}
	bjMoney, err := cnBJ.Money(money.MustParse("69.00", "CNY"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gdMoney.Add(bjMoney); !errors.Is(err, region.ErrRegionMismatch) {
		t.Errorf("cross-region Money.Add error = %v, want ErrRegionMismatch", err)
	}
}
