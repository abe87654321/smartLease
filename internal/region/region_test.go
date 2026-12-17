package region

import (
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

func TestDefaultRegionsAndCurrencies(t *testing.T) {
	regions := DefaultRegions()
	byID := make(map[string]Region, len(regions))
	for _, r := range regions {
		byID[r.ID] = r
	}

	tests := []struct {
		id       string
		currency money.Currency
		tz       string
		country  string
	}{
		{id: "cn-gd", currency: "CNY", tz: "Asia/Shanghai", country: "CN"},
		{id: "cn-bj", currency: "CNY", tz: "Asia/Shanghai", country: "CN"},
		{id: "us-east", currency: "USD", tz: "America/New_York", country: "US"},
		{id: "us-west", currency: "USD", tz: "America/Los_Angeles", country: "US"},
		{id: "sg", currency: "SGD", tz: "Asia/Singapore", country: "SG"},
	}
	for _, tc := range tests {
		r, ok := byID[tc.id]
		if !ok {
			t.Fatalf("default region %q missing", tc.id)
		}
		if r.Currency != tc.currency {
			t.Errorf("%s currency = %s, want %s", tc.id, r.Currency, tc.currency)
		}
		if r.Timezone != tc.tz {
			t.Errorf("%s timezone = %s, want %s", tc.id, r.Timezone, tc.tz)
		}
		if r.Jurisdiction != tc.country {
			t.Errorf("%s jurisdiction = %s, want %s", tc.id, r.Jurisdiction, tc.country)
		}
		if r.Enabled {
			t.Errorf("%s must default to disabled (launch regions are an open decision)", tc.id)
		}
		if err := r.Validate(); err != nil {
			t.Errorf("%s Validate() = %v", tc.id, err)
		}
		if _, err := r.Location(); err != nil {
			t.Errorf("%s Location() = %v", tc.id, err)
		}
	}
}

func TestRegistryLookup(t *testing.T) {
	reg := DefaultRegistry()
	r, err := reg.Get("cn-gd")
	if err != nil {
		t.Fatalf("Get(cn-gd): %v", err)
	}
	if r.Currency != "CNY" {
		t.Fatalf("cn-gd currency = %s, want CNY", r.Currency)
	}
	if got, err := reg.CurrencyFor("us-east"); err != nil || got != "USD" {
		t.Fatalf("CurrencyFor(us-east) = %q, %v; want USD", got, err)
	}
	if _, err := reg.Get("xx-nowhere"); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("Get(unknown) error = %v, want ErrUnknownRegion", err)
	}
	if _, err := reg.CurrencyFor("xx-nowhere"); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("CurrencyFor(unknown) error = %v, want ErrUnknownRegion", err)
	}
	if all := reg.All(); len(all) != len(DefaultRegions()) {
		t.Fatalf("All() returned %d regions", len(all))
	} else {
		for i := 1; i < len(all); i++ {
			if all[i-1].ID >= all[i].ID {
				t.Fatalf("All() not sorted by ID: %q >= %q", all[i-1].ID, all[i].ID)
			}
		}
	}
	if enabled := reg.Enabled(); len(enabled) != 0 {
		t.Fatalf("Enabled() = %d regions, want 0 by default", len(enabled))
	}
}

func TestRegionValidation(t *testing.T) {
	tests := []struct {
		name    string
		region  Region
		wantErr error
	}{
		{
			name:   "valid CN",
			region: Region{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
		},
		{
			name:   "valid US",
			region: Region{ID: "us-west", Currency: "USD", Timezone: "America/Los_Angeles", Jurisdiction: "US"},
		},
		{
			name:   "valid other local currency",
			region: Region{ID: "sg", Currency: "SGD", Timezone: "Asia/Singapore", Jurisdiction: "SG"},
		},
		{
			name:    "empty id",
			region:  Region{Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "uppercase id",
			region:  Region{ID: "CN-GD", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "bad timezone",
			region:  Region{ID: "cn-gd", Currency: "CNY", Timezone: "Mars/Olympus", Jurisdiction: "CN"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "empty timezone",
			region:  Region{ID: "cn-gd", Currency: "CNY", Jurisdiction: "CN"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "bad currency",
			region:  Region{ID: "cn-gd", Currency: "cny", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "CN must use CNY",
			region:  Region{ID: "cn-gd", Currency: "USD", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "US must use USD",
			region:  Region{ID: "us-east", Currency: "CNY", Timezone: "America/New_York", Jurisdiction: "US"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "bad jurisdiction",
			region:  Region{ID: "sg", Currency: "SGD", Timezone: "Asia/Singapore", Jurisdiction: "sg"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "unknown currency",
			region:  Region{ID: "sg", Currency: "ZZZ", Timezone: "Asia/Singapore", Jurisdiction: "SG"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "CN prefix with US jurisdiction",
			region:  Region{ID: "cn-gd", Currency: "USD", Timezone: "America/New_York", Jurisdiction: "US"},
			wantErr: ErrInvalidRegion,
		},
		{
			name:    "US jurisdiction with cn id prefix",
			region:  Region{ID: "cn-xx", Currency: "USD", Timezone: "America/New_York", Jurisdiction: "US"},
			wantErr: ErrInvalidRegion,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.region.Validate()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Validate() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
		})
	}
}

func TestNewRegistryRejectsInvalidAndDuplicateRegions(t *testing.T) {
	if _, err := NewRegistry(Region{ID: "cn-gd", Currency: "USD", Timezone: "Asia/Shanghai", Jurisdiction: "CN"}); !errors.Is(err, ErrInvalidRegion) {
		t.Fatalf("NewRegistry(invalid) error = %v, want ErrInvalidRegion", err)
	}
	if _, err := NewRegistry(Region{ID: "sg", Currency: "ZZZ", Timezone: "Asia/Singapore", Jurisdiction: "SG"}); !errors.Is(err, ErrInvalidRegion) {
		t.Fatalf("NewRegistry(ZZZ) error = %v, want ErrInvalidRegion", err)
	}
	valid := Region{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"}
	if _, err := NewRegistry(valid, valid); !errors.Is(err, ErrInvalidRegion) {
		t.Fatalf("NewRegistry(duplicate) error = %v, want ErrInvalidRegion", err)
	}
}

func TestEnabledFilterAndRequireEnabled(t *testing.T) {
	disabled, err := NewRegistry(Region{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disabled.RequireEnabled("cn-gd"); !errors.Is(err, ErrRegionDisabled) {
		t.Fatalf("RequireEnabled(disabled) error = %v, want ErrRegionDisabled", err)
	}
	if _, err := disabled.RequireEnabled("nope"); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("RequireEnabled(unknown) error = %v, want ErrUnknownRegion", err)
	}

	enabled, err := NewRegistry(Region{ID: "sg", Currency: "SGD", Timezone: "Asia/Singapore", Jurisdiction: "SG", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := enabled.RequireEnabled("sg")
	if err != nil {
		t.Fatalf("RequireEnabled(enabled): %v", err)
	}
	if r.ID != "sg" {
		t.Fatalf("RequireEnabled returned %q", r.ID)
	}
	if got := enabled.Enabled(); len(got) != 1 || got[0].ID != "sg" {
		t.Fatalf("Enabled() = %+v, want only sg", got)
	}
}

func TestCheckAmountRejectsForeignCurrency(t *testing.T) {
	reg := DefaultRegistry()
	cn, err := reg.Get("cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	if err := cn.CheckAmount(money.MustParse("69.00", "CNY")); err != nil {
		t.Fatalf("CheckAmount(CNY) = %v, want nil", err)
	}
	err = cn.CheckAmount(money.MustParse("69.00", "USD"))
	if !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Fatalf("CheckAmount(USD) error = %v, want ErrCurrencyMismatch", err)
	}
}

func TestEnsureSameRegion(t *testing.T) {
	reg := DefaultRegistry()
	if err := reg.EnsureSameRegion("cn-gd", "cn-gd"); err != nil {
		t.Fatalf("EnsureSameRegion same = %v, want nil", err)
	}
	if err := EnsureSameRegion("cn-gd", "cn-gd"); err != nil {
		t.Fatalf("package EnsureSameRegion same = %v, want nil", err)
	}
	err := reg.EnsureSameRegion("cn-gd", "cn-bj")
	if !errors.Is(err, ErrRegionMismatch) {
		t.Fatalf("EnsureSameRegion(cn-gd, cn-bj) error = %v, want ErrRegionMismatch", err)
	}
	var mismatch *RegionMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("error is not RegionMismatchError: %v", err)
	}
	if mismatch.Expected != "cn-gd" || mismatch.Got != "cn-bj" {
		t.Fatalf("mismatch = %+v", mismatch)
	}
	// Different regions with the same currency must still be rejected.
	if err := reg.EnsureSameRegion("cn-gd", "cn-bj"); !errors.Is(err, ErrRegionMismatch) {
		t.Fatalf("same-currency cross-region error = %v, want ErrRegionMismatch", err)
	}
	// Empty and unregistered IDs must never pass.
	for _, tc := range [][2]string{
		{"", ""},
		{"bogus", "bogus"},
		{"cn-gd", ""},
		{"", "cn-gd"},
		{"cn-gd", "bogus"},
	} {
		if err := reg.EnsureSameRegion(tc[0], tc[1]); !errors.Is(err, ErrUnknownRegion) {
			t.Errorf("EnsureSameRegion(%q, %q) error = %v, want ErrUnknownRegion", tc[0], tc[1], err)
		}
	}
}

func TestRegionMoneyRejectsCrossRegionEvenWithSameCurrency(t *testing.T) {
	reg := DefaultRegistry()
	cnGD, err := reg.Get("cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	cnBJ, err := reg.Get("cn-bj")
	if err != nil {
		t.Fatal(err)
	}
	a, err := cnGD.Money(money.MustParse("10.00", "CNY"))
	if err != nil {
		t.Fatalf("cn-gd.Money: %v", err)
	}
	b, err := cnBJ.Money(money.MustParse("10.00", "CNY"))
	if err != nil {
		t.Fatalf("cn-bj.Money: %v", err)
	}
	if _, err := a.Add(b); !errors.Is(err, ErrRegionMismatch) {
		t.Fatalf("cross-region Money.Add error = %v, want ErrRegionMismatch", err)
	}
	if _, err := a.Sub(b); !errors.Is(err, ErrRegionMismatch) {
		t.Fatalf("cross-region Money.Sub error = %v, want ErrRegionMismatch", err)
	}
	if _, err := a.Cmp(b); !errors.Is(err, ErrRegionMismatch) {
		t.Fatalf("cross-region Money.Cmp error = %v, want ErrRegionMismatch", err)
	}
	if _, err := cnGD.Money(money.MustParse("10.00", "USD")); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Fatalf("cn-gd.Money(USD) error = %v, want ErrCurrencyMismatch", err)
	}

	same, err := cnGD.Money(money.MustParse("5.50", "CNY"))
	if err != nil {
		t.Fatal(err)
	}
	sum, err := a.Add(same)
	if err != nil {
		t.Fatalf("same-region Money.Add: %v", err)
	}
	if sum.RegionID() != "cn-gd" || sum.Currency() != "CNY" || !sum.Amount().Decimal().Equal(money.MustParse("15.50", "CNY").Decimal()) {
		t.Fatalf("same-region sum = %s %s %s", sum.RegionID(), sum.Amount(), sum.Currency())
	}

	var zero Money
	if _, err := zero.Add(a); !errors.Is(err, ErrInvalidRegion) {
		t.Fatalf("zero Money.Add error = %v, want ErrInvalidRegion", err)
	}
}

func TestNilRegistry(t *testing.T) {
	var reg *Registry
	if _, err := reg.Get("cn-gd"); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("nil Get error = %v, want ErrUnknownRegion", err)
	}
	if reg.All() != nil {
		t.Fatal("nil Registry.All() should be nil")
	}
	if reg.Enabled() != nil {
		t.Fatal("nil Registry.Enabled() should be nil")
	}
	if err := reg.EnsureSameRegion("cn-gd", "cn-gd"); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("nil EnsureSameRegion error = %v, want ErrUnknownRegion", err)
	}
}

func TestLocationUsesRegionTimezone(t *testing.T) {
	r := Region{ID: "us-east", Currency: "USD", Timezone: "America/New_York", Jurisdiction: "US"}
	loc, err := r.Location()
	if err != nil {
		t.Fatal(err)
	}
	winter := time.Date(2026, 1, 15, 12, 0, 0, 0, loc)
	_, offset := winter.Zone()
	if offset != -5*60*60 {
		t.Fatalf("January UTC offset = %d, want -18000", offset)
	}
	summer := time.Date(2026, 7, 15, 12, 0, 0, 0, loc)
	_, offset = summer.Zone()
	if offset != -4*60*60 {
		t.Fatalf("July UTC offset = %d, want -14400", offset)
	}
}
