// Package region defines the region registry and its currency, timezone, and
// jurisdiction rules. Every wallet, node, schedule, lease, and contract belongs
// to exactly one region.
package region

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/ql/compute-lease/internal/money"
)

var (
	// ErrInvalidRegion is returned for a malformed region definition.
	ErrInvalidRegion = errors.New("invalid region")
	// ErrUnknownRegion is returned when a region ID is not registered.
	ErrUnknownRegion = errors.New("unknown region")
	// ErrRegionDisabled is returned when a region exists but is not enabled.
	ErrRegionDisabled = errors.New("region disabled")
	// ErrRegionMismatch is returned when two operations reference different regions.
	ErrRegionMismatch = errors.New("region mismatch")
)

var (
	regionIDPattern     = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)*$`)
	jurisdictionPattern = regexp.MustCompile(`^[A-Z]{2}$`)
)

// Region describes a deployment and billing region.
type Region struct {
	ID           string
	Currency     money.Currency
	Timezone     string
	Jurisdiction string
	Enabled      bool
}

// RegionMismatchError describes an attempt to combine values from two regions.
type RegionMismatchError struct {
	Expected string
	Got      string
}

func (e *RegionMismatchError) Error() string {
	return fmt.Sprintf("region mismatch: expected %s, got %s", e.Expected, e.Got)
}

func (e *RegionMismatchError) Unwrap() error { return ErrRegionMismatch }

// Validate checks the region's ID, currency, timezone, and jurisdiction rules.
func (r Region) Validate() error {
	if !regionIDPattern.MatchString(r.ID) {
		return fmt.Errorf("%w: bad id %q", ErrInvalidRegion, r.ID)
	}
	if _, err := money.ParseCurrency(string(r.Currency)); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRegion, err)
	}
	if !jurisdictionPattern.MatchString(r.Jurisdiction) {
		return fmt.Errorf("%w: bad jurisdiction %q", ErrInvalidRegion, r.Jurisdiction)
	}
	if r.Timezone == "" {
		return fmt.Errorf("%w: timezone is required", ErrInvalidRegion)
	}
	if _, err := time.LoadLocation(r.Timezone); err != nil {
		return fmt.Errorf("%w: bad timezone %q: %v", ErrInvalidRegion, r.Timezone, err)
	}
	idPrefix := strings.SplitN(r.ID, "-", 2)[0]
	switch r.Jurisdiction {
	case "CN":
		if r.Currency != "CNY" {
			return fmt.Errorf("%w: CN regions must use CNY, got %s", ErrInvalidRegion, r.Currency)
		}
		if idPrefix != "cn" {
			return fmt.Errorf("%w: CN region ID %q must start with cn", ErrInvalidRegion, r.ID)
		}
	case "US":
		if r.Currency != "USD" {
			return fmt.Errorf("%w: US regions must use USD, got %s", ErrInvalidRegion, r.Currency)
		}
		if idPrefix != "us" {
			return fmt.Errorf("%w: US region ID %q must start with us", ErrInvalidRegion, r.ID)
		}
	}
	return nil
}

// Location returns the region's local timezone, used for billing-day and
// billing-month boundaries.
func (r Region) Location() (*time.Location, error) {
	if r.Timezone == "" {
		return nil, fmt.Errorf("%w: timezone is required", ErrInvalidRegion)
	}
	loc, err := time.LoadLocation(r.Timezone)
	if err != nil {
		return nil, fmt.Errorf("%w: bad timezone %q: %v", ErrInvalidRegion, r.Timezone, err)
	}
	return loc, nil
}

// CheckAmount verifies that a monetary amount uses this region's currency.
func (r Region) CheckAmount(a money.Amount) error {
	return a.CheckCurrency(r.Currency)
}

// EnsureSameRegion rejects operations spanning two different regions, even
// when both regions share a currency. Both IDs must be registered regions.
func (r *Registry) EnsureSameRegion(expected, got string) error {
	if _, err := r.Get(expected); err != nil {
		return err
	}
	if _, err := r.Get(got); err != nil {
		return err
	}
	if expected != got {
		return &RegionMismatchError{Expected: expected, Got: got}
	}
	return nil
}

// EnsureSameRegion mirrors Registry.EnsureSameRegion against the default registry.
func EnsureSameRegion(expected, got string) error {
	return DefaultRegistry().EnsureSameRegion(expected, got)
}

// Money is a money.Amount bound to a region. Arithmetic requires identical
// region IDs, so same-currency amounts from different regions cannot mix.
type Money struct {
	region Region
	amount money.Amount
}

// Money binds an amount to this region after checking its currency.
func (r Region) Money(a money.Amount) (Money, error) {
	if err := r.Validate(); err != nil {
		return Money{}, err
	}
	if err := r.CheckAmount(a); err != nil {
		return Money{}, err
	}
	return Money{region: r, amount: a}, nil
}

// Amount returns the underlying monetary amount.
func (m Money) Amount() money.Amount { return m.amount }

// Region returns the bound region.
func (m Money) Region() Region { return m.region }

// RegionID returns the bound region ID.
func (m Money) RegionID() string { return m.region.ID }

// Currency returns the bound amount's currency.
func (m Money) Currency() money.Currency { return m.amount.Currency() }

func (m Money) requireSameRegion(other Money) error {
	if m.region.ID == "" || other.region.ID == "" {
		return fmt.Errorf("%w: unbound region money", ErrInvalidRegion)
	}
	if m.region.ID != other.region.ID {
		return &RegionMismatchError{Expected: m.region.ID, Got: other.region.ID}
	}
	return m.region.CheckAmount(other.amount)
}

// Add adds two region-bound amounts from the same region.
func (m Money) Add(other Money) (Money, error) {
	if err := m.requireSameRegion(other); err != nil {
		return Money{}, err
	}
	sum, err := m.amount.Add(other.amount)
	if err != nil {
		return Money{}, err
	}
	return Money{region: m.region, amount: sum}, nil
}

// Sub subtracts other from m, requiring the same region.
func (m Money) Sub(other Money) (Money, error) {
	if err := m.requireSameRegion(other); err != nil {
		return Money{}, err
	}
	diff, err := m.amount.Sub(other.amount)
	if err != nil {
		return Money{}, err
	}
	return Money{region: m.region, amount: diff}, nil
}

// Cmp compares two region-bound amounts from the same region.
func (m Money) Cmp(other Money) (int, error) {
	if err := m.requireSameRegion(other); err != nil {
		return 0, err
	}
	return m.amount.Cmp(other.amount)
}

// Registry is an immutable lookup table of regions.
type Registry struct {
	byID map[string]Region
}

// DefaultRegions returns the built-in region definitions. They start disabled
// because launch regions are an open product decision.
func DefaultRegions() []Region {
	return []Region{
		{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
		{ID: "cn-bj", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN"},
		{ID: "us-east", Currency: "USD", Timezone: "America/New_York", Jurisdiction: "US"},
		{ID: "us-west", Currency: "USD", Timezone: "America/Los_Angeles", Jurisdiction: "US"},
		{ID: "sg", Currency: "SGD", Timezone: "Asia/Singapore", Jurisdiction: "SG"},
	}
}

// NewRegistry validates regions and builds a lookup table.
func NewRegistry(regions ...Region) (*Registry, error) {
	byID := make(map[string]Region, len(regions))
	for _, r := range regions {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		if _, exists := byID[r.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate region %q", ErrInvalidRegion, r.ID)
		}
		byID[r.ID] = r
	}
	return &Registry{byID: byID}, nil
}

// DefaultRegistry returns a registry containing the built-in regions.
func DefaultRegistry() *Registry {
	reg, err := NewRegistry(DefaultRegions()...)
	if err != nil {
		panic(fmt.Sprintf("invalid default regions: %v", err))
	}
	return reg
}

// Get returns a registered region by ID.
func (r *Registry) Get(id string) (Region, error) {
	if r == nil {
		return Region{}, fmt.Errorf("%w: %q", ErrUnknownRegion, id)
	}
	reg, ok := r.byID[id]
	if !ok {
		return Region{}, fmt.Errorf("%w: %q", ErrUnknownRegion, id)
	}
	return reg, nil
}

// RequireEnabled returns a region only if it exists and is enabled.
func (r *Registry) RequireEnabled(id string) (Region, error) {
	reg, err := r.Get(id)
	if err != nil {
		return Region{}, err
	}
	if !reg.Enabled {
		return Region{}, fmt.Errorf("%w: %q", ErrRegionDisabled, id)
	}
	return reg, nil
}

// CurrencyFor returns the currency of a registered region.
func (r *Registry) CurrencyFor(id string) (money.Currency, error) {
	reg, err := r.Get(id)
	if err != nil {
		return "", err
	}
	return reg.Currency, nil
}

// All returns all regions sorted by ID.
func (r *Registry) All() []Region {
	if r == nil {
		return nil
	}
	out := make([]Region, 0, len(r.byID))
	for _, reg := range r.byID {
		out = append(out, reg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Enabled returns enabled regions sorted by ID.
func (r *Registry) Enabled() []Region {
	var out []Region
	for _, reg := range r.All() {
		if reg.Enabled {
			out = append(out, reg)
		}
	}
	return out
}
