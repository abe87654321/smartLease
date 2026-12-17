// Package policy defines the server-side authorization policy object that a
// user approves when binding an agent. Money amounts are stored as exact
// decimal strings (never floats), in the wallet's currency.
package policy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/money"
)

const (
	RenewalOff  = "off"
	RenewalAsk  = "ask"
	RenewalAuto = "auto"
)

// AllowedScopes is the ordered allow-list of agent token scopes.
var AllowedScopes = []string{"read", "lease"}

// Caps mirrors the caps object of DESIGN.md §5.1 using decimal strings.
type Caps struct {
	SpendPerLeaseMax       string `json:"spend_per_lease_max"`
	SpendPerMonthMax       string `json:"spend_per_month_max"`
	UsagePerLeasePerDayMax string `json:"usage_per_lease_per_day_max"`
	MaxConcurrentLeases    int    `json:"max_concurrent_leases"`
}

// Renewal is the renewal portion of the policy object.
type Renewal struct {
	Mode                           string `json:"mode"`
	RenewPeriodDays                int    `json:"renew_period_days"`
	MaxCostPerRenewal              string `json:"max_cost_per_renewal"`
	IfLastPeriodActualCostPerDayLe string `json:"if_last_period_actual_cost_per_day_le,omitempty"`
	IfSLARolling7dGe               string `json:"if_sla_rolling_7d_ge,omitempty"`
	StopAfter                      string `json:"stop_after,omitempty"`
}

// Topup is the optional top-up authorization portion of the policy object.
type Topup struct {
	Enabled        bool   `json:"enabled"`
	IfBalanceBelow string `json:"if_balance_below"`
	MaxTopup       string `json:"max_topup"`
}

// Notify is the optional notification configuration of the policy object.
type Notify struct {
	ChannelRef string   `json:"channel_ref"`
	Events     []string `json:"events"`
}

// Policy is the v1 policy body persisted in the policies table.
type Policy struct {
	Agent           string   `json:"agent"`
	Version         int      `json:"version"`
	Currency        string   `json:"currency"`
	Caps            Caps     `json:"caps"`
	Renewal         Renewal  `json:"renewal"`
	Topup           *Topup   `json:"topup,omitempty"`
	ConfirmRequired []string `json:"confirm_required,omitempty"`
	Notify          *Notify  `json:"notify,omitempty"`
}

var allowedConfirmRequired = map[string]struct{}{
	"create_lease_over_cap": {},
	"renew_over_cap":        {},
	"recharge":              {},
	"policy_change":         {},
	"cap_raise":             {},
}

// ErrInvalidPolicy is wrapped by policy validation errors.
var ErrInvalidPolicy = errors.New("invalid policy")

func checkAmount(name, value, currency string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalidPolicy, name)
	}
	amount, err := money.Parse(value, currency)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidPolicy, name, err)
	}
	if amount.IsNegative() {
		return fmt.Errorf("%w: %s must not be negative", ErrInvalidPolicy, name)
	}
	return nil
}

// Validate checks the policy's structural and money invariants.
func (p Policy) Validate() error {
	if strings.TrimSpace(p.Agent) == "" {
		return fmt.Errorf("%w: agent is required", ErrInvalidPolicy)
	}
	if p.Version < 1 {
		return fmt.Errorf("%w: version must be >= 1", ErrInvalidPolicy)
	}
	if _, err := money.ParseCurrency(p.Currency); err != nil {
		return fmt.Errorf("%w: currency: %v", ErrInvalidPolicy, err)
	}
	if err := checkAmount("spend_per_lease_max", p.Caps.SpendPerLeaseMax, p.Currency); err != nil {
		return err
	}
	if err := checkAmount("spend_per_month_max", p.Caps.SpendPerMonthMax, p.Currency); err != nil {
		return err
	}
	if err := checkAmount("usage_per_lease_per_day_max", p.Caps.UsagePerLeasePerDayMax, p.Currency); err != nil {
		return err
	}
	if p.Caps.MaxConcurrentLeases < 0 {
		return fmt.Errorf("%w: max_concurrent_leases must not be negative", ErrInvalidPolicy)
	}
	switch p.Renewal.Mode {
	case RenewalOff, RenewalAsk, RenewalAuto:
	default:
		return fmt.Errorf("%w: renewal mode must be off, ask or auto", ErrInvalidPolicy)
	}
	if p.Renewal.RenewPeriodDays < 1 {
		return fmt.Errorf("%w: renew_period_days must be >= 1", ErrInvalidPolicy)
	}
	if err := checkAmount("max_cost_per_renewal", p.Renewal.MaxCostPerRenewal, p.Currency); err != nil {
		return err
	}
	if strings.TrimSpace(p.Renewal.IfLastPeriodActualCostPerDayLe) != "" {
		if err := checkAmount("if_last_period_actual_cost_per_day_le", p.Renewal.IfLastPeriodActualCostPerDayLe, p.Currency); err != nil {
			return err
		}
	}
	if strings.TrimSpace(p.Renewal.IfSLARolling7dGe) != "" {
		ratio, err := decimal.NewFromString(p.Renewal.IfSLARolling7dGe)
		if err != nil || ratio.IsNegative() || ratio.GreaterThan(decimal.NewFromInt(1)) {
			return fmt.Errorf("%w: if_sla_rolling_7d_ge must be a decimal between 0 and 1", ErrInvalidPolicy)
		}
	}
	if strings.TrimSpace(p.Renewal.StopAfter) != "" {
		if _, err := time.Parse("2006-01-02", p.Renewal.StopAfter); err != nil {
			return fmt.Errorf("%w: stop_after must be YYYY-MM-DD", ErrInvalidPolicy)
		}
	}
	if p.Topup != nil {
		if err := checkAmount("topup.if_balance_below", p.Topup.IfBalanceBelow, p.Currency); err != nil {
			return err
		}
		if err := checkAmount("topup.max_topup", p.Topup.MaxTopup, p.Currency); err != nil {
			return err
		}
	}
	for _, item := range p.ConfirmRequired {
		if _, ok := allowedConfirmRequired[item]; !ok {
			return fmt.Errorf("%w: unknown confirm_required item %q", ErrInvalidPolicy, item)
		}
	}
	if p.Notify != nil {
		if strings.TrimSpace(p.Notify.ChannelRef) == "" || len(p.Notify.ChannelRef) > 256 {
			return fmt.Errorf("%w: notify.channel_ref is required (max 256 chars)", ErrInvalidPolicy)
		}
		if len(p.Notify.Events) == 0 {
			return fmt.Errorf("%w: notify.events must not be empty", ErrInvalidPolicy)
		}
		for _, ev := range p.Notify.Events {
			if strings.TrimSpace(ev) == "" || len(ev) > 64 {
				return fmt.Errorf("%w: notify.events entries must be 1..64 chars", ErrInvalidPolicy)
			}
		}
	}
	return nil
}

// CanonicalBody returns the RFC 8785 canonical JSON body and its SHA-256 hash.
func CanonicalBody(p Policy) ([]byte, [32]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, [32]byte{}, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("%w: marshal: %v", ErrInvalidPolicy, err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("%w: canonicalize: %v", ErrInvalidPolicy, err)
	}
	return canonical, sha256.Sum256(canonical), nil
}

// Parse decodes and validates a stored policy body.
func Parse(data []byte) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("%w: decode: %v", ErrInvalidPolicy, err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// NormalizeScopes validates scopes against the allow-list and returns a
// deduplicated slice in canonical order.
func NormalizeScopes(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("%w: at least one scope is required", ErrInvalidPolicy)
	}
	seen := make(map[string]bool, len(input))
	for _, s := range input {
		allowed := false
		for _, a := range AllowedScopes {
			if s == a {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: unknown scope %q", ErrInvalidPolicy, s)
		}
		seen[s] = true
	}
	out := make([]string, 0, len(seen))
	for _, a := range AllowedScopes {
		if seen[a] {
			out = append(out, a)
		}
	}
	return out, nil
}
