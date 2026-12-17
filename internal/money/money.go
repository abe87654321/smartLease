// Package money provides exact, currency-typed monetary amounts.
// Amounts are always decimal strings paired with an ISO 4217 currency and
// are never represented with binary floating point.
package money

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/shopspring/decimal"
)

var (
	// ErrInvalidAmount is returned when a decimal string cannot be parsed or
	// falls outside the supported numeric(20,6) range.
	ErrInvalidAmount = errors.New("invalid amount")
	// ErrInvalidCurrency is returned when a currency code is not an active
	// ISO 4217 alphabetic code.
	ErrInvalidCurrency = errors.New("invalid currency")
	// ErrCurrencyMismatch is returned when an operation mixes currencies.
	ErrCurrencyMismatch = errors.New("currency mismatch")
)

var (
	currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
	amountPattern   = regexp.MustCompile(`^-?[0-9]+(?:\.[0-9]+)?$`)
)

// iso4217 is the allow-list of active ISO 4217 alphabetic currency codes.
var iso4217 = map[string]struct{}{
	"AED": {}, "AFN": {}, "ALL": {}, "AMD": {}, "ANG": {}, "AOA": {}, "ARS": {},
	"AUD": {}, "AWG": {}, "AZN": {}, "BAM": {}, "BBD": {}, "BDT": {}, "BGN": {},
	"BHD": {}, "BIF": {}, "BMD": {}, "BND": {}, "BOB": {}, "BOV": {}, "BRL": {},
	"BSD": {}, "BTN": {}, "BWP": {}, "BYN": {}, "BZD": {}, "CAD": {}, "CDF": {},
	"CHE": {}, "CHF": {}, "CHW": {}, "CLF": {}, "CLP": {}, "CNY": {}, "COP": {},
	"COU": {}, "CRC": {}, "CUC": {}, "CUP": {}, "CVE": {}, "CZK": {}, "DJF": {},
	"DKK": {}, "DOP": {}, "DZD": {}, "EGP": {}, "ERN": {}, "ETB": {}, "EUR": {},
	"FJD": {}, "FKP": {}, "GBP": {}, "GEL": {}, "GHS": {}, "GIP": {}, "GMD": {},
	"GNF": {}, "GTQ": {}, "GYD": {}, "HKD": {}, "HNL": {}, "HTG": {}, "HUF": {},
	"IDR": {}, "ILS": {}, "INR": {}, "IQD": {}, "IRR": {}, "ISK": {}, "JMD": {},
	"JOD": {}, "JPY": {}, "KES": {}, "KGS": {}, "KHR": {}, "KMF": {}, "KPW": {},
	"KRW": {}, "KWD": {}, "KYD": {}, "KZT": {}, "LAK": {}, "LBP": {}, "LKR": {},
	"LRD": {}, "LSL": {}, "LYD": {}, "MAD": {}, "MDL": {}, "MGA": {}, "MKD": {},
	"MMK": {}, "MNT": {}, "MOP": {}, "MRU": {}, "MUR": {}, "MVR": {}, "MWK": {},
	"MXN": {}, "MXV": {}, "MYR": {}, "MZN": {}, "NAD": {}, "NGN": {}, "NIO": {},
	"NOK": {}, "NPR": {}, "NZD": {}, "OMR": {}, "PAB": {}, "PEN": {}, "PGK": {},
	"PHP": {}, "PKR": {}, "PLN": {}, "PYG": {}, "QAR": {}, "RON": {}, "RSD": {},
	"RUB": {}, "RWF": {}, "SAR": {}, "SBD": {}, "SCR": {}, "SDG": {}, "SEK": {},
	"SGD": {}, "SHP": {}, "SLE": {}, "SLL": {}, "SOS": {}, "SRD": {}, "SSP": {},
	"STN": {}, "SVC": {}, "SYP": {}, "SZL": {}, "THB": {}, "TJS": {}, "TMT": {},
	"TND": {}, "TOP": {}, "TRY": {}, "TTD": {}, "TWD": {}, "TZS": {}, "UAH": {},
	"UGX": {}, "USD": {}, "USN": {}, "UYI": {}, "UYU": {}, "UYW": {}, "UZS": {},
	"VED": {}, "VES": {}, "VND": {}, "VUV": {}, "WST": {}, "XAF": {}, "XCD": {},
	"XCG": {}, "XOF": {}, "XPF": {}, "YER": {}, "ZAR": {}, "ZMW": {}, "ZWG": {},
	"ZWL": {},
}

// currencyDecimals overrides the default of two minor-unit decimal places for
// currencies with 0, 3, or 4 decimal places.
var currencyDecimals = map[string]int32{
	"BIF": 0, "CLP": 0, "DJF": 0, "GNF": 0, "ISK": 0, "JPY": 0, "KMF": 0,
	"KRW": 0, "PYG": 0, "RWF": 0, "UGX": 0, "UYI": 0, "VND": 0, "VUV": 0,
	"XAF": 0, "XOF": 0, "XPF": 0,
	"BHD": 3, "IQD": 3, "JOD": 3, "KWD": 3, "LYD": 3, "OMR": 3, "TND": 3,
	"CLF": 4, "UYW": 4,
}

// Currency is an ISO 4217 alphabetic currency code, e.g. "CNY" or "USD".
type Currency string

// ParseCurrency validates and returns an active ISO 4217 alphabetic code.
func ParseCurrency(s string) (Currency, error) {
	if !currencyPattern.MatchString(s) {
		return "", fmt.Errorf("%w: %q", ErrInvalidCurrency, s)
	}
	if _, ok := iso4217[s]; !ok {
		return "", fmt.Errorf("%w: unknown ISO 4217 code %q", ErrInvalidCurrency, s)
	}
	return Currency(s), nil
}

// Valid reports whether c is a well-formed, active ISO 4217 code.
func (c Currency) Valid() bool {
	_, err := ParseCurrency(string(c))
	return err == nil
}

// Decimals returns the number of minor-unit decimal places for the currency.
func (c Currency) Decimals() (int32, error) {
	if _, err := ParseCurrency(string(c)); err != nil {
		return 0, err
	}
	if places, ok := currencyDecimals[string(c)]; ok {
		return places, nil
	}
	return 2, nil
}

func (c Currency) String() string { return string(c) }

// CurrencyMismatchError describes an operation attempted across currencies.
type CurrencyMismatchError struct {
	Expected Currency
	Got      Currency
}

func (e *CurrencyMismatchError) Error() string {
	return fmt.Sprintf("currency mismatch: expected %s, got %s", e.Expected, e.Got)
}

func (e *CurrencyMismatchError) Unwrap() error { return ErrCurrencyMismatch }

// Amount is an exact decimal value in a single currency.
type Amount struct {
	value    decimal.Decimal
	currency Currency
}

// Parse parses a decimal string and validates its currency. Amounts are
// bounded to the numeric(20,6) storage precision: at most 14 integer digits
// and 6 fractional digits.
func Parse(amount, currency string) (Amount, error) {
	cur, err := ParseCurrency(currency)
	if err != nil {
		return Amount{}, err
	}
	if !amountPattern.MatchString(amount) {
		return Amount{}, fmt.Errorf("%w: %q", ErrInvalidAmount, amount)
	}
	unsigned := strings.TrimPrefix(amount, "-")
	intPart, fracPart, _ := strings.Cut(unsigned, ".")
	if len(strings.TrimLeft(intPart, "0")) > 14 || len(fracPart) > 6 {
		return Amount{}, fmt.Errorf("%w: %q exceeds numeric(20,6)", ErrInvalidAmount, amount)
	}
	value, err := decimal.NewFromString(amount)
	if err != nil {
		return Amount{}, fmt.Errorf("%w: %q", ErrInvalidAmount, amount)
	}
	return Amount{value: value, currency: cur}, nil
}

// MustParse is Parse for constants and tests; it panics on invalid input.
func MustParse(amount, currency string) Amount {
	a, err := Parse(amount, currency)
	if err != nil {
		panic(err)
	}
	return a
}

// FromDecimal wraps an existing decimal value with a validated currency.
func FromDecimal(value decimal.Decimal, currency Currency) (Amount, error) {
	cur, err := ParseCurrency(string(currency))
	if err != nil {
		return Amount{}, err
	}
	return Amount{value: value, currency: cur}, nil
}

// Zero returns a zero amount in the given currency.
func Zero(currency Currency) (Amount, error) {
	return FromDecimal(decimal.Zero, currency)
}

// Valid reports whether the amount carries a valid ISO 4217 currency.
func (a Amount) Valid() bool {
	return a.currency.Valid()
}

func (a Amount) validate() error {
	if _, err := ParseCurrency(string(a.currency)); err != nil {
		return fmt.Errorf("%w: amount currency %q", ErrInvalidCurrency, string(a.currency))
	}
	return nil
}

// Currency returns the amount's currency.
func (a Amount) Currency() Currency { return a.currency }

// Decimal returns the underlying exact decimal value.
func (a Amount) Decimal() decimal.Decimal { return a.value }

// canonicalString renders the value deterministically: at least the
// currency's minor-unit scale, with no trailing fractional zeros beyond it,
// and preserving any additional precision that is present.
func (a Amount) canonicalString() (string, error) {
	if err := a.validate(); err != nil {
		return "", err
	}
	places, err := a.currency.Decimals()
	if err != nil {
		return "", err
	}
	trimmed := a.value.String()
	fractional := 0
	if idx := strings.IndexByte(trimmed, '.'); idx >= 0 {
		fractional = len(trimmed) - idx - 1
	}
	if int32(fractional) <= places {
		return a.value.StringFixed(places), nil
	}
	return trimmed, nil
}

// ValueString returns the canonical decimal value as a string, without a
// currency. Equal values always produce the same string regardless of input
// trailing zeros.
func (a Amount) ValueString() string {
	s, err := a.canonicalString()
	if err != nil {
		return ""
	}
	return s
}

// String returns a human-readable value and currency.
func (a Amount) String() string {
	s, err := a.canonicalString()
	if err != nil {
		return string(a.currency)
	}
	return strings.TrimSpace(s + " " + string(a.currency))
}

// IsZero reports whether the value equals zero.
func (a Amount) IsZero() bool { return a.value.IsZero() }

// IsPositive reports whether the value is greater than zero.
func (a Amount) IsPositive() bool { return a.value.IsPositive() }

// IsNegative reports whether the value is less than zero.
func (a Amount) IsNegative() bool { return a.value.IsNegative() }

// Neg returns the additive inverse in the same currency.
func (a Amount) Neg() (Amount, error) {
	if err := a.validate(); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Neg(), currency: a.currency}, nil
}

// Abs returns the absolute value in the same currency.
func (a Amount) Abs() (Amount, error) {
	if err := a.validate(); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Abs(), currency: a.currency}, nil
}

// CheckCurrency verifies that the amount is in the expected currency.
func (a Amount) CheckCurrency(expected Currency) error {
	if err := a.validate(); err != nil {
		return err
	}
	if _, err := ParseCurrency(string(expected)); err != nil {
		return err
	}
	if a.currency != expected {
		return &CurrencyMismatchError{Expected: expected, Got: a.currency}
	}
	return nil
}

func (a Amount) requireSameCurrency(other Amount) error {
	if err := a.validate(); err != nil {
		return err
	}
	if err := other.validate(); err != nil {
		return err
	}
	if a.currency != other.currency {
		return &CurrencyMismatchError{Expected: a.currency, Got: other.currency}
	}
	return nil
}

// Add adds two amounts in the same currency.
func (a Amount) Add(other Amount) (Amount, error) {
	if err := a.requireSameCurrency(other); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Add(other.value), currency: a.currency}, nil
}

// Sub subtracts other from a, requiring the same currency.
func (a Amount) Sub(other Amount) (Amount, error) {
	if err := a.requireSameCurrency(other); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Sub(other.value), currency: a.currency}, nil
}

// Cmp compares two amounts in the same currency and returns -1, 0, or 1.
func (a Amount) Cmp(other Amount) (int, error) {
	if err := a.requireSameCurrency(other); err != nil {
		return 0, err
	}
	return a.value.Cmp(other.value), nil
}

// MulDecimal scales an amount by an exact decimal factor.
func (a Amount) MulDecimal(factor decimal.Decimal) (Amount, error) {
	if err := a.validate(); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Mul(factor), currency: a.currency}, nil
}

// MulInt scales an amount by an integer.
func (a Amount) MulInt(n int64) (Amount, error) {
	if err := a.validate(); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Mul(decimal.NewFromInt(n)), currency: a.currency}, nil
}

// Round rounds the amount to the given number of decimal places using
// half-away-from-zero, matching shopspring/decimal's Round.
func (a Amount) Round(places int32) (Amount, error) {
	if err := a.validate(); err != nil {
		return Amount{}, err
	}
	return Amount{value: a.value.Round(places), currency: a.currency}, nil
}

type amountJSON struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

// MarshalJSON encodes the amount as {"amount":"<decimal>","currency":"<code>"}.
func (a Amount) MarshalJSON() ([]byte, error) {
	value, err := a.canonicalString()
	if err != nil {
		return nil, err
	}
	return json.Marshal(amountJSON{Amount: value, Currency: string(a.currency)})
}

// UnmarshalJSON decodes the typed amount object, rejecting numeric amounts,
// unknown fields, and malformed currencies.
func (a *Amount) UnmarshalJSON(data []byte) error {
	var wire amountJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAmount, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: trailing data", ErrInvalidAmount)
	}
	parsed, err := Parse(wire.Amount, wire.Currency)
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}
