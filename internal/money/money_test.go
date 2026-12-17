package money

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/shopspring/decimal"
)

func TestParseCurrency(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    Currency
		wantErr bool
	}{
		{name: "CNY", input: "CNY", want: "CNY"},
		{name: "USD", input: "USD", want: "USD"},
		{name: "JPY", input: "JPY", want: "JPY"},
		{name: "SGD", input: "SGD", want: "SGD"},
		{name: "EUR", input: "EUR", want: "EUR"},
		{name: "lowercase rejected", input: "cny", wantErr: true},
		{name: "too short", input: "CN", wantErr: true},
		{name: "too long", input: "CNYY", wantErr: true},
		{name: "non letters", input: "C1Y", wantErr: true},
		{name: "empty", input: "", wantErr: true},
		{name: "invented code ZZZ", input: "ZZZ", wantErr: true},
		{name: "invented code AAA", input: "AAA", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseCurrency(tc.input)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidCurrency) {
					t.Fatalf("ParseCurrency(%q) error = %v, want ErrInvalidCurrency", tc.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseCurrency(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseCurrency(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if !got.Valid() {
				t.Fatalf("%q.Valid() = false, want true", got)
			}
		})
	}
}

func TestCurrencyDecimals(t *testing.T) {
	tests := []struct {
		currency string
		want     int32
	}{
		{currency: "CNY", want: 2},
		{currency: "USD", want: 2},
		{currency: "JPY", want: 0},
		{currency: "KRW", want: 0},
		{currency: "KWD", want: 3},
		{currency: "CLF", want: 4},
	}
	for _, tc := range tests {
		got, err := Currency(tc.currency).Decimals()
		if err != nil {
			t.Fatalf("%s.Decimals(): %v", tc.currency, err)
		}
		if got != tc.want {
			t.Errorf("%s.Decimals() = %d, want %d", tc.currency, got, tc.want)
		}
	}
	if _, err := Currency("ZZZ").Decimals(); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("ZZZ.Decimals() error = %v, want ErrInvalidCurrency", err)
	}
}

func TestParseAmount(t *testing.T) {
	tests := []struct {
		name     string
		amount   string
		currency string
		wantErr  error
	}{
		{name: "whole", amount: "69", currency: "CNY"},
		{name: "decimal", amount: "69.00", currency: "CNY"},
		{name: "negative max fraction", amount: "-12.345678", currency: "USD"},
		{name: "zero", amount: "0", currency: "JPY"},
		{name: "leading zero fraction", amount: "0.10", currency: "SGD"},
		{name: "max magnitude", amount: "99999999999999.999999", currency: "USD"},
		{name: "empty amount", amount: "", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "letters", amount: "abc", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "scientific notation", amount: "1e3", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "comma separator", amount: "1,000.00", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "NaN", amount: "NaN", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "infinity", amount: "Inf", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "double dot", amount: "1.2.3", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "too many integer digits", amount: "100000000000000", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "too many fractional digits", amount: "0.1234567", currency: "CNY", wantErr: ErrInvalidAmount},
		{name: "bad currency", amount: "1.00", currency: "cny", wantErr: ErrInvalidCurrency},
		{name: "unknown currency", amount: "1.00", currency: "ZZZ", wantErr: ErrInvalidCurrency},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.amount, tc.currency)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Parse(%q, %q) error = %v, want %v", tc.amount, tc.currency, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q, %q) unexpected error: %v", tc.amount, tc.currency, err)
			}
			want, err := decimal.NewFromString(tc.amount)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Decimal().Equal(want) {
				t.Fatalf("value = %s, want %s", got.Decimal(), want)
			}
			if got.Currency() != Currency(tc.currency) {
				t.Fatalf("currency = %q, want %q", got.Currency(), tc.currency)
			}
		})
	}
}

func TestParseUsesDecimalNotBinaryFloatingPoint(t *testing.T) {
	a := MustParse("0.1", "USD")
	b := MustParse("0.2", "USD")
	sum, err := a.Add(b)
	if err != nil {
		t.Fatal(err)
	}
	want := MustParse("0.3", "USD")
	cmp, err := sum.Cmp(want)
	if err != nil {
		t.Fatal(err)
	}
	if cmp != 0 {
		t.Fatalf("0.1 + 0.2 = %s, want 0.3", sum.Decimal())
	}
}

func TestJSONEncoding(t *testing.T) {
	a := MustParse("69.00", "CNY")
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(raw) != `{"amount":"69.00","currency":"CNY"}` {
		t.Fatalf("json = %s, want canonical 69.00 wire bytes", raw)
	}
	var wire struct {
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("Unmarshal wire: %v (raw=%s)", err, raw)
	}
	if wire.Currency != "CNY" {
		t.Fatalf("currency = %q, want CNY", wire.Currency)
	}
	decoded, err := decimal.NewFromString(wire.Amount)
	if err != nil {
		t.Fatalf("amount is not a decimal string: %q", wire.Amount)
	}
	if !decoded.Equal(decimal.RequireFromString("69.00")) {
		t.Fatalf("amount = %q, want 69.00", wire.Amount)
	}

	var roundTrip Amount
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !roundTrip.Decimal().Equal(a.Decimal()) || roundTrip.Currency() != a.Currency() {
		t.Fatalf("round trip = %v, want %v", roundTrip, a)
	}
}

func TestJSONCanonicalWireBytes(t *testing.T) {
	tests := []struct {
		amount   string
		currency string
		want     string
	}{
		{amount: "69.00", currency: "CNY", want: `{"amount":"69.00","currency":"CNY"}`},
		{amount: "69", currency: "CNY", want: `{"amount":"69.00","currency":"CNY"}`},
		{amount: "0.10", currency: "USD", want: `{"amount":"0.10","currency":"USD"}`},
		{amount: "100", currency: "JPY", want: `{"amount":"100","currency":"JPY"}`},
		{amount: "1.5", currency: "KWD", want: `{"amount":"1.500","currency":"KWD"}`},
		{amount: "-12.345678", currency: "USD", want: `{"amount":"-12.345678","currency":"USD"}`},
	}
	for _, tc := range tests {
		raw, err := json.Marshal(MustParse(tc.amount, tc.currency))
		if err != nil {
			t.Fatalf("Marshal(%s %s): %v", tc.amount, tc.currency, err)
		}
		if string(raw) != tc.want {
			t.Errorf("Marshal(%s %s) = %s, want %s", tc.amount, tc.currency, raw, tc.want)
		}
	}
	// Equal values from different input scales must serialise identically.
	a, _ := json.Marshal(MustParse("69", "CNY"))
	b, _ := json.Marshal(MustParse("69.00", "CNY"))
	if string(a) != string(b) {
		t.Fatalf("different scales produced different wire bytes: %s vs %s", a, b)
	}
}

func TestJSONRejectsNonStringAmountsAndBadCurrencies(t *testing.T) {
	for _, raw := range []string{
		`{"amount":69,"currency":"CNY"}`,
		`{"amount":69.0,"currency":"CNY"}`,
		`{"amount":"69.00","currency":"cny"}`,
		`{"amount":"69.00","currency":"ZZZ"}`,
		`{"amount":"69.00"}`,
		`{"currency":"CNY"}`,
		`{"amount":"NaN","currency":"CNY"}`,
		`{"amount":"69.00","currency":"CNY","extra":true}`,
		`"69.00 CNY"`,
	} {
		var a Amount
		if err := json.Unmarshal([]byte(raw), &a); err == nil {
			t.Errorf("Unmarshal(%s) succeeded, want error", raw)
		}
	}
}

func TestArithmeticSameCurrency(t *testing.T) {
	a := MustParse("69.00", "CNY")
	b := MustParse("10.50", "CNY")

	sum, err := a.Add(b)
	if err != nil {
		t.Fatal(err)
	}
	if !sum.Decimal().Equal(decimal.RequireFromString("79.50")) {
		t.Fatalf("sum = %s, want 79.50", sum.Decimal())
	}
	if sum.Currency() != "CNY" {
		t.Fatalf("sum currency = %s", sum.Currency())
	}

	diff, err := a.Sub(b)
	if err != nil {
		t.Fatal(err)
	}
	if !diff.Decimal().Equal(decimal.RequireFromString("58.50")) {
		t.Fatalf("diff = %s, want 58.50", diff.Decimal())
	}

	mulInt, err := a.MulInt(2)
	if err != nil {
		t.Fatal(err)
	}
	if !mulInt.Decimal().Equal(decimal.RequireFromString("138")) || mulInt.Currency() != "CNY" {
		t.Fatalf("MulInt = %s %s, want 138 CNY", mulInt.Decimal(), mulInt.Currency())
	}

	mulDec, err := a.MulDecimal(decimal.RequireFromString("0.25"))
	if err != nil {
		t.Fatal(err)
	}
	if !mulDec.Decimal().Equal(decimal.RequireFromString("17.25")) || mulDec.Currency() != "CNY" {
		t.Fatalf("MulDecimal = %s %s, want 17.25 CNY", mulDec.Decimal(), mulDec.Currency())
	}

	rounded, err := a.Round(0)
	if err != nil {
		t.Fatal(err)
	}
	if !rounded.Decimal().Equal(decimal.RequireFromString("69")) || rounded.Currency() != "CNY" {
		t.Fatalf("Round = %s %s, want 69 CNY", rounded.Decimal(), rounded.Currency())
	}

	negated, err := MustParse("-3.5", "CNY").Neg()
	if err != nil {
		t.Fatal(err)
	}
	if !negated.Decimal().Equal(decimal.RequireFromString("3.5")) || negated.Currency() != "CNY" {
		t.Fatalf("Neg = %s %s, want 3.5 CNY", negated.Decimal(), negated.Currency())
	}

	abs, err := MustParse("-3.5", "CNY").Abs()
	if err != nil {
		t.Fatal(err)
	}
	if !abs.Decimal().Equal(decimal.RequireFromString("3.5")) || abs.Currency() != "CNY" {
		t.Fatalf("Abs = %s %s, want 3.5 CNY", abs.Decimal(), abs.Currency())
	}

	if !MustParse("0", "CNY").IsZero() || !MustParse("1", "CNY").IsPositive() || !MustParse("-1", "CNY").IsNegative() {
		t.Fatal("sign predicates returned wrong result")
	}
}

func TestRoundHalfAwayFromZero(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "0.005", want: "0.01"},
		{in: "-0.005", want: "-0.01"},
		{in: "2.5", want: "3"},
		{in: "-2.5", want: "-3"},
	}
	for _, tc := range tests {
		got, err := MustParse(tc.in, "USD").Round(2)
		if tc.want == "3" || tc.want == "-3" {
			got, err = MustParse(tc.in, "USD").Round(0)
		}
		if err != nil {
			t.Fatalf("Round(%s): %v", tc.in, err)
		}
		if got.Decimal().String() != tc.want {
			t.Errorf("Round(%s) = %s, want %s", tc.in, got.Decimal().String(), tc.want)
		}
	}
}

func TestArithmeticAcrossCurrenciesFails(t *testing.T) {
	cny := MustParse("10.00", "CNY")
	usd := MustParse("10.00", "USD")

	if _, err := cny.Add(usd); !errors.Is(err, ErrCurrencyMismatch) {
		t.Errorf("Add error = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := cny.Sub(usd); !errors.Is(err, ErrCurrencyMismatch) {
		t.Errorf("Sub error = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := cny.Cmp(usd); !errors.Is(err, ErrCurrencyMismatch) {
		t.Errorf("Cmp error = %v, want ErrCurrencyMismatch", err)
	}
	var mismatch *CurrencyMismatchError
	if _, err := cny.Add(usd); !errors.As(err, &mismatch) {
		t.Fatalf("Add error is not CurrencyMismatchError: %v", err)
	} else if mismatch.Expected != "CNY" || mismatch.Got != "USD" {
		t.Fatalf("mismatch = %+v, want expected CNY got USD", mismatch)
	}
	if err := cny.CheckCurrency("USD"); !errors.Is(err, ErrCurrencyMismatch) {
		t.Errorf("CheckCurrency error = %v, want ErrCurrencyMismatch", err)
	}
	if err := cny.CheckCurrency("CNY"); err != nil {
		t.Errorf("CheckCurrency same currency error = %v, want nil", err)
	}
}

func TestZeroValueAmountIsRejected(t *testing.T) {
	var zero Amount
	if zero.Valid() {
		t.Fatal("zero-value Amount reported Valid()")
	}
	if _, err := json.Marshal(zero); !errors.Is(err, ErrInvalidCurrency) {
		t.Errorf("MarshalJSON zero value error = %v, want ErrInvalidCurrency", err)
	}
	if _, err := zero.Add(zero); err == nil {
		t.Error("zero.Add(zero) succeeded, want error")
	}
	if _, err := zero.Sub(zero); err == nil {
		t.Error("zero.Sub(zero) succeeded, want error")
	}
	if _, err := zero.Cmp(zero); err == nil {
		t.Error("zero.Cmp(zero) succeeded, want error")
	}
	if _, err := zero.MulInt(2); err == nil {
		t.Error("zero.MulInt succeeded, want error")
	}
	if _, err := zero.MulDecimal(decimal.NewFromInt(2)); err == nil {
		t.Error("zero.MulDecimal succeeded, want error")
	}
	if _, err := zero.Round(2); err == nil {
		t.Error("zero.Round succeeded, want error")
	}
	if _, err := zero.Neg(); err == nil {
		t.Error("zero.Neg succeeded, want error")
	}
	if _, err := zero.Abs(); err == nil {
		t.Error("zero.Abs succeeded, want error")
	}
	if err := zero.CheckCurrency("CNY"); !errors.Is(err, ErrInvalidCurrency) {
		t.Errorf("zero.CheckCurrency error = %v, want ErrInvalidCurrency", err)
	}
}

func TestArithmeticRejectsInvalidCurrency(t *testing.T) {
	bad := Amount{value: decimal.NewFromInt(1), currency: "ZZZ"}
	good := MustParse("1", "CNY")
	for name, fn := range map[string]func() error{
		"Add": func() error { _, err := bad.Add(good); return err },
		"Sub": func() error { _, err := good.Sub(bad); return err },
		"Cmp": func() error { _, err := bad.Cmp(good); return err },
		"Mul": func() error { _, err := bad.MulInt(1); return err },
	} {
		if err := fn(); !errors.Is(err, ErrInvalidCurrency) {
			t.Errorf("%s error = %v, want ErrInvalidCurrency", name, err)
		}
	}
}

func TestZeroAndFromDecimal(t *testing.T) {
	z, err := Zero("CNY")
	if err != nil {
		t.Fatal(err)
	}
	if !z.IsZero() || z.Currency() != "CNY" {
		t.Fatalf("Zero = %v", z)
	}
	if _, err := Zero("bad"); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("Zero(bad) error = %v, want ErrInvalidCurrency", err)
	}
	if _, err := Zero("ZZZ"); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("Zero(ZZZ) error = %v, want ErrInvalidCurrency", err)
	}
	if _, err := FromDecimal(decimal.NewFromInt(5), "bad"); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("FromDecimal(bad) error = %v, want ErrInvalidCurrency", err)
	}
}

func TestStringAndValueString(t *testing.T) {
	a := MustParse("69", "CNY")
	if a.ValueString() != "69.00" {
		t.Errorf("ValueString = %q, want 69.00", a.ValueString())
	}
	if a.String() != "69.00 CNY" {
		t.Errorf("String = %q, want 69.00 CNY", a.String())
	}
}

func TestMustParsePanicsOnInvalidInput(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("MustParse did not panic on invalid input")
		}
	}()
	_ = MustParse("not-a-number", "CNY")
}
