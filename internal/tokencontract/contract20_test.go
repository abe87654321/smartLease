package tokencontract

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestTokenContract20StringGuaranteeDecimals pins the B2 follow-up owner
// decision (scheme C): token-contract/2.0 carries guarantee decimals as exact
// decimal strings in the signed body, never JSON numbers that a generated
// float32 client can round, and token-contract/1.0 is no longer accepted
// (pre-launch clean break; no customers).
func TestTokenContract20StringGuaranteeDecimals(t *testing.T) {
	if SpecVersion != "token-contract/2.0" {
		t.Fatalf("SpecVersion = %q, want token-contract/2.0", SpecVersion)
	}
	c := mustBuildPlan(t, validPlanInput())
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"spec_version":"token-contract/2.0"`,
		`"min_decode_tok_s":"45"`,
		`"max_ttft_ms":"1800"`,
		`"threshold":"0"`,
		`"threshold":"10"`,
		`"threshold":"20"`,
		`"threshold":"1.1"`,
		`"threshold":"1.25"`,
	} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("2.0 plan body missing %s: %s", want, raw)
		}
	}
	if bytes.Contains(raw, []byte(`"min_decode_tok_s":45`)) ||
		bytes.Contains(raw, []byte(`"max_ttft_ms":1800`)) ||
		bytes.Contains(raw, []byte(`"threshold":1.1`)) {
		t.Fatalf("2.0 plan body still encodes a guarantee decimal as a JSON number: %s", raw)
	}

	// Numeric guarantee fields are rejected fail-closed (strict string wire).
	numeric := bytes.Replace(raw, []byte(`"min_decode_tok_s":"45"`), []byte(`"min_decode_tok_s":45`), 1)
	if bytes.Equal(numeric, raw) {
		t.Fatal("fixture did not contain the string field")
	}
	var bad TokenContract
	if err := json.Unmarshal(numeric, &bad); err == nil {
		t.Fatal("2.0 decoder accepted a numeric min_decode_tok_s")
	}
	// A non-decimal string is rejected too.
	badStr := bytes.Replace(raw, []byte(`"max_ttft_ms":"1800"`), []byte(`"max_ttft_ms":"1.8e3"`), 1)
	if bytes.Equal(badStr, raw) {
		t.Fatal("fixture did not contain max_ttft_ms")
	}
	if err := json.Unmarshal(badStr, &bad); err == nil {
		t.Fatal("2.0 decoder accepted exponent notation in a guarantee string")
	}

	// A decimal string that cannot survive float32 (or even JCS number
	// normalization) round-trips byte-exactly in the signed body.
	const highPrecision = "12345678901234.123456"
	highRaw := bytes.Replace(raw, []byte(`"min_decode_tok_s":"45"`), []byte(`"min_decode_tok_s":"`+highPrecision+`"`), 1)
	if bytes.Equal(highRaw, raw) {
		t.Fatal("fixture did not contain min_decode_tok_s")
	}
	var high TokenContract
	if err := json.Unmarshal(highRaw, &high); err != nil {
		t.Fatalf("unmarshal high-precision guarantee: %v", err)
	}
	if got := high.Plan.ThroughputGuarantee.MinDecodeTokS.String(); got != highPrecision {
		t.Fatalf("high-precision floor = %q, want %q", got, highPrecision)
	}
	if err := high.Validate(); err != nil {
		t.Fatalf("high-precision guarantee Validate: %v", err)
	}
	highOut, err := json.Marshal(high)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(highOut, []byte(`"min_decode_tok_s":"`+highPrecision+`"`)) {
		t.Fatalf("high-precision guarantee string rounded on re-encode: %s", highOut)
	}

	// token-contract/1.0 is not accepted (clean pre-launch break).
	old := bytes.Replace(raw, []byte(`"spec_version":"token-contract/2.0"`), []byte(`"spec_version":"token-contract/1.0"`), 1)
	if bytes.Equal(old, raw) {
		t.Fatal("fixture did not contain spec_version")
	}
	var oldC TokenContract
	if err := json.Unmarshal(old, &oldC); err != nil {
		if !errorsIsInvalidContract(err) {
			t.Logf("old 1.0 decode error: %v", err)
		}
	} else if err := oldC.Validate(); err == nil || !strings.Contains(err.Error(), "unsupported spec_version") {
		t.Fatalf("token-contract/1.0 Validate = %v, want unsupported spec_version", err)
	}
}

// errorsIsInvalidContract is a tiny helper to keep the test readable without
// importing errors purely for a diagnostic log line.
func errorsIsInvalidContract(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrInvalidContract.Error())
}
