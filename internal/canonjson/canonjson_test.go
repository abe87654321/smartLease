package canonjson

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestRFC8785Section32Example(t *testing.T) {
	input := []byte(`{
	  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
	  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
	  "literals": [null, true, false]
	}`)
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := Canonicalize(input)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if string(got) != want {
		t.Fatalf("canonical mismatch\n got: %s\nwant: %s", got, want)
	}

	// The RFC also gives the expected bytes in hexadecimal.
	wantHex := strings.ReplaceAll(`7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72
75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a
5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31
65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37
5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30
30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d`, "\n", "")
	wantHex = strings.ReplaceAll(wantHex, " ", "")
	if gotHex := hex.EncodeToString(got); gotHex != wantHex {
		t.Fatalf("canonical bytes mismatch\n got: %s\nwant: %s", gotHex, wantHex)
	}
}

func TestRFC8785UTF16PropertySorting(t *testing.T) {
	input := []byte(`{
	  "\u20ac": "Euro Sign",
	  "\r": "Carriage Return",
	  "\ufb33": "Hebrew Letter Dalet With Dagesh",
	  "1": "One",
	  "\ud83d\ude00": "Emoji: Grinning Face",
	  "\u0080": "Control",
	  "\u00f6": "Latin Small Letter O With Diaeresis"
	}`)
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	got, err := Canonicalize(input)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if string(got) != want {
		t.Fatalf("property order mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestRFC8785NumberSerializationSamples(t *testing.T) {
	// Table 1 of RFC 8785 Appendix B.
	tests := []struct {
		bits string
		want string
		bad  bool
	}{
		{bits: "0000000000000000", want: "0"},
		{bits: "8000000000000000", want: "0"},
		{bits: "0000000000000001", want: "5e-324"},
		{bits: "8000000000000001", want: "-5e-324"},
		{bits: "7fefffffffffffff", want: "1.7976931348623157e+308"},
		{bits: "ffefffffffffffff", want: "-1.7976931348623157e+308"},
		{bits: "4340000000000000", want: "9007199254740992"},
		{bits: "c340000000000000", want: "-9007199254740992"},
		{bits: "4430000000000000", want: "295147905179352830000"},
		{bits: "7fffffffffffffff", bad: true},
		{bits: "7ff0000000000000", bad: true},
		{bits: "44b52d02c7e14af5", want: "9.999999999999997e+22"},
		{bits: "44b52d02c7e14af6", want: "1e+23"},
		{bits: "44b52d02c7e14af7", want: "1.0000000000000001e+23"},
		{bits: "444b1ae4d6e2ef4e", want: "999999999999999700000"},
		{bits: "444b1ae4d6e2ef4f", want: "999999999999999900000"},
		{bits: "444b1ae4d6e2ef50", want: "1e+21"},
		{bits: "3eb0c6f7a0b5ed8c", want: "9.999999999999997e-7"},
		{bits: "3eb0c6f7a0b5ed8d", want: "0.000001"},
		{bits: "41b3de4355555553", want: "333333333.3333332"},
		{bits: "41b3de4355555554", want: "333333333.33333325"},
		{bits: "41b3de4355555555", want: "333333333.3333333"},
		{bits: "41b3de4355555556", want: "333333333.3333334"},
		{bits: "41b3de4355555557", want: "333333333.33333343"},
		{bits: "becbf647612f3696", want: "-0.0000033333333333333333"},
		{bits: "43143ff3c1cb0959", want: "1424953923781206.2"},
	}
	for _, tc := range tests {
		t.Run(tc.bits, func(t *testing.T) {
			u, err := strconv.ParseUint(tc.bits, 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			f := math.Float64frombits(u)
			var buf bytes.Buffer
			err = writeNumber(&buf, f)
			if tc.bad {
				if err == nil {
					t.Fatalf("writeNumber(%v) = %q, want error", f, buf.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("writeNumber(%v): %v", f, err)
			}
			if buf.String() != tc.want {
				t.Fatalf("writeNumber(%v) = %q, want %q", f, buf.String(), tc.want)
			}
		})
	}
}

func TestCanonicalizeKeyOrderAndWhitespaceInvariant(t *testing.T) {
	a := []byte(`{
		"b": 2,
		"a": { "z": 1, "y": [ { "d": 1, "c": 2 } ] },
		"arr": [3, 1, 2]
	}`)
	b := []byte(`{"arr":[3,1,2],"a":{"y":[{"c":2,"d":1}],"z":1},"b":2}`)
	ca, err := Canonicalize(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := Canonicalize(b)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"y":[{"c":2,"d":1}],"z":1},"arr":[3,1,2],"b":2}`
	if string(ca) != want || string(cb) != want {
		t.Fatalf("canonical mismatch\n ca: %s\n cb: %s\nwant: %s", ca, cb, want)
	}

	// Idempotent and hash-stable.
	cc, err := Canonicalize(ca)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca, cc) {
		t.Fatalf("canonicalization is not idempotent: %s vs %s", ca, cc)
	}
	ha, err := Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := Hash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Fatalf("hashes differ for reordered JSON: %x vs %x", ha, hb)
	}
	sum := sha256.Sum256(ca)
	if ha != sum {
		t.Fatalf("Hash = %x, want sha256(canonical) = %x", ha, sum)
	}
}

func TestCanonicalizeStringEscaping(t *testing.T) {
	input := []byte(`{"s":"\u0000\u0001\u0008\u0009\u000a\u000b\u000c\u000d\u001f\"\\/\u007f\u0080\u00e9"}`)
	want := `{"s":"\u0000\u0001\b\t\n\u000b\f\r\u001f\"\\/` + "\u007f\u0080\u00e9" + `"}`
	got, err := Canonicalize(input)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("string escaping mismatch\n got: %q\nwant: %q", got, want)
	}
}

func TestCanonicalizeTopLevelPrimitives(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: `null`, want: `null`},
		{in: `true`, want: `true`},
		{in: `false`, want: `false`},
		{in: `"x"`, want: `"x"`},
		{in: `-0.0`, want: `0`},
		{in: `1.0`, want: `1`},
		{in: `1e2`, want: `100`},
		{in: `[]`, want: `[]`},
		{in: `{}`, want: `{}`},
		{in: ` { "a" : [ 1 , true , null ] } `, want: `{"a":[1,true,null]}`},
	}
	for _, tc := range tests {
		got, err := Canonicalize([]byte(tc.in))
		if err != nil {
			t.Errorf("Canonicalize(%s): %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("Canonicalize(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalizeRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
	}{
		{name: "empty", in: []byte(``)},
		{name: "trailing data", in: []byte(`{"a":1}{"b":2}`)},
		{name: "invalid syntax", in: []byte(`{"a":}`)},
		{name: "duplicate key", in: []byte(`{"a":1,"a":2}`)},
		{name: "nested duplicate key", in: []byte(`{"o":{"x":1,"\u0078":2}}`)},
		{name: "number overflow", in: []byte(`{"n":1e400}`)},
		{name: "invalid utf8", in: []byte("{\"s\":\"\xff\"}")},
		{name: "lone high surrogate", in: []byte(`{"s":"\ud800"}`)},
		{name: "lone low surrogate", in: []byte(`{"s":"\udc00"}`)},
		{name: "bad surrogate pair", in: []byte(`{"s":"\ud800\u0041"}`)},
		{name: "reversed surrogate pair", in: []byte(`{"s":"\udc00\ud800"}`)},
		{name: "lone surrogate in key", in: []byte(`{"\ud800":1}`)},
		{name: "unescaped control", in: []byte("{\"s\":\"\x01\"}")},
		{name: "leading plus", in: []byte(`{"n":+1}`)},
		{name: "NaN literal", in: []byte(`{"n":NaN}`)},
		{name: "Infinity literal", in: []byte(`{"n":Infinity}`)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := Canonicalize(tc.in); err == nil {
				t.Fatalf("Canonicalize(%q) = %s, want error", tc.in, got)
			}
		})
	}
	if _, err := Hash([]byte(`{"a":`)); err == nil {
		t.Fatal("Hash accepted invalid JSON")
	}
}

func TestErrorsAreWrapped(t *testing.T) {
	for _, in := range []string{`{"s":"\ud800"}`, `{"s":"\ud800\u0041"}`, `{"s":"\udc00"}`} {
		if _, err := Canonicalize([]byte(in)); !errors.Is(err, ErrInvalidUnicode) {
			t.Errorf("Canonicalize(%s) error = %v, want ErrInvalidUnicode", in, err)
		}
	}
	if _, err := Canonicalize([]byte(`{"s":"\ud800\u0041"}`)); !errors.Is(err, ErrInvalidUnicode) {
		t.Fatalf("error = %v, want ErrInvalidUnicode", err)
	}
	if _, err := Canonicalize([]byte(`{"a":`)); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("error = %v, want ErrInvalidJSON", err)
	}
}
