// Package canonjson implements the JSON Canonicalization Scheme (JCS) from
// RFC 8785. Canonical bytes are used for hashing and signing contracts,
// ledger entries, and idempotency fingerprints.
package canonjson

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	// ErrInvalidJSON is returned when input is not valid RFC 8259 / I-JSON
	// syntax, contains duplicate object keys, or has a number that is not a
	// finite IEEE 754 double.
	ErrInvalidJSON = errors.New("invalid JSON")
	// ErrInvalidUnicode is returned for invalid UTF-8, lone surrogates, or
	// strings that cannot be represented as valid Unicode.
	ErrInvalidUnicode = errors.New("invalid Unicode")
)

const maxDepth = 512

// Canonicalize parses a JSON document and returns its RFC 8785 canonical
// UTF-8 representation.
func Canonicalize(data []byte) ([]byte, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalidUnicode)
	}
	if err := validateUnicodeEscapes(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	value, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}
		return nil, fmt.Errorf("%w: trailing token %v", ErrInvalidJSON, tok)
	}
	var buf bytes.Buffer
	if err := writeValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Hash returns SHA-256 over the RFC 8785 canonical representation of data.
func Hash(data []byte) ([32]byte, error) {
	canonical, err := Canonicalize(data)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// parseValue parses a single JSON value, rejecting duplicate object keys.
func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: nesting too deep", ErrInvalidJSON)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: object key is not a string", ErrInvalidJSON)
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("%w: duplicate key %q", ErrInvalidJSON, key)
				}
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrInvalidJSON, t)
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: number %q is not a finite IEEE 754 double", ErrInvalidJSON, string(t))
		}
		return f, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("%w: unexpected token %v", ErrInvalidJSON, tok)
	}
}

// validateUnicodeEscapes rejects lone surrogates before encoding/json can
// silently replace them with U+FFFD.
func validateUnicodeEscapes(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return fmt.Errorf("%w: truncated escape", ErrInvalidJSON)
		}
		esc := data[i+1]
		switch esc {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			i++
		case 'u':
			if i+6 > len(data) {
				return fmt.Errorf("%w: truncated unicode escape", ErrInvalidJSON)
			}
			code, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
			if err != nil {
				return fmt.Errorf("%w: invalid unicode escape", ErrInvalidJSON)
			}
			r := rune(code)
			if utf16.IsSurrogate(r) {
				if r >= 0xD800 && r <= 0xDBFF {
					if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
						return fmt.Errorf("%w: lone high surrogate", ErrInvalidUnicode)
					}
					low, err := strconv.ParseUint(string(data[i+8:i+12]), 16, 16)
					if err != nil {
						return fmt.Errorf("%w: invalid unicode escape", ErrInvalidJSON)
					}
					lr := rune(low)
					if lr < 0xDC00 || lr > 0xDFFF {
						return fmt.Errorf("%w: invalid surrogate pair", ErrInvalidUnicode)
					}
					i += 11
				} else {
					return fmt.Errorf("%w: lone low surrogate", ErrInvalidUnicode)
				}
			} else {
				i += 5
			}
		default:
			return fmt.Errorf("%w: invalid escape", ErrInvalidJSON)
		}
	}
	return nil
}

func writeValue(buf *bytes.Buffer, v any) error {
	switch value := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if value {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return writeString(buf, value)
	case float64:
		return writeNumber(buf, value)
	case []any:
		buf.WriteByte('[')
		for i, elem := range value {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for k := range value {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeValue(buf, value[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported value type %T", ErrInvalidJSON, v)
	}
	return nil
}

func writeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 in string", ErrInvalidUnicode)
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// writeNumber implements ECMAScript Number::toString / RFC 8785 §3.2.2.3.
func writeNumber(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("%w: non-finite number", ErrInvalidJSON)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if math.Signbit(f) {
		buf.WriteByte('-')
		f = -f
	}
	// Shortest round-trip decimal in scientific form: d[.ddd]e±dd.
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, expPart, ok := strings.Cut(s, "e")
	if !ok {
		return fmt.Errorf("%w: cannot format number", ErrInvalidJSON)
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		digits = "0"
	}
	exp, err := strconv.Atoi(expPart)
	if err != nil {
		return fmt.Errorf("%w: cannot format number exponent", ErrInvalidJSON)
	}
	n := exp + 1
	k := len(digits)
	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		buf.WriteString(digits[:1])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if exp >= 0 {
			buf.WriteByte('+')
		} else {
			buf.WriteByte('-')
		}
		buf.WriteString(strconv.Itoa(absInt(exp)))
	}
	return nil
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// lessUTF16 compares strings by UTF-16 code units as required for RFC 8785
// property sorting.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	limit := len(ua)
	if len(ub) < limit {
		limit = len(ub)
	}
	for i := 0; i < limit; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
