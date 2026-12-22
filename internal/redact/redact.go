// Package redact scrubs secrets from log messages and structured slog
// attributes, and provides the HTTP request logging middleware. The redacting
// slog handler is the default logger constructor so secrets are never logged.
package redact

import (
	"regexp"
	"strings"
	"unicode"
)

// replacement is the marker left where a secret was removed.
const replacement = "[REDACTED]"

var (
	// PEM private-key blocks, terminated or truncated at end of string.
	pemKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	// Single-token Authorization schemes (Bearer/Basic/Negotiate/NTLM),
	// including JSON/Go quote or bracket wrappers around the value.
	authSingleRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization"?\s*[:=]\s*)(["\[]?)\s*(?:bearer|basic|negotiate|ntlm)\s+([^\s,;}\]"']+)(["\]]?)`)
	// Digest Authorization values are comma-separated key=value parameter
	// lists; the quoted-value branch also handles JSON-escaped quotes.
	digestValue  = `(?:"(?:[^"\\]|\\.)*"|(?:\\"|[^\s,;}\]"'])+)`
	authDigestRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization"?\s*[:=]\s*)(["\[]?)\s*digest\s+[A-Za-z0-9_-]+\s*=\s*` + digestValue + `(?:\s*,\s*[A-Za-z0-9_-]+\s*=\s*` + digestValue + `)*(["\]])?`)
	// Standalone Bearer credentials.
	bearerRe = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)
	// Generic key/value pairs in text, JSON, query strings or Go map/struct
	// dumps. The whole key token is captured and classified with
	// IsSensitiveKey so prefixed/camelCase names are covered.
	kvRe = regexp.MustCompile(`(?i)("?)([A-Za-z_][A-Za-z0-9_.-]*)("?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}&]+)`)
	// Secret prefixes used by the platform: access/refresh/endpoint keys,
	// pool session keys, single-use human approval tokens, node claim codes,
	// per-node frpc tunnel credentials and webhook signing secrets.
	tokenPrefixRe = regexp.MustCompile(`\b(?:qla_|qlr_|qlk_|qls_|qht_|qnc_|qft_|whsec_)[A-Za-z0-9_-]+`)
)

// sensitiveSegments are key-name words that indicate a secret/credential.
// "tokens" is intentionally absent so usage counters like tokens_in stay
// observable.
var sensitiveSegments = map[string]bool{
	"token":         true,
	"secret":        true,
	"password":      true,
	"passwd":        true,
	"passkey":       true,
	"credential":    true,
	"credentials":   true,
	"signature":     true,
	"sig":           true,
	"authorization": true,
	"cookie":        true,
	"pubkey":        true,
	"key":           true,
}

// sensitivePhrases are multi-word sensitive names whose words are not all
// sensitive on their own (device_code, client_data_json, ...).
var sensitivePhrases = []string{
	"client_data_json",
	"authenticator_data",
	"attestation_object",
	"device_code",
	"user_code",
	"client_secret",
	"private_key",
	"public_key",
}

// safeKeyNames are non-secret identifiers that must stay observable in logs
// for tracing.
var safeKeyNames = map[string]bool{
	"idempotency_key": true,
	"key_fp":          true,
}

// normalizeKeyName converts camelCase/PascalCase, hyphens and dots to
// lower_snake_case, e.g. DBPassword -> db_password, X-QL-Agent-Sig ->
// x_ql_agent_sig.
func normalizeKeyName(key string) string {
	runes := []rune(strings.TrimSpace(key))
	if len(runes) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(key) + 4)
	lastUnderscore := false
	writeUnderscore := func() {
		if b.Len() > 0 && !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	for i, r := range runes {
		switch r {
		case '-', '.', ' ':
			writeUnderscore()
			continue
		}
		if unicode.IsUpper(r) {
			var prev, next rune
			if i > 0 {
				prev = runes[i-1]
			}
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			prevLowerOrDigit := i > 0 && (unicode.IsLower(prev) || unicode.IsDigit(prev))
			acronymBoundary := i > 0 && unicode.IsUpper(prev) && unicode.IsLower(next)
			if prevLowerOrDigit || acronymBoundary {
				writeUnderscore()
			}
			b.WriteRune(unicode.ToLower(r))
			lastUnderscore = false
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		lastUnderscore = r == '_'
	}
	return b.String()
}

// IsSensitiveKey reports whether a structured log field name may carry a
// secret, credential, endpoint key or passkey payload and must have its value
// redacted. Prefixed and camelCase names (my_token, DBPassword, AgentSig) are
// covered; idempotency_key and key_fp stay non-sensitive.
func IsSensitiveKey(key string) bool {
	k := normalizeKeyName(key)
	if k == "" {
		return false
	}
	if safeKeyNames[k] {
		return false
	}
	for _, seg := range strings.Split(k, "_") {
		if sensitiveSegments[seg] {
			return true
		}
	}
	for _, phrase := range sensitivePhrases {
		if strings.Contains(k, phrase) {
			return true
		}
	}
	return false
}

// Redact removes tokens, private-key PEM blocks, bearer/basic/digest
// credentials, sensitive key/value payloads and passkey fields from s. It is
// idempotent and preserves non-secret fields that follow a credential.
func Redact(s string) string {
	s = pemKeyRe.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = authSingleRe.ReplaceAllStringFunc(s, replaceAuthSingle)
	s = authDigestRe.ReplaceAllStringFunc(s, replaceAuthDigest)
	s = bearerRe.ReplaceAllString(s, "${1} "+replacement)
	s = kvRe.ReplaceAllStringFunc(s, replaceKV)
	s = tokenPrefixRe.ReplaceAllStringFunc(s, func(match string) string {
		for _, prefix := range []string{"whsec_", "qla_", "qlr_", "qlk_", "qls_", "qht_", "qnc_", "qft_"} {
			if strings.HasPrefix(match, prefix) {
				return prefix + replacement
			}
		}
		if len(match) < 4 {
			return replacement
		}
		return match[:4] + replacement
	})
	return s
}

func replaceAuthSingle(match string) string {
	sub := authSingleRe.FindStringSubmatch(match)
	if len(sub) < 5 {
		return replacement
	}
	return applyAuthWrapper(sub[1], sub[2], sub[4])
}

func replaceAuthDigest(match string) string {
	sub := authDigestRe.FindStringSubmatch(match)
	if len(sub) < 4 {
		return replacement
	}
	return applyAuthWrapper(sub[1], sub[2], sub[3])
}

func applyAuthWrapper(prefix, open, close string) string {
	if open == `"` {
		if close == "" {
			close = `"`
		}
		return prefix + open + replacement + close
	}
	// Bracket/plain wrappers: the marker itself supplies the brackets, so a
	// consumed slice/map bracket pair is replaced by the marker.
	return prefix + replacement
}

func replaceKV(match string) string {
	sub := kvRe.FindStringSubmatch(match)
	if len(sub) < 5 {
		return match
	}
	if !IsSensitiveKey(sub[2]) {
		return match
	}
	prefix, val := sub[1]+sub[2]+sub[3], sub[4]
	if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
		quote := string(val[0])
		return prefix + quote + replacement + quote
	}
	if strings.HasPrefix(val, replacement) {
		return prefix + replacement + val[len(replacement):]
	}
	// Keep trailing map/slice brackets that closed the value outside the
	// secret token so container dumps remain readable.
	suffix := ""
	for strings.HasSuffix(val, "]") {
		suffix += "]"
		val = val[:len(val)-1]
	}
	return prefix + replacement + suffix
}
