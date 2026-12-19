package auth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
)

// ParsedSignature is a validated X-QL-Agent-Sig header.
type ParsedSignature struct {
	Agent     string
	Timestamp int64
	Nonce     string
	Signature []byte
}

func invalidSignature(detail string) apierr.Error {
	return apierr.New(apierr.CodeInvalidSignature, detail)
}

// NormalizeHost canonicalises an HTTP authority (host or host:port) for
// signature binding. Hostnames are case-insensitive; the port is preserved.
func NormalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

// ValidHost reports whether host is a bare authority (host or host:port)
// suitable for signature binding, rejecting schemes, paths and whitespace.
func ValidHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" || strings.Contains(h, "://") {
		return false
	}
	return !strings.ContainsAny(h, "/\\ \t\r\n")
}

// SignRequest builds the X-QL-Agent-Sig header for a request using the
// host-bound signature v2 signed string (IMPLEMENTATION.md §6.1 + audit H1).
// host is the request authority (host or host:port) the request is addressed
// to; the server verifies it against its configured public hostname.
func SignRequest(priv ed25519.PrivateKey, agent, host, method, path string, body []byte, accessToken string, ts int64, nonce string) string {
	bodyHash := sha256.Sum256(body)
	signed := signedString(host, method, path, bodyHash[:], ts, nonce, accessToken)
	sig := ed25519.Sign(priv, []byte(signed))
	return fmt.Sprintf("v2; agent=%s; ts=%d; nonce=%s; sig=%s",
		agent, ts, nonce, base64.RawURLEncoding.EncodeToString(sig))
}

func signedString(host, method, path string, bodyHash []byte, ts int64, nonce, accessToken string) string {
	tokenHash := sha256.Sum256([]byte(accessToken))
	return strings.Join([]string{
		"v2",
		NormalizeHost(host),
		method,
		path,
		hex.EncodeToString(bodyHash),
		strconv.FormatInt(ts, 10),
		nonce,
		hex.EncodeToString(tokenHash[:]),
	}, "\n")
}

// ParseSignatureHeader parses and validates the v2 header syntax.
func ParseSignatureHeader(header string) (ParsedSignature, error) {
	if strings.TrimSpace(header) == "" {
		return ParsedSignature{}, invalidSignature("missing X-QL-Agent-Sig header")
	}
	parts := strings.Split(header, ";")
	if len(parts) != 5 || strings.TrimSpace(parts[0]) != "v2" {
		return ParsedSignature{}, invalidSignature("malformed agent signature header")
	}
	fields := make(map[string]string, 4)
	for _, part := range parts[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return ParsedSignature{}, invalidSignature("malformed agent signature header")
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "" || v == "" {
			return ParsedSignature{}, invalidSignature("malformed agent signature header")
		}
		if _, dup := fields[k]; dup {
			return ParsedSignature{}, invalidSignature("malformed agent signature header")
		}
		switch k {
		case "agent", "ts", "nonce", "sig":
		default:
			return ParsedSignature{}, invalidSignature("malformed agent signature header")
		}
		fields[k] = v
	}
	for _, required := range []string{"agent", "ts", "nonce", "sig"} {
		if fields[required] == "" {
			return ParsedSignature{}, invalidSignature("malformed agent signature header")
		}
	}
	ts, err := strconv.ParseInt(fields["ts"], 10, 64)
	if err != nil {
		return ParsedSignature{}, invalidSignature("malformed agent signature timestamp")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(fields["nonce"])
	if err != nil || len(nonce) != 16 {
		return ParsedSignature{}, invalidSignature("malformed agent signature nonce")
	}
	sig, err := base64.RawURLEncoding.DecodeString(fields["sig"])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ParsedSignature{}, invalidSignature("malformed agent signature")
	}
	return ParsedSignature{
		Agent:     fields["agent"],
		Timestamp: ts,
		Nonce:     fields["nonce"],
		Signature: sig,
	}, nil
}

// VerifyRequestSignature verifies the timestamp skew, Ed25519 signature and
// header syntax for a request. host is the server's configured public
// authority the signature must be bound to. accessToken is the opaque Bearer
// token the request carries, or "" when none is present yet (device token poll).
func VerifyRequestSignature(pubkey []byte, host, method, path string, body []byte, accessToken, header string, now time.Time) (ParsedSignature, error) {
	sig, err := ParseSignatureHeader(header)
	if err != nil {
		return ParsedSignature{}, err
	}
	if err := checkSignatureSkew(sig, now); err != nil {
		return ParsedSignature{}, err
	}
	if err := verifyParsedSignature(pubkey, host, method, path, body, accessToken, sig); err != nil {
		return ParsedSignature{}, err
	}
	return sig, nil
}

func checkSignatureSkew(sig ParsedSignature, now time.Time) error {
	nowUnix := now.Unix()
	if sig.Timestamp < nowUnix-300 || sig.Timestamp > nowUnix+300 {
		return apierr.New(apierr.CodeClockSkew, "timestamp skew exceeds 300 seconds")
	}
	return nil
}

func verifyParsedSignature(pubkey []byte, host, method, path string, body []byte, accessToken string, sig ParsedSignature) error {
	if len(pubkey) != ed25519.PublicKeySize {
		return invalidSignature("invalid agent public key")
	}
	bodyHash := sha256.Sum256(body)
	signed := signedString(host, method, path, bodyHash[:], sig.Timestamp, sig.Nonce, accessToken)
	if !ed25519.Verify(ed25519.PublicKey(pubkey), []byte(signed), sig.Signature) {
		return invalidSignature("signature verification failed")
	}
	return nil
}
