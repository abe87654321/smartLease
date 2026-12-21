package lessor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"
)

const (
	// ClaimCodePrefix marks node claim codes; internal/redact masks it.
	ClaimCodePrefix = "qnc_"
	// ClaimCodeTTL is how long an issued node claim code can be used.
	ClaimCodeTTL = 15 * time.Minute
)

// NewClaimCode returns a random node claim code and the SHA-256 hash to
// store. The plaintext is shown once to the node that asked for it and is
// never stored or logged (hard rule 6).
func NewClaimCode() (code string, hash []byte, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, fmt.Errorf("lessor: generate claim code: %w", err)
	}
	code = ClaimCodePrefix + base64.RawURLEncoding.EncodeToString(b[:])
	return code, HashClaimCode(code), nil
}

// HashClaimCode returns the stored form of a claim code.
func HashClaimCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}
