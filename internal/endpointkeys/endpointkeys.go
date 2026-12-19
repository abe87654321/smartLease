// Package endpointkeys implements inference endpoint API key lifecycle:
// show-once creation (stored as SHA-256 hash + last4), rotation with an
// overlap window, immediate revocation, metadata listing without secrets, and
// pushing active key hashes to nodes (IMPLEMENTATION.md §6.8, DESIGN.md §3.5).
package endpointkeys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

const (
	// KeyPrefix is the prefix of endpoint API keys.
	KeyPrefix = "qlk_"
	// DefaultOverlap is the rotation overlap window when not specified.
	DefaultOverlap = time.Hour
	// MaxOverlap is the maximum configurable rotation overlap window.
	MaxOverlap = 24 * time.Hour

	keyIDPrefix      = "ek_"
	keyEntropyBytes  = 32
	maxIPAllowPrefix = 16
)

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var (
	// ErrInvalidInput is returned for malformed endpoint key inputs.
	ErrInvalidInput = errors.New("endpointkeys: invalid input")
	// ErrLeaseNotFound is returned when a lease does not exist for the
	// authenticated agent/wallet (also used for foreign ownership to avoid an
	// existence oracle).
	ErrLeaseNotFound = errors.New("endpointkeys: lease not found")
	// ErrAgentNotActive is returned when the lease's agent is frozen/revoked.
	ErrAgentNotActive = errors.New("endpointkeys: agent not active")
	// ErrLeaseNotActive is returned when the lease state does not accept
	// endpoint key issuance (draft/signed/terminating/terminated/failed).
	ErrLeaseNotActive = errors.New("endpointkeys: lease does not accept endpoint keys")
	// ErrKeyNotFound is returned when a key does not exist for the lease.
	ErrKeyNotFound = errors.New("endpointkeys: key not found")
	// ErrIPAllowUnsupported is returned for non-empty IP allow-lists until the
	// node gateway can enforce them with authoritative client IP forwarding
	// (audit M1: never store an allow-list that is not enforced).
	ErrIPAllowUnsupported = errors.New("endpointkeys: ip_allow is not enforced yet")
)

// Key is endpoint key metadata. It never contains the plaintext key or its
// hash.
type Key struct {
	ID        string
	LeaseID   string
	Last4     string
	IPAllow   []netip.Prefix
	CreatedAt time.Time
	ExpiresAt *time.Time
	RevokedAt *time.Time
	Status    string
}

// GeneratedKey is freshly generated endpoint key material. Plaintext exists
// only in the creation response; Hash is what is stored in the database.
type GeneratedKey struct {
	Plaintext string
	Hash      []byte
	Last4     string
}

// LogValue keeps slog from printing the plaintext endpoint key.
func (g GeneratedKey) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("last4", g.Last4),
		slog.Int("hash_bytes", len(g.Hash)),
	)
}

// CreateResult is returned once from key creation/rotation. APIKey is the
// only copy of the plaintext and must never be persisted or logged.
type CreateResult struct {
	Key           Key
	APIKey        string
	URL           string
	Model         string
	RotatedKeyIDs []string
	LeaseStatus   string
}

// LogValue keeps slog from printing the plaintext endpoint key.
func (r CreateResult) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("lease_id", r.Key.LeaseID),
		slog.String("key_id", r.Key.ID),
		slog.String("last4", r.Key.Last4),
		slog.Int("rotated_keys", len(r.RotatedKeyIDs)),
	)
}

// Endpoint is the secret-free endpoint metadata shown by GET endpoint.
type Endpoint struct {
	LeaseID string
	Region  string
	URL     string
	Model   string
	Status  string
	Keys    []Key
}

// GenerateKey generates a new endpoint key for regionID in the format
// qlk_<region>_<32 random bytes base62>, returning the plaintext, SHA-256
// hash and last4.
func GenerateKey(regionID string) (GeneratedKey, error) {
	if _, err := region.DefaultRegistry().Get(regionID); err != nil {
		return GeneratedKey{}, fmt.Errorf("%w: unknown region %q", ErrInvalidInput, regionID)
	}
	raw := make([]byte, keyEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		return GeneratedKey{}, fmt.Errorf("%w: generate key: %v", ErrInvalidInput, err)
	}
	plaintext := KeyPrefix + regionID + "_" + base62Encode(raw)
	if len(plaintext) <= 4 {
		return GeneratedKey{}, fmt.Errorf("%w: generated key too short", ErrInvalidInput)
	}
	sum := sha256.Sum256([]byte(plaintext))
	return GeneratedKey{
		Plaintext: plaintext,
		Hash:      append([]byte(nil), sum[:]...),
		Last4:     plaintext[len(plaintext)-4:],
	}, nil
}

// ComputeStatus returns active, expired, or revoked for key metadata.
func ComputeStatus(revokedAt, expiresAt *time.Time, now time.Time) string {
	if revokedAt != nil {
		return "revoked"
	}
	if expiresAt != nil && !now.Before(*expiresAt) {
		return "expired"
	}
	return "active"
}

// EndpointURL returns the HTTPS endpoint URL for a lease using the configured
// endpoint domain (default ep.ql.example).
func EndpointURL(leaseID, regionID, endpointDomain string) (string, error) {
	domain, err := tunnel.LeaseDomain(leaseID, regionID, endpointDomain)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return "https://" + domain, nil
}

func base62Encode(src []byte) string {
	in := append([]byte(nil), src...)
	var out []byte
	for len(in) > 0 {
		rem := 0
		next := make([]byte, 0, len(in))
		started := false
		for _, b := range in {
			cur := rem*256 + int(b)
			q := cur / 62
			rem = cur % 62
			if q != 0 || started {
				next = append(next, byte(q))
				started = true
			}
		}
		out = append(out, base62Alphabet[rem])
		in = next
	}
	if len(out) == 0 {
		return "0"
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func newKeyID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("endpointkeys: generate key id: %w", err)
	}
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
	return keyIDPrefix + enc, nil
}

func normalizeIPAllow(in []netip.Prefix) ([]netip.Prefix, error) {
	if len(in) > maxIPAllowPrefix {
		return nil, fmt.Errorf("%w: at most %d ip_allow prefixes are allowed", ErrInvalidInput, maxIPAllowPrefix)
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, p := range in {
		if !p.IsValid() {
			return nil, fmt.Errorf("%w: invalid ip_allow prefix", ErrInvalidInput)
		}
		masked := p.Masked()
		key := masked.String()
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: duplicate ip_allow prefix %q", ErrInvalidInput, key)
		}
		seen[key] = struct{}{}
		out = append(out, masked)
	}
	return out, nil
}

func issuableLeaseState(state string) bool {
	switch state {
	case "provisioning", "active", "expiring":
		return true
	default:
		return false
	}
}
