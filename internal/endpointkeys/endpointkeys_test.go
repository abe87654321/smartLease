package endpointkeys_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/endpointkeys"
)

func TestGenerateKeyFormatAndUniqueness(t *testing.T) {
	seen := make(map[string]bool)
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	isBase62 := func(s string) bool {
		for _, r := range s {
			if !strings.ContainsRune(alphabet, r) {
				return false
			}
		}
		return true
	}
	for i := 0; i < 100; i++ {
		gen, err := endpointkeys.GenerateKey("cn-gd")
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if !strings.HasPrefix(gen.Plaintext, "qlk_cn-gd_") {
			t.Fatalf("key prefix = %q", gen.Plaintext)
		}
		body := strings.TrimPrefix(gen.Plaintext, "qlk_cn-gd_")
		if len(body) < 40 || len(body) > 44 || !isBase62(body) {
			t.Fatalf("key body = %q (len %d), want base62 of 32 random bytes", body, len(body))
		}
		sum := sha256.Sum256([]byte(gen.Plaintext))
		if !bytes.Equal(gen.Hash, sum[:]) || len(gen.Hash) != sha256.Size {
			t.Fatalf("hash mismatch for %q", gen.Plaintext)
		}
		if gen.Last4 != gen.Plaintext[len(gen.Plaintext)-4:] {
			t.Fatalf("last4 = %q, key = %q", gen.Last4, gen.Plaintext)
		}
		if seen[gen.Plaintext] || seen[hex.EncodeToString(gen.Hash)] {
			t.Fatal("GenerateKey produced duplicate key material")
		}
		seen[gen.Plaintext] = true
		seen[hex.EncodeToString(gen.Hash)] = true
	}
	for _, bad := range []string{"", "zz-nowhere", "CN-GD", "cn gd"} {
		if _, err := endpointkeys.GenerateKey(bad); err == nil {
			t.Errorf("GenerateKey accepted invalid region %q", bad)
		}
	}
}

func TestComputeKeyStatus(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	before := now.Add(-time.Second)
	after := now.Add(time.Second)
	if got := endpointkeys.ComputeStatus(nil, nil, now); got != "active" {
		t.Fatalf("no expiry status = %q", got)
	}
	if got := endpointkeys.ComputeStatus(nil, &after, now); got != "active" {
		t.Fatalf("future expiry status = %q", got)
	}
	if got := endpointkeys.ComputeStatus(nil, &now, now); got != "expired" {
		t.Fatalf("expiry==now status = %q", got)
	}
	if got := endpointkeys.ComputeStatus(nil, &before, now); got != "expired" {
		t.Fatalf("past expiry status = %q", got)
	}
	if got := endpointkeys.ComputeStatus(&before, &after, now); got != "revoked" {
		t.Fatalf("revoked status = %q", got)
	}
}

func TestEndpointURL(t *testing.T) {
	got, err := endpointkeys.EndpointURL("ls_AB12", "cn-gd", "")
	if err != nil || got != "https://ls-ab12.cn-gd.ep.ql.example" {
		t.Fatalf("EndpointURL = %q err=%v", got, err)
	}
	got, err = endpointkeys.EndpointURL("ls_AB12", "us-east", "dev.example.test")
	if err != nil || got != "https://ls-ab12.us-east.dev.example.test" {
		t.Fatalf("EndpointURL custom = %q err=%v", got, err)
	}
	if _, err := endpointkeys.EndpointURL("", "cn-gd", ""); !errors.Is(err, endpointkeys.ErrInvalidInput) {
		t.Fatalf("empty lease error = %v", err)
	}
}

type panicBeginner struct{ calls int }

func (p *panicBeginner) Begin(context.Context) (pgx.Tx, error) {
	p.calls++
	return nil, errors.New("database must not be called for invalid input")
}

func TestCreateAndRevokeValidateInputsBeforeDatabase(t *testing.T) {
	beginner := &panicBeginner{}
	svc, err := endpointkeys.NewService(beginner, endpointkeys.Config{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Second)
	tooLong := 25 * time.Hour
	negative := -time.Second
	maxOverlap := 24 * time.Hour
	prefix := netip.MustParsePrefix("10.0.0.0/8")

	badCreates := []struct {
		name string
		in   endpointkeys.CreateInput
	}{
		{"empty lease", endpointkeys.CreateInput{AgentID: "ag", WalletID: "w"}},
		{"empty agent", endpointkeys.CreateInput{LeaseID: "ls", WalletID: "w"}},
		{"empty wallet", endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag"}},
		{"negative overlap", endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag", WalletID: "w", Overlap: &negative}},
		{"overlap too long", endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag", WalletID: "w", Overlap: &tooLong}},
		{"expired expiry", endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag", WalletID: "w", ExpiresAt: &past}},
		{"invalid prefix", endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag", WalletID: "w", IPAllow: []netip.Prefix{{}}}},
		{"too many prefixes", func() endpointkeys.CreateInput {
			many := make([]netip.Prefix, 17)
			for i := range many {
				many[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24)
			}
			return endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag", WalletID: "w", IPAllow: many}
		}()},
		{"duplicate prefixes", endpointkeys.CreateInput{LeaseID: "ls", AgentID: "ag", WalletID: "w", IPAllow: []netip.Prefix{prefix, prefix}}},
	}
	for _, tc := range badCreates {
		t.Run("create "+tc.name, func(t *testing.T) {
			if _, err := svc.CreateKey(context.Background(), tc.in); !errors.Is(err, endpointkeys.ErrInvalidInput) {
				t.Fatalf("error = %v, want ErrInvalidInput", err)
			}
		})
	}
	if _, err := svc.CreateKey(context.Background(), endpointkeys.CreateInput{
		LeaseID: "ls", AgentID: "ag", WalletID: "w", IPAllow: []netip.Prefix{prefix},
	}); !errors.Is(err, endpointkeys.ErrIPAllowUnsupported) {
		t.Fatalf("valid ip_allow error = %v, want ErrIPAllowUnsupported", err)
	}
	if beginner.calls != 0 {
		t.Fatalf("ip_allow rejection reached database: calls=%d", beginner.calls)
	}
	// Boundary overlap values (0 and 24h) are valid input and reach the DB.
	for _, okOverlap := range []*time.Duration{&maxOverlap, func() *time.Duration { z := time.Duration(0); return &z }()} {
		_, _ = svc.CreateKey(context.Background(), endpointkeys.CreateInput{
			LeaseID: "ls", AgentID: "ag", WalletID: "w", Overlap: okOverlap,
		})
	}
	if beginner.calls != 2 {
		t.Fatalf("database Begin calls = %d, want 2 (only valid boundary inputs reach DB)", beginner.calls)
	}
	if _, err := svc.GetEndpoint(context.Background(), endpointkeys.GetInput{}); !errors.Is(err, endpointkeys.ErrInvalidInput) {
		t.Fatalf("GetEndpoint invalid error = %v", err)
	}
	if _, err := svc.RevokeKey(context.Background(), endpointkeys.RevokeInput{LeaseID: "ls", AgentID: "ag", WalletID: "w"}); !errors.Is(err, endpointkeys.ErrInvalidInput) {
		t.Fatalf("RevokeKey invalid key error = %v", err)
	}
	if beginner.calls != 2 {
		t.Fatalf("invalid read/revoke reached database: calls=%d", beginner.calls)
	}
}

func TestSecretBearingValuesRedactInLogs(t *testing.T) {
	const secret = "qlk_cn-gd_SECRET_VALUE_DO_NOT_LOG_0123456789"
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("test", "generated", endpointkeys.GeneratedKey{Plaintext: secret, Hash: []byte{1}, Last4: "6789"})
	logger.Info("test", "created", endpointkeys.CreateResult{APIKey: secret, Key: endpointkeys.Key{ID: "ek_1"}})
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("slog output leaked endpoint key plaintext: %s", buf.String())
	}
}
