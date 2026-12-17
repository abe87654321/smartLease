package approval

import (
	"errors"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/ql/compute-lease/internal/policy"
)

func TestSessionCodecRoundTripAndTamper(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	codec, err := NewSessionCodec([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	s, err := codec.New()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.CSRF) < 32 {
		t.Fatalf("csrf too short: %q", s.CSRF)
	}
	if !s.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("expiry = %v", s.ExpiresAt)
	}
	s.UserID = "u_test"
	s.PendingCode = "ABCD-2345"
	s.Ceremony = &Ceremony{
		Kind:     CeremonyApprove,
		UserID:   "u_test",
		WebAuthn: &webauthn.SessionData{Challenge: "Y2hhbGxlbmdl"},
		Approve: &PendingApproval{
			UserCode: "ABCD-2345",
			WalletID: "w_1",
			Scopes:   []string{"read", "lease"},
			Policy: policy.Policy{
				Agent: "pending", Version: 1, Currency: "CNY",
				Caps:    policy.Caps{SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00", UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2},
				Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
			},
		},
	}
	encoded, err := codec.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := codec.Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.UserID != s.UserID || got.PendingCode != s.PendingCode || got.Ceremony == nil ||
		got.Ceremony.Kind != CeremonyApprove || got.Ceremony.Approve == nil ||
		got.Ceremony.Approve.WalletID != "w_1" || got.Ceremony.Approve.Policy.Caps.SpendPerLeaseMax != "200.00" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if got.Ceremony.WebAuthn == nil || got.Ceremony.WebAuthn.Challenge != "Y2hhbGxlbmdl" {
		t.Fatalf("webauthn session lost: %+v", got.Ceremony.WebAuthn)
	}

	// Tampering with any part of the payload or signature must fail.
	tampered := []byte(encoded)
	if tampered[0] == 'A' {
		tampered[0] = 'B'
	} else {
		tampered[0] = 'A'
	}
	if _, err := codec.Decode(string(tampered)); err == nil {
		t.Fatal("tampered session accepted")
	}
	if _, err := codec.Decode(encoded + "x"); err == nil {
		t.Fatal("session with appended data accepted")
	}
	other, _ := NewSessionCodec([]byte("another-secret-another-secret-32b"), func() time.Time { return now })
	if _, err := other.Decode(encoded); err == nil {
		t.Fatal("session signed with different secret accepted")
	}

	// Expired session rejected.
	now = now.Add(2 * time.Hour)
	if _, err := codec.Decode(encoded); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired session error = %v, want ErrSessionExpired", err)
	}
}

func TestSessionCodecValidation(t *testing.T) {
	if _, err := NewSessionCodec([]byte("short"), nil); err == nil {
		t.Error("short secret accepted")
	}
	now := time.Now()
	codec, err := NewSessionCodec([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "not-base64!!", "a.b", "e30.", ".c2ln"} {
		if _, err := codec.Decode(bad); !errors.Is(err, ErrInvalidSession) {
			t.Errorf("Decode(%q) error = %v, want ErrInvalidSession", bad, err)
		}
	}
}
