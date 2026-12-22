package security

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/secretenc"
)

var plainColumn = regexp.MustCompile(`(?i)\bsecret_key\b`)

// TestSec_M5_WebhookSecretsEnvelopeEncryptedAtRest pins the audit-M5 invariant:
// the DB schema has no plaintext secret column, the envelope ciphertext never
// contains plaintext, tampering fails closed, and the service refuses to run
// without an explicit encrypter (no plaintext fallback).
func TestSec_M5_WebhookSecretsEnvelopeEncryptedAtRest(t *testing.T) {
	mig := si42Read(t, "db/migrations/0037_webhook_secret_envelope.sql")
	up := strings.ToLower(gooseUpSection(mig))
	for _, want := range []string{
		"drop column secret_key",
		"add column secret_ciphertext bytea not null",
		"add column secret_wrapped_key bytea not null",
		"add column secret_key_id text not null",
		"add column secret_key_version int not null",
	} {
		if !strings.Contains(up, want) {
			t.Errorf("migration 0037 missing %q", want)
		}
	}
	if strings.Contains(up, "add column secret_key ") {
		t.Error("migration 0037 must not add a plaintext secret_key column")
	}
	queries := strings.ToLower(si42Read(t, "db/queries/webhooks.sql"))
	if plainColumn.MatchString(queries) {
		t.Error("webhook queries still reference the plaintext secret_key column")
	}

	id := secretenc.KeyID{ID: "si-m5-key", Version: 1}
	key := make([]byte, secretenc.KeySize)
	for i := range key {
		key[i] = byte(i + 7)
	}
	cipher, err := secretenc.NewLocalKeyCipherFromRing(id, map[secretenc.KeyID][]byte{id: key})
	if err != nil {
		t.Fatal(err)
	}
	const secret = "whsec_SI5_SECRET_PLAINTEXT_1234567890"
	enc, err := cipher.Encrypt(context.Background(), []byte(secret))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(enc.Ciphertext, []byte(secret)) || bytes.Contains(enc.WrappedKey, []byte(secret)) {
		t.Fatal("envelope contains plaintext secret bytes")
	}
	if enc.KeyID != id.ID || enc.KeyVersion != id.Version {
		t.Fatalf("envelope key metadata = %s/%d", enc.KeyID, enc.KeyVersion)
	}
	plain, err := cipher.Decrypt(context.Background(), enc)
	if err != nil || string(plain) != secret {
		t.Fatalf("Decrypt = %q err=%v", plain, err)
	}
	clear(plain)
	tampered := enc
	tampered.Ciphertext = append([]byte(nil), enc.Ciphertext...)
	tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 0x80
	if _, err := cipher.Decrypt(context.Background(), tampered); !errors.Is(err, secretenc.ErrDecryptFailed) {
		t.Fatalf("tampered decrypt err = %v, want ErrDecryptFailed", err)
	}
	if _, err := events.NewWebhookService(&siM5Store{}, events.WebhookConfig{}); !errors.Is(err, events.ErrWebhookSecretEncrypterRequired) {
		t.Fatalf("NewWebhookService without encrypter err = %v, want ErrWebhookSecretEncrypterRequired", err)
	}
	// The local provider requires an explicit dev key file; a missing file and
	// a file without dev_only=true are both rejected.
	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := secretenc.NewLocalFileCipher(missing); err == nil {
		t.Fatal("local key file provider accepted a missing key file")
	}
	notDev := filepath.Join(t.TempDir(), "not-dev.json")
	if err := os.WriteFile(notDev, []byte(`{"dev_only":false,"active_key_id":"k","active_key_version":1,"keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := secretenc.NewLocalFileCipher(notDev); err == nil {
		t.Fatal("local key file provider accepted a non-dev key file")
	}
}

type siM5Store struct{}

func (siM5Store) CreateWebhookSubscription(context.Context, events.WebhookSubscription) (int64, error) {
	return 0, nil
}
func (siM5Store) ListWebhookSubscriptions(context.Context, string) ([]events.WebhookSubscription, error) {
	return nil, nil
}
func (siM5Store) RevokeWebhookSubscription(context.Context, string, string, time.Time) (events.WebhookSubscription, error) {
	return events.WebhookSubscription{}, events.ErrWebhookSubscriptionNotFound
}
func (siM5Store) ListActiveWebhookSubscriptions(context.Context) ([]events.WebhookSubscription, error) {
	return nil, nil
}
func (siM5Store) ListEventsAfterForWebhook(context.Context, string, int64, int) ([]events.Event, error) {
	return nil, nil
}
func (siM5Store) AdvanceWebhookCursorAndEnqueue(context.Context, string, int64, int64, []int64, time.Time) (bool, error) {
	return false, nil
}
func (siM5Store) ListDueWebhookDeliveries(context.Context, time.Time, int) ([]events.WebhookDelivery, error) {
	return nil, nil
}
func (siM5Store) UpdateWebhookDelivery(context.Context, string, int64, int, string, time.Time) error {
	return nil
}
func (siM5Store) ListWebhookSubscriptionsNeedingReencrypt(context.Context, string, int, string, int) ([]events.WebhookSubscription, error) {
	return nil, nil
}
func (siM5Store) UpdateWebhookSubscriptionSecret(context.Context, string, string, int, secretenc.Encrypted) (bool, error) {
	return false, nil
}
func (siM5Store) AuditWebhookDecryptFailure(context.Context, string, time.Time, string) error {
	return nil
}
