package main

import (
	"bytes"

	"github.com/ql/compute-lease/internal/secretenc"
)

func testWebhookSecretEncrypter() secretenc.Encrypter {
	id := secretenc.KeyID{ID: "api-test-webhook-key", Version: 1}
	cipher, err := secretenc.NewLocalKeyCipherFromRing(id, map[secretenc.KeyID][]byte{
		id: bytes.Repeat([]byte{0x31}, secretenc.KeySize),
	})
	if err != nil {
		panic(err)
	}
	return cipher
}
