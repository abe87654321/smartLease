package main

import (
	"bytes"

	"github.com/ql/compute-lease/internal/secretenc"
)

func testWebhookSecretCipher() secretenc.Cipher {
	id := secretenc.KeyID{ID: "worker-test-webhook-key", Version: 1}
	cipher, err := secretenc.NewLocalKeyCipherFromRing(id, map[secretenc.KeyID][]byte{
		id: bytes.Repeat([]byte{0x52}, secretenc.KeySize),
	})
	if err != nil {
		panic(err)
	}
	return cipher
}
