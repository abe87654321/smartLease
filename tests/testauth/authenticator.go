// Package testauth provides a minimal software WebAuthn authenticator used by
// tests to exercise registration and assertion ceremonies without a browser.
package testauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Authenticator is a virtual ES256 passkey authenticator.
type Authenticator struct {
	RPID         string
	Origin       string
	Key          *ecdsa.PrivateKey
	CredentialID []byte
	SignCount    uint32
}

// New creates a virtual authenticator bound to rpid and origin.
func New(rpid, origin string) (*Authenticator, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	credID := make([]byte, 16)
	if _, err := rand.Read(credID); err != nil {
		return nil, err
	}
	return &Authenticator{
		RPID:         rpid,
		Origin:       origin,
		Key:          key,
		CredentialID: credID,
	}, nil
}

type optionsEnvelope struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

// ParseCreationOptions extracts the challenge and decoded user handle from a
// protocol.CredentialCreation JSON payload.
func ParseCreationOptions(data []byte) (challenge string, userHandle []byte, err error) {
	var env optionsEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return "", nil, err
	}
	if env.PublicKey.Challenge == "" || env.PublicKey.User.ID == "" {
		return "", nil, errors.New("testauth: missing challenge or user id")
	}
	userHandle, err = base64.RawURLEncoding.DecodeString(env.PublicKey.User.ID)
	if err != nil {
		return "", nil, err
	}
	return env.PublicKey.Challenge, userHandle, nil
}

// ParseRequestOptions extracts the challenge from a protocol.CredentialAssertion JSON payload.
func ParseRequestOptions(data []byte) (challenge string, err error) {
	var env optionsEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return "", err
	}
	if env.PublicKey.Challenge == "" {
		return "", errors.New("testauth: missing challenge")
	}
	return env.PublicKey.Challenge, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rpIDHash(rpid string) []byte {
	sum := sha256.Sum256([]byte(rpid))
	return sum[:]
}

// RegistrationResponse builds a WebAuthn create() response for challenge.
func (a *Authenticator) RegistrationResponse(challenge string) ([]byte, error) {
	clientData, err := json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{Type: "webauthn.create", Challenge: challenge, Origin: a.Origin})
	if err != nil {
		return nil, err
	}
	pubBytes, err := a.Key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	if len(pubBytes) != 65 || pubBytes[0] != 4 {
		return nil, errors.New("testauth: unexpected P-256 public key encoding")
	}
	x := append([]byte(nil), pubBytes[1:33]...)
	y := append([]byte(nil), pubBytes[33:65]...)
	coseKey, err := encodeCBOR(map[int]any{
		1:  2,  // kty EC2
		3:  -7, // alg ES256
		-1: 1,  // crv P-256
		-2: x,
		-3: y,
	})
	if err != nil {
		return nil, err
	}
	var authData bytes.Buffer
	authData.Write(rpIDHash(a.RPID))
	// UP | UV | AT
	authData.WriteByte(0x01 | 0x04 | 0x40)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], a.SignCount)
	authData.Write(counter[:])
	authData.Write(make([]byte, 16)) // AAGUID
	var credLen [2]byte
	binary.BigEndian.PutUint16(credLen[:], uint16(len(a.CredentialID)))
	authData.Write(credLen[:])
	authData.Write(a.CredentialID)
	authData.Write(coseKey)

	attObj, err := encodeCBOR(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id":    b64(a.CredentialID),
		"rawId": b64(a.CredentialID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(clientData),
			"attestationObject": b64(attObj),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	})
}

// AssertionResponse builds a WebAuthn get() response for challenge.
func (a *Authenticator) AssertionResponse(challenge string, userHandle []byte) ([]byte, error) {
	a.SignCount++
	clientData, err := json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{Type: "webauthn.get", Challenge: challenge, Origin: a.Origin})
	if err != nil {
		return nil, err
	}
	clientHash := sha256.Sum256(clientData)
	var authData bytes.Buffer
	authData.Write(rpIDHash(a.RPID))
	// UP | UV
	authData.WriteByte(0x01 | 0x04)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], a.SignCount)
	authData.Write(counter[:])

	toSign := append(append([]byte(nil), authData.Bytes()...), clientHash[:]...)
	digest := sha256.Sum256(toSign)
	sig, err := ecdsa.SignASN1(rand.Reader, a.Key, digest[:])
	if err != nil {
		return nil, err
	}
	resp := map[string]any{
		"authenticatorData": b64(authData.Bytes()),
		"clientDataJSON":    b64(clientData),
		"signature":         b64(sig),
	}
	if len(userHandle) > 0 {
		resp["userHandle"] = b64(userHandle)
	}
	return json.Marshal(map[string]any{
		"id":                     b64(a.CredentialID),
		"rawId":                  b64(a.CredentialID),
		"type":                   "public-key",
		"response":               resp,
		"clientExtensionResults": map[string]any{},
	})
}

func encodeCBOR(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCBOR(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCBOR(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case int:
		if val >= 0 {
			writeHead(buf, 0, uint64(val))
		} else {
			writeHead(buf, 1, uint64(-1-val))
		}
		return nil
	case string:
		writeHead(buf, 3, uint64(len(val)))
		buf.WriteString(val)
		return nil
	case []byte:
		writeHead(buf, 2, uint64(len(val)))
		buf.Write(val)
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		writeHead(buf, 5, uint64(len(keys)))
		for _, k := range keys {
			if err := writeCBOR(buf, k); err != nil {
				return err
			}
			if err := writeCBOR(buf, val[k]); err != nil {
				return err
			}
		}
		return nil
	case map[int]any:
		keys := make([]int, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		writeHead(buf, 5, uint64(len(keys)))
		for _, k := range keys {
			if err := writeCBOR(buf, k); err != nil {
				return err
			}
			if err := writeCBOR(buf, val[k]); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("testauth: unsupported CBOR type %T", v)
	}
}

func writeHead(buf *bytes.Buffer, major byte, n uint64) {
	base := major << 5
	switch {
	case n < 24:
		buf.WriteByte(base | byte(n))
	case n < 1<<8:
		buf.WriteByte(base | 24)
		buf.WriteByte(byte(n))
	case n < 1<<16:
		buf.WriteByte(base | 25)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		buf.Write(b[:])
	case n < 1<<32:
		buf.WriteByte(base | 26)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		buf.Write(b[:])
	default:
		buf.WriteByte(base | 27)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		buf.Write(b[:])
	}
}
