package butler

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ql/compute-lease/api"
)

// Credentials are the locally stored agent key and token pair.
type Credentials struct {
	AgentID string `json:"agent_id"`
	// APIOrigin binds these credentials to the API origin (scheme://host) they
	// were issued for. Requests are refused for any other origin so a signed
	// request captured by a hostile mirror cannot be replayed against the real
	// API (audit H1).
	APIOrigin       string    `json:"api_origin,omitempty"`
	AgentName       string    `json:"agent_name,omitempty"`
	PrivateKeySeed  string    `json:"private_key_seed"`
	AccessToken     string    `json:"access_token"`
	RefreshToken    string    `json:"refresh_token"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	Scopes          []string  `json:"scopes,omitempty"`
	Caps            *api.Caps `json:"caps,omitempty"`
	PolicyVersion   int       `json:"policy_version,omitempty"`
}

func (c Credentials) privateKey() (ed25519.PrivateKey, error) {
	seed, err := base64.RawURLEncoding.DecodeString(c.PrivateKeySeed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("butler: stored private key is invalid")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func newCredentials(agentName string, priv ed25519.PrivateKey, tok *api.TokenResponse, now time.Time, apiOrigin string) Credentials {
	c := Credentials{
		AgentID:         tok.AgentId,
		APIOrigin:       apiOrigin,
		AgentName:       agentName,
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     tok.AccessToken,
		RefreshToken:    tok.RefreshToken,
		AccessExpiresAt: now.Add(time.Duration(tok.ExpiresIn) * time.Second),
		Scopes:          append([]string(nil), tok.Scopes...),
		PolicyVersion:   tok.PolicyVersion,
	}
	caps := tok.Caps
	c.Caps = &caps
	return c
}

func (c Credentials) needsRefresh(now time.Time) bool {
	if c.RefreshToken == "" {
		return false
	}
	return !now.Before(c.AccessExpiresAt.Add(-30 * time.Second))
}

const (
	currentAccountPrefix = "agent:"
	currentPointer       = "current"
)

func saveCredentials(store SecretStore, creds Credentials) error {
	data, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	if err := store.Set(currentAccountPrefix+creds.AgentID, string(data)); err != nil {
		return fmt.Errorf("butler: store credentials: %w", err)
	}
	if err := store.Set(currentPointer, creds.AgentID); err != nil {
		return fmt.Errorf("butler: store current agent: %w", err)
	}
	return nil
}

func loadCredentialsByID(store SecretStore, agentID string) (Credentials, error) {
	raw, err := store.Get(currentAccountPrefix + agentID)
	if err != nil {
		if errors.Is(err, ErrSecretNotFound) {
			return Credentials{}, errors.New("not logged in; run `butler auth login` first")
		}
		return Credentials{}, err
	}
	var creds Credentials
	if err := json.Unmarshal([]byte(raw), &creds); err != nil {
		return Credentials{}, errors.New("butler: stored credentials are corrupt")
	}
	if creds.AgentID == "" || creds.PrivateKeySeed == "" {
		return Credentials{}, errors.New("butler: stored credentials are corrupt")
	}
	return creds, nil
}

func loadCurrentCredentials(store SecretStore) (Credentials, error) {
	agentID, err := store.Get(currentPointer)
	if err != nil {
		if errors.Is(err, ErrSecretNotFound) {
			return Credentials{}, errors.New("not logged in; run `butler auth login` first")
		}
		return Credentials{}, err
	}
	return loadCredentialsByID(store, agentID)
}
