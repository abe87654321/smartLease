// Package auth implements the RFC 8628 device authorization flow, agent
// request signature verification, and opaque token issuance.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/skip2/go-qrcode"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/policy"
)

// Device request statuses (db/migrations/0001_initial.sql).
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
	StatusConsumed = "consumed"
)

var (
	// ErrNotFound is returned by stores when a row does not exist.
	ErrNotFound = errors.New("not found")
	// ErrUserCodeCollision is returned when a generated user_code is taken.
	ErrUserCodeCollision = errors.New("user code collision")
	// ErrDeviceUnavailable is returned when a device request can no longer be
	// consumed for token issuance.
	ErrDeviceUnavailable = errors.New("device unavailable")
	// ErrRefreshReuse is returned when an already-used refresh token is
	// presented; the store freezes the agent, revokes the family and emits
	// the agent.frozen event in the same transaction.
	ErrRefreshReuse = errors.New("refresh token reuse")
	// ErrTokenExpired is returned when a refresh token is past its expiry.
	ErrTokenExpired = errors.New("token expired")
	// ErrAgentFrozen is returned when the agent is frozen.
	ErrAgentFrozen = errors.New("agent frozen")
	// ErrAgentRevoked is returned when the agent is revoked.
	ErrAgentRevoked = errors.New("agent revoked")
)

// RefreshTokenRecord is the persisted refresh token joined with its agent.
type RefreshTokenRecord struct {
	TokenHash   []byte
	AgentID     string
	FamilyID    string
	UsedAt      *time.Time
	ExpiresAt   time.Time
	Scopes      []string
	AgentPubkey []byte
	AgentStatus string
}

// RotateParams carries the hashes and expiries for one refresh rotation.
type RotateParams struct {
	TokenHash        []byte
	Now              time.Time
	AccessTokenHash  []byte
	RefreshTokenHash []byte
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

// AgentSummary is the wallet-scoped agent view returned by GET /v1/auth/agents.
type AgentSummary struct {
	ID          string
	WalletID    string
	DisplayName string
	KeyFP       string
	Status      string
	Scopes      []string
	CreatedAt   time.Time
	RevokedAt   *time.Time
}

// DeviceRequest is the persisted device authorization record.
type DeviceRequest struct {
	DeviceCodeHash []byte
	UserCode       string
	AgentName      string
	AgentPubkey    []byte
	RequesterIP    string
	Status         string
	AgentID        string
	Scopes         []string
	ExpiresAt      time.Time
	CreatedAt      time.Time
}

// CompleteParams carries the values needed to consume an approved device
// request and persist the issued token hashes.
type CompleteParams struct {
	DeviceCodeHash   []byte
	Now              time.Time
	AccessTokenHash  []byte
	RefreshTokenHash []byte
	RefreshFamilyID  string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

// Completion is returned after a device request has been consumed.
type Completion struct {
	AgentID       string
	Scopes        []string
	PolicyVersion int
	PolicyBody    []byte
}

// Store is the persistence contract used by the service.
type Store interface {
	TokenStore
	InsertDeviceRequest(ctx context.Context, req DeviceRequest) error
	GetDeviceRequestByCodeHash(ctx context.Context, hash []byte) (DeviceRequest, error)
	MarkDeviceRequestExpired(ctx context.Context, hash []byte) error
	CompleteDeviceAuthorization(ctx context.Context, params CompleteParams) (Completion, error)
	GetRefreshTokenByHash(ctx context.Context, hash []byte) (RefreshTokenRecord, error)
	RotateRefreshToken(ctx context.Context, params RotateParams) (Completion, error)
	ListAgentsByWallet(ctx context.Context, walletID string) ([]AgentSummary, error)
	RevokeAgent(ctx context.Context, walletID, agentID string, now time.Time) error
}

// Config configures the auth service. Zero durations/interval use defaults.
type Config struct {
	AppBaseURL string
	// APIHost is the configured public API authority (host or host:port) that
	// host-bound request signatures are verified against. When empty it defaults
	// to the host of AppBaseURL; production should set PUBLIC_API_HOST
	// explicitly when the API host differs from the approval page host.
	APIHost      string
	Now          func() time.Time
	DeviceTTL    time.Duration
	AccessTTL    time.Duration
	RefreshTTL   time.Duration
	PollInterval int
}

// Service implements device authorization and token polling.
type Service struct {
	store Store
	cfg   Config
}

// NewService validates config and builds the service.
func NewService(store Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("auth: store is required")
	}
	u, err := url.Parse(cfg.AppBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("auth: AppBaseURL must be an absolute http(s) URL")
	}
	cfg.AppBaseURL = strings.TrimRight(cfg.AppBaseURL, "/")
	cfg.APIHost = NormalizeHost(cfg.APIHost)
	if cfg.APIHost == "" {
		cfg.APIHost = NormalizeHost(u.Host)
	}
	if !ValidHost(cfg.APIHost) {
		return nil, fmt.Errorf("auth: APIHost must be a bare host or host:port without scheme or path")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.DeviceTTL <= 0 {
		cfg.DeviceTTL = 10 * time.Minute
	}
	if cfg.AccessTTL <= 0 {
		cfg.AccessTTL = time.Hour
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 90 * 24 * time.Hour
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5
	}
	return &Service{store: store, cfg: cfg}, nil
}

// StartResult is returned by POST /v1/oauth/device.
type StartResult struct {
	DeviceCode      string
	UserCode        string
	VerificationURI string
	QR              string
	Interval        int
	ExpiresIn       int
}

// TokenGrant is the result of a successful token poll.
type TokenGrant struct {
	AgentID       string
	AccessToken   string
	RefreshToken  string
	ExpiresIn     int
	Scopes        []string
	PolicyVersion int
	Policy        policy.Policy
}

// PollResult is either pending or an issued token grant.
type PollResult struct {
	Pending  bool
	Interval int
	Token    *TokenGrant
}

func invalid(detail string) apierr.Error {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = http.StatusBadRequest
	return e
}

func internalErr() apierr.Error {
	return apierr.New(apierr.CodeInternal, apierr.InternalDetail)
}

func expiredErr() apierr.Error {
	e := apierr.New(apierr.CodeConfirmationExpired, "device code expired")
	e.HTTP = http.StatusBadRequest
	return e
}

func noLongerValidErr() apierr.Error {
	e := apierr.New(apierr.CodeUnauthenticated, "device authorization is no longer valid")
	e.HTTP = http.StatusBadRequest
	return e
}

// StartDevice validates the binding request, persists it, and returns the
// RFC 8628 device authorization response including a QR PNG data URL.
func (s *Service) StartDevice(ctx context.Context, agentName, agentPubkey, requesterIP string) (StartResult, error) {
	if !utf8.ValidString(agentName) || strings.TrimSpace(agentName) == "" {
		return StartResult{}, invalid("agent_name is required")
	}
	if utf8.RuneCountInString(agentName) > 120 {
		return StartResult{}, invalid("agent_name is too long")
	}
	for _, r := range agentName {
		if unicode.IsControl(r) {
			return StartResult{}, invalid("agent_name contains control characters")
		}
	}
	pub, err := base64.RawURLEncoding.DecodeString(agentPubkey)
	if err != nil || len(pub) != 32 {
		return StartResult{}, invalid("agent_pubkey must be a base64url-encoded 32-byte Ed25519 key")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(requesterIP))
	if err != nil {
		return StartResult{}, invalid("requester_ip must be a valid IP address")
	}

	deviceCode, err := randomToken("", 32)
	if err != nil {
		return StartResult{}, internalErr()
	}
	codeHash := sha256.Sum256([]byte(deviceCode))
	verifyURI := s.cfg.AppBaseURL + "/link"
	png, err := qrcode.Encode(verifyURI, qrcode.Medium, 256)
	if err != nil {
		return StartResult{}, internalErr()
	}
	qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)

	now := s.cfg.Now()
	var userCode string
	inserted := false
	for attempt := 0; attempt < 5; attempt++ {
		userCode, err = GenerateUserCode()
		if err != nil {
			return StartResult{}, internalErr()
		}
		req := DeviceRequest{
			DeviceCodeHash: codeHash[:],
			UserCode:       userCode,
			AgentName:      agentName,
			AgentPubkey:    append([]byte(nil), pub...),
			RequesterIP:    ip.String(),
			Status:         StatusPending,
			ExpiresAt:      now.Add(s.cfg.DeviceTTL),
			CreatedAt:      now,
		}
		err = s.store.InsertDeviceRequest(ctx, req)
		if err == nil {
			inserted = true
			break
		}
		if !errors.Is(err, ErrUserCodeCollision) {
			return StartResult{}, internalErr()
		}
	}
	if !inserted {
		return StartResult{}, internalErr()
	}

	return StartResult{
		DeviceCode:      deviceCode,
		UserCode:        userCode,
		VerificationURI: verifyURI,
		QR:              qrDataURL,
		Interval:        s.cfg.PollInterval,
		ExpiresIn:       int(s.cfg.DeviceTTL / time.Second),
	}, nil
}

const userCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// GenerateUserCode returns an RFC 8628 user code formatted XXXX-XXXX,
// avoiding visually ambiguous characters.
func GenerateUserCode() (string, error) {
	var b strings.Builder
	b.Grow(9)
	for i := 0; i < 8; i++ {
		if i == 4 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(userCodeAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(userCodeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

func randomToken(prefix string, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// KeyFingerprint returns the human-comparable key fingerprint shown on the
// approval page: "ed25519:" followed by the last 8 hex chars of SHA-256(pub).
func KeyFingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[len(sum)-4:])
}

// PollToken verifies the agent signature and nonce, then returns pending or
// issues a token pair once the device request has been approved.
func (s *Service) PollToken(ctx context.Context, deviceCode string, body []byte, signatureHeader string) (PollResult, error) {
	if strings.TrimSpace(deviceCode) == "" {
		return PollResult{}, invalid("device_code is required")
	}
	hash := sha256.Sum256([]byte(deviceCode))
	req, err := s.store.GetDeviceRequestByCodeHash(ctx, hash[:])
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return PollResult{}, apierr.New(apierr.CodeUnauthenticated, "invalid device code")
		}
		return PollResult{}, internalErr()
	}
	now := s.cfg.Now()
	sig, err := VerifyRequestSignature(req.AgentPubkey, s.cfg.APIHost, http.MethodPost, "/v1/oauth/token", body, "", signatureHeader, now)
	if err != nil {
		return PollResult{}, err
	}
	pubHash := sha256.Sum256(req.AgentPubkey)
	inserted, err := s.store.InsertNonce(ctx, "device:"+hex.EncodeToString(pubHash[:]), sig.Nonce, now)
	if err != nil {
		return PollResult{}, internalErr()
	}
	if !inserted {
		return PollResult{}, apierr.New(apierr.CodeReplayedRequest, "request nonce already used")
	}

	if req.Status == StatusExpired || now.After(req.ExpiresAt) || now.Equal(req.ExpiresAt) {
		if req.Status == StatusPending {
			if err := s.store.MarkDeviceRequestExpired(ctx, hash[:]); err != nil && !errors.Is(err, ErrNotFound) {
				return PollResult{}, internalErr()
			}
		}
		return PollResult{}, expiredErr()
	}

	switch req.Status {
	case StatusPending:
		return PollResult{Pending: true, Interval: s.cfg.PollInterval}, nil
	case StatusDenied:
		return PollResult{}, apierr.New(apierr.CodeHumanApprovalRequired, "binding was denied")
	case StatusApproved:
		accessPlain, err := randomToken("qla_", 32)
		if err != nil {
			return PollResult{}, internalErr()
		}
		refreshPlain, err := randomToken("qlr_", 32)
		if err != nil {
			return PollResult{}, internalErr()
		}
		familyID, err := randomToken("rf_", 16)
		if err != nil {
			return PollResult{}, internalErr()
		}
		accessHash := sha256.Sum256([]byte(accessPlain))
		refreshHash := sha256.Sum256([]byte(refreshPlain))
		completion, err := s.store.CompleteDeviceAuthorization(ctx, CompleteParams{
			DeviceCodeHash:   hash[:],
			Now:              now,
			AccessTokenHash:  accessHash[:],
			RefreshTokenHash: refreshHash[:],
			RefreshFamilyID:  familyID,
			AccessExpiresAt:  now.Add(s.cfg.AccessTTL),
			RefreshExpiresAt: now.Add(s.cfg.RefreshTTL),
		})
		if err != nil {
			if errors.Is(err, ErrDeviceUnavailable) {
				return PollResult{}, noLongerValidErr()
			}
			return PollResult{}, internalErr()
		}
		pol, err := policy.Parse(completion.PolicyBody)
		if err != nil {
			return PollResult{}, internalErr()
		}
		scopes := append([]string(nil), completion.Scopes...)
		if scopes == nil {
			scopes = []string{}
		}
		return PollResult{Token: &TokenGrant{
			AgentID:       completion.AgentID,
			AccessToken:   accessPlain,
			RefreshToken:  refreshPlain,
			ExpiresIn:     int(s.cfg.AccessTTL / time.Second),
			Scopes:        scopes,
			PolicyVersion: completion.PolicyVersion,
			Policy:        pol,
		}}, nil
	default:
		return PollResult{}, noLongerValidErr()
	}
}

// RefreshToken verifies the agent signature and nonce, then rotates the
// single-use refresh token. Reuse of an already-used token freezes the agent
// and revokes the whole token family (SI-8).
func (s *Service) RefreshToken(ctx context.Context, refreshToken string, body []byte, signatureHeader string) (TokenGrant, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return TokenGrant{}, invalid("refresh_token is required")
	}
	hash := sha256.Sum256([]byte(refreshToken))
	rec, err := s.store.GetRefreshTokenByHash(ctx, hash[:])
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TokenGrant{}, apierr.New(apierr.CodeUnauthenticated, "invalid refresh token")
		}
		return TokenGrant{}, internalErr()
	}
	now := s.cfg.Now()
	sig, err := VerifyRequestSignature(rec.AgentPubkey, s.cfg.APIHost, http.MethodPost, "/v1/oauth/refresh", body, "", signatureHeader, now)
	if err != nil {
		return TokenGrant{}, err
	}
	if sig.Agent != rec.AgentID {
		return TokenGrant{}, invalidSignature("signature agent does not match refresh token")
	}
	inserted, err := s.store.InsertNonce(ctx, rec.AgentID, sig.Nonce, now)
	if err != nil {
		return TokenGrant{}, internalErr()
	}
	if !inserted {
		return TokenGrant{}, apierr.New(apierr.CodeReplayedRequest, "request nonce already used")
	}
	accessPlain, err := randomToken("qla_", 32)
	if err != nil {
		return TokenGrant{}, internalErr()
	}
	refreshPlain, err := randomToken("qlr_", 32)
	if err != nil {
		return TokenGrant{}, internalErr()
	}
	accessHash := sha256.Sum256([]byte(accessPlain))
	refreshHash := sha256.Sum256([]byte(refreshPlain))
	completion, err := s.store.RotateRefreshToken(ctx, RotateParams{
		TokenHash:        hash[:],
		Now:              now,
		AccessTokenHash:  accessHash[:],
		RefreshTokenHash: refreshHash[:],
		AccessExpiresAt:  now.Add(s.cfg.AccessTTL),
		RefreshExpiresAt: now.Add(s.cfg.RefreshTTL),
	})
	if err != nil {
		const rebind = "run `butler auth login` to re-bind this agent"
		switch {
		case errors.Is(err, ErrRefreshReuse):
			return TokenGrant{}, apierr.New(apierr.CodeAgentFrozen, "refresh token reuse detected; agent frozen", rebind)
		case errors.Is(err, ErrAgentFrozen):
			return TokenGrant{}, apierr.New(apierr.CodeAgentFrozen, "agent is frozen", rebind)
		case errors.Is(err, ErrAgentRevoked):
			return TokenGrant{}, apierr.New(apierr.CodeAgentRevoked, "agent is revoked", rebind)
		case errors.Is(err, ErrTokenExpired):
			return TokenGrant{}, apierr.New(apierr.CodeTokenExpired, "refresh token expired")
		case errors.Is(err, ErrNotFound):
			return TokenGrant{}, apierr.New(apierr.CodeUnauthenticated, "invalid refresh token")
		default:
			return TokenGrant{}, internalErr()
		}
	}
	pol, err := policy.Parse(completion.PolicyBody)
	if err != nil {
		return TokenGrant{}, internalErr()
	}
	scopes := append([]string(nil), completion.Scopes...)
	if scopes == nil {
		scopes = []string{}
	}
	return TokenGrant{
		AgentID:       completion.AgentID,
		AccessToken:   accessPlain,
		RefreshToken:  refreshPlain,
		ExpiresIn:     int(s.cfg.AccessTTL / time.Second),
		Scopes:        scopes,
		PolicyVersion: completion.PolicyVersion,
		Policy:        pol,
	}, nil
}

// ListAgents returns all agents bound to the wallet.
func (s *Service) ListAgents(ctx context.Context, walletID string) ([]AgentSummary, error) {
	if strings.TrimSpace(walletID) == "" {
		return nil, apierr.New(apierr.CodeUnauthenticated, "wallet not resolved")
	}
	agents, err := s.store.ListAgentsByWallet(ctx, walletID)
	if err != nil {
		return nil, internalErr()
	}
	return agents, nil
}

// RevokeAgent revokes an agent bound to the wallet. Revocation is immediate
// and idempotent.
func (s *Service) RevokeAgent(ctx context.Context, walletID, agentID string) error {
	if strings.TrimSpace(walletID) == "" {
		return apierr.New(apierr.CodeUnauthenticated, "wallet not resolved")
	}
	if strings.TrimSpace(agentID) == "" || len(agentID) > 128 {
		return invalid("agent id is required")
	}
	if err := s.store.RevokeAgent(ctx, walletID, agentID, s.cfg.Now()); err != nil {
		if errors.Is(err, ErrNotFound) {
			e := apierr.New(apierr.CodeInternal, "agent not found")
			e.HTTP = http.StatusNotFound
			return e
		}
		return internalErr()
	}
	return nil
}
