// Package approval implements passkey enrollment/login, device-request
// approval and the server-rendered /link approval pages.
package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
)

var (
	// ErrInvalidInput is wrapped by approval form validation errors.
	ErrInvalidInput = errors.New("invalid approval input")
	// ErrDeviceNotPending is returned when the device request is no longer pending.
	ErrDeviceNotPending = errors.New("device request is no longer pending")
	// ErrDeviceExpired is returned when the device request expired.
	ErrDeviceExpired = errors.New("device request expired")
	// ErrWalletNotFound is returned when the wallet does not belong to the user.
	ErrWalletNotFound = errors.New("wallet not found")
	// ErrPasskeyRejected wraps WebAuthn verification failures.
	ErrPasskeyRejected = errors.New("passkey verification failed")
	// ErrRecoveryCodeInvalid is the generic, no-oracle error for an unknown,
	// malformed, already-used or otherwise unusable recovery code.
	ErrRecoveryCodeInvalid = errors.New("recovery code invalid")
	// ErrPasskeyNotFound is returned when a passkey id does not belong to the
	// signed-in user (same answer as unknown; no oracle).
	ErrPasskeyNotFound = errors.New("passkey not found")
	// ErrLastPasskey is returned when removing the only remaining passkey.
	ErrLastPasskey = errors.New("cannot remove the last passkey")
	// ErrRecoveryCodesChanged is returned when recovery codes changed after
	// the owner's fresh-passkey step-up began (expected highest id mismatch).
	ErrRecoveryCodesChanged = errors.New("recovery codes changed")
)

// PasskeyInfo is the non-secret metadata of one user's passkey shown on the
// account Settings page (never public key or credential material).
type PasskeyInfo struct {
	ID        []byte
	CreatedAt time.Time
}

// RecoveryCodeCount is the number of one-time recovery codes issued per
// generation (shown once, stored only as SHA-256 hashes).
const RecoveryCodeCount = 10

// RecoveryCode is the active recovery-code row metadata (never the plaintext).
type RecoveryCode struct {
	ID     int64
	UserID string
}

// RecoveryRegistration is the server state after a valid recovery code
// begins a replacement-passkey registration ceremony.
type RecoveryRegistration struct {
	UserID   string
	CodeID   int64
	Creation *protocol.CredentialCreation
	Session  *webauthn.SessionData
}

var userCodePattern = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)

// User implements webauthn.User backed by the users/passkeys tables.
type User struct {
	ID          string
	Credentials []webauthn.Credential
}

// WebAuthnID returns the stable user handle bytes.
func (u *User) WebAuthnID() []byte { return []byte(u.ID) }

// WebAuthnName returns the passkey account name (users have no email/name in v1).
func (u *User) WebAuthnName() string { return u.ID }

// WebAuthnDisplayName returns the human-palatable account label.
func (u *User) WebAuthnDisplayName() string { return "smartLease user" }

// WebAuthnCredentials returns the user's registered passkeys.
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// Wallet is the subset of a wallet shown on the approval page.
type Wallet struct {
	ID       string
	RegionID string
	Currency string
	Balance  string
	Held     string
}

// ApproveParams is passed to Store.ApproveDeviceRequest atomically.
type ApproveParams struct {
	UserCode      string
	UserID        string
	AgentID       string
	PolicyID      string
	WalletID      string
	Wallet        Wallet
	Scopes        []string
	PolicyBody    []byte
	PolicyHash    [32]byte
	PolicyVersion int
	Now           time.Time
}

// Store is the persistence contract used by the approval service.
type Store interface {
	CreateUserWithPasskey(ctx context.Context, userID string, cred webauthn.Credential, recoveryCodeHashes [][]byte, createdAt time.Time) error
	GetUser(ctx context.Context, userID string) (*User, error)
	UpdatePasskey(ctx context.Context, cred webauthn.Credential) error
	// SetRecoveryCodes atomically revokes the user's unused recovery codes
	// and stores the new hashes (AUTH-X). It never stores plaintext codes.
	SetRecoveryCodes(ctx context.Context, userID string, recoveryCodeHashes [][]byte, now time.Time) error
	// RotateRecoveryCodes checks the highest recovery_codes.id under the user
	// row lock first (expectedHighestID), then performs the same revoke+insert
	// logic as SetRecoveryCodes. A changed id is ErrRecoveryCodesChanged.
	RotateRecoveryCodes(ctx context.Context, userID string, expectedHighestID int64, recoveryCodeHashes [][]byte, now time.Time) error
	// CountUnusedRecoveryCodes returns how many unused recovery codes the user
	// has (plaintext never stored or returned).
	CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error)
	// HighestRecoveryCodeID returns the user's highest recovery_codes.id
	// (0 when none).
	HighestRecoveryCodeID(ctx context.Context, userID string) (int64, error)
	// ListPasskeysForUser returns non-secret passkey metadata for Settings.
	ListPasskeysForUser(ctx context.Context, userID string) ([]PasskeyInfo, error)
	// AddPasskeyForUser stores an additional passkey for an existing user
	// (registration with exclusions) and writes an audit line.
	AddPasskeyForUser(ctx context.Context, userID string, cred webauthn.Credential, now time.Time) error
	// RemovePasskeyForUser locks the user row, refuses removing the last
	// passkey, deletes the matching passkey and writes an audit line.
	RemovePasskeyForUser(ctx context.Context, userID string, passkeyID []byte, now time.Time) error
	// LookupActiveRecoveryCodeByHash returns an unused code's row metadata, or
	// ErrRecoveryCodeInvalid when none matches (no oracle).
	LookupActiveRecoveryCodeByHash(ctx context.Context, codeHash []byte) (RecoveryCode, error)
	// ConsumeRecoveryCodeAndAddPasskey atomically marks one unused code used
	// and adds the new passkey for that user (one winner; reuse fails).
	ConsumeRecoveryCodeAndAddPasskey(ctx context.Context, userID string, codeID int64, cred webauthn.Credential, now time.Time) error
	GetDeviceRequestByUserCode(ctx context.Context, userCode string) (auth.DeviceRequest, error)
	ListWalletsByUser(ctx context.Context, userID string) ([]Wallet, error)
	GetWalletForUser(ctx context.Context, userID, walletID string) (Wallet, error)
	ApproveDeviceRequest(ctx context.Context, params ApproveParams) error
	GetConfirmation(ctx context.Context, confirmationID string) (Confirmation, error)
	ApproveConfirmation(ctx context.Context, params ApproveConfirmationParams) (Confirmation, error)
	ConsumeHumanToken(ctx context.Context, params ConsumeHumanTokenParams) (Confirmation, error)
}

// Config configures the approval/WebAuthn service.
type Config struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
	Now           func() time.Time
	City          func(ip string) string
}

// Service implements passkey ceremonies and device approval.
type Service struct {
	store Store
	cfg   Config
	wa    *webauthn.WebAuthn
}

// NewService validates WebAuthn config and builds the service.
func NewService(store Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("approval: store is required")
	}
	if strings.TrimSpace(cfg.RPID) == "" || len(cfg.RPOrigins) == 0 {
		return nil, errors.New("approval: RPID and RPOrigins are required")
	}
	if cfg.RPDisplayName == "" {
		cfg.RPDisplayName = "smartLease"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.City == nil {
		cfg.City = func(string) string { return "unknown" }
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RPDisplayName,
		RPID:          cfg.RPID,
		RPOrigins:     append([]string(nil), cfg.RPOrigins...),
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("approval: webauthn config: %w", err)
	}
	return &Service{store: store, cfg: cfg, wa: wa}, nil
}

// NewID returns a prefix + 26-char time-sortable random identifier (ULID-like).
func (s *Service) NewID(prefix string) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(s.cfg.Now().UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("approval: generate random id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}

// NewUserID generates a new user identifier.
func (s *Service) NewUserID() (string, error) { return s.NewID("u") }

// Now returns the configured clock.
func (s *Service) Now() time.Time { return s.cfg.Now() }

// ApproximateCity returns the display city for a requesting IP.
func (s *Service) ApproximateCity(ip string) string { return s.cfg.City(ip) }

// StartRegistration begins WebAuthn registration for a new user.
func (s *Service) StartRegistration(userID string) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	if userID == "" || len([]byte(userID)) > 64 {
		return nil, nil, fmt.Errorf("%w: invalid user id", ErrInvalidInput)
	}
	user := &User{ID: userID}
	creation, sd, err := s.wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	return creation, sd, nil
}

// FinishRegistration verifies the create() response, persists the user and
// passkey, and issues the initial one-time recovery codes (AUTH-X). The
// plaintext codes are returned to the caller exactly once; only hashes are
// stored.
func (s *Service) FinishRegistration(ctx context.Context, userID string, sd webauthn.SessionData, r *http.Request) (*webauthn.Credential, []string, error) {
	user := &User{ID: userID}
	cred, err := s.wa.FinishRegistration(user, sd, r)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	codes, hashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, nil, err
	}
	if err := s.store.CreateUserWithPasskey(ctx, userID, *cred, hashes, s.cfg.Now()); err != nil {
		return nil, nil, fmt.Errorf("approval: persist passkey: %w", err)
	}
	return cred, codes, nil
}

// SetRecoveryCodes issues a fresh set of one-time recovery codes for an
// authenticated user, revoking all unused older codes in the same
// transaction. Plaintext is returned once; only hashes are stored.
func (s *Service) SetRecoveryCodes(ctx context.Context, userID string) ([]string, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if _, err := s.store.GetUser(ctx, userID); err != nil {
		return nil, err
	}
	codes, hashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetRecoveryCodes(ctx, userID, hashes, s.cfg.Now()); err != nil {
		return nil, err
	}
	return codes, nil
}

// RotateRecoveryCodes issues fresh recovery codes only if the user's highest
// recovery_codes.id still equals expectedHighestID (checked under the user
// row lock in the store). Plaintext is returned once; only hashes are stored.
func (s *Service) RotateRecoveryCodes(ctx context.Context, userID string, expectedHighestID int64) ([]string, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	if expectedHighestID < 0 {
		return nil, fmt.Errorf("%w: expected id must be non-negative", ErrInvalidInput)
	}
	codes, hashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.store.RotateRecoveryCodes(ctx, userID, expectedHighestID, hashes, s.cfg.Now()); err != nil {
		return nil, err
	}
	return codes, nil
}

// RecoveryCodeState returns the count of unused codes and the current highest
// recovery_codes.id (expected state for the recovery_codes action).
func (s *Service) RecoveryCodeState(ctx context.Context, userID string) (int, int64, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return 0, 0, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	count, err := s.store.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return 0, 0, err
	}
	highest, err := s.store.HighestRecoveryCodeID(ctx, userID)
	if err != nil {
		return 0, 0, err
	}
	return count, highest, nil
}

// ListPasskeys returns the user's non-secret passkey metadata.
func (s *Service) ListPasskeys(ctx context.Context, userID string) ([]PasskeyInfo, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	return s.store.ListPasskeysForUser(ctx, userID)
}

// StartAdditionalPasskeyRegistration begins adding another passkey to an
// existing user, excluding already-registered credentials (C4-04).
func (s *Service) StartAdditionalPasskeyRegistration(ctx context.Context, userID string) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	creation, sd, err := s.wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(user.Credentials).CredentialDescriptors()),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	return creation, sd, nil
}

// FinishAdditionalPasskeyRegistration verifies an additional passkey
// attestation and stores it for the existing user with an audit line.
func (s *Service) FinishAdditionalPasskeyRegistration(ctx context.Context, userID string, sd webauthn.SessionData, r *http.Request) (*webauthn.Credential, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", ErrInvalidInput)
	}
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	cred, err := s.wa.FinishRegistration(user, sd, r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	if err := s.store.AddPasskeyForUser(ctx, userID, *cred, s.cfg.Now()); err != nil {
		return nil, err
	}
	return cred, nil
}

// RemovePasskey removes one passkey owned by userID; the store refuses the
// last passkey and returns ErrPasskeyNotFound for unknown/other-user ids.
func (s *Service) RemovePasskey(ctx context.Context, userID string, passkeyID []byte) error {
	userID = strings.TrimSpace(userID)
	if userID == "" || len(passkeyID) == 0 {
		return ErrPasskeyNotFound
	}
	return s.store.RemovePasskeyForUser(ctx, userID, passkeyID, s.cfg.Now())
}

// recoveryCodeEntropyBytes gives 96 random bits per recovery code (20
// uppercase base32 characters, five groups of four).
const recoveryCodeEntropyBytes = 12

var recoveryCodePattern = regexp.MustCompile(`^QLRC-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$`)

// NormalizeRecoveryCode canonicalizes a human-entered recovery code
// (case-insensitive; spaces/hyphens ignored; the QLRC prefix is optional)
// and reports whether it has the valid shape. It never echoes the value.
func NormalizeRecoveryCode(raw string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '2' && r <= '7':
			b.WriteRune(r)
		case r == '0':
			return "", false
		case r == '1':
			return "", false
		case r == '-', r == ' ', r == '\t':
		default:
			return "", false
		}
	}
	compact := strings.TrimPrefix(b.String(), "QLRC")
	if len(compact) != 20 {
		return "", false
	}
	canonical := "QLRC-" + compact[0:4] + "-" + compact[4:8] + "-" + compact[8:12] + "-" + compact[12:16] + "-" + compact[16:20]
	if !recoveryCodePattern.MatchString(canonical) {
		return "", false
	}
	return canonical, true
}

func generateRecoveryCodes(n int) ([]string, [][]byte, error) {
	if n <= 0 {
		return nil, nil, fmt.Errorf("%w: recovery code count", ErrInvalidInput)
	}
	codes := make([]string, 0, n)
	hashes := make([][]byte, 0, n)
	seen := make(map[string]struct{}, n)
	for len(codes) < n {
		raw := make([]byte, recoveryCodeEntropyBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, fmt.Errorf("approval: generate recovery code: %w", err)
		}
		enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		compact := strings.ToUpper(enc)
		if len(compact) > 20 {
			compact = compact[:20]
		}
		if len(compact) != 20 {
			continue
		}
		canonical, ok := NormalizeRecoveryCode(compact)
		if !ok {
			continue
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		sum := sha256.Sum256([]byte(canonical))
		codes = append(codes, canonical)
		hashes = append(hashes, append([]byte(nil), sum[:]...))
	}
	return codes, hashes, nil
}

// StartRecoveryRegistration validates an unused recovery code and begins a
// WebAuthn registration ceremony for that user's existing account (a
// replacement passkey is added; the code is consumed only at finish).
func (s *Service) StartRecoveryRegistration(ctx context.Context, rawCode string) (RecoveryRegistration, error) {
	canonical, ok := NormalizeRecoveryCode(rawCode)
	if !ok {
		return RecoveryRegistration{}, ErrRecoveryCodeInvalid
	}
	sum := sha256.Sum256([]byte(canonical))
	rc, err := s.store.LookupActiveRecoveryCodeByHash(ctx, sum[:])
	if err != nil {
		if errors.Is(err, ErrRecoveryCodeInvalid) || errors.Is(err, auth.ErrNotFound) {
			return RecoveryRegistration{}, ErrRecoveryCodeInvalid
		}
		return RecoveryRegistration{}, err
	}
	user, err := s.store.GetUser(ctx, rc.UserID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return RecoveryRegistration{}, ErrRecoveryCodeInvalid
		}
		return RecoveryRegistration{}, err
	}
	creation, sd, err := s.wa.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(user.Credentials).CredentialDescriptors()),
	)
	if err != nil {
		return RecoveryRegistration{}, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	return RecoveryRegistration{UserID: rc.UserID, CodeID: rc.ID, Creation: creation, Session: sd}, nil
}

// FinishRecoveryRegistration verifies the replacement passkey attestation and
// atomically consumes the recovery code and stores the new passkey. A used
// or unknown code fails with ErrRecoveryCodeInvalid (no oracle); a failed
// passkey ceremony leaves the code unused.
func (s *Service) FinishRecoveryRegistration(ctx context.Context, userID string, codeID int64, sd webauthn.SessionData, r *http.Request) error {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return ErrRecoveryCodeInvalid
		}
		return err
	}
	cred, err := s.wa.FinishRegistration(user, sd, r)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	if err := s.store.ConsumeRecoveryCodeAndAddPasskey(ctx, userID, codeID, *cred, s.cfg.Now()); err != nil {
		if errors.Is(err, ErrRecoveryCodeInvalid) || errors.Is(err, auth.ErrNotFound) {
			return ErrRecoveryCodeInvalid
		}
		return err
	}
	return nil
}

// StartDiscoverableLogin begins an usernameless passkey login.
func (s *Service) StartDiscoverableLogin() (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	assertion, sd, err := s.wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	return assertion, sd, nil
}

// FinishLogin verifies a discoverable assertion and returns the user ID.
func (s *Service) FinishLogin(ctx context.Context, sd webauthn.SessionData, r *http.Request) (string, error) {
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		if len(userHandle) == 0 || len(userHandle) > 64 {
			return nil, errors.New("invalid user handle")
		}
		return s.store.GetUser(ctx, string(userHandle))
	}
	user, cred, err := s.wa.FinishPasskeyLogin(handler, sd, r)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	u, ok := user.(*User)
	if !ok {
		return "", fmt.Errorf("%w: unexpected user type", ErrPasskeyRejected)
	}
	if err := s.store.UpdatePasskey(ctx, *cred); err != nil {
		return "", fmt.Errorf("approval: update passkey: %w", err)
	}
	return u.ID, nil
}

// StartAssertion begins a non-discoverable assertion for an authenticated user
// (used for the approval step-up).
func (s *Service) StartAssertion(ctx context.Context, userID string) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	if len(user.Credentials) == 0 {
		return nil, nil, fmt.Errorf("%w: user has no passkeys", ErrPasskeyRejected)
	}
	assertion, sd, err := s.wa.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	return assertion, sd, nil
}

// FinishAssertion verifies the approval assertion and updates the passkey record.
func (s *Service) FinishAssertion(ctx context.Context, userID string, sd webauthn.SessionData, r *http.Request) error {
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	cred, err := s.wa.FinishLogin(user, sd, r)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPasskeyRejected, err)
	}
	if err := s.store.UpdatePasskey(ctx, *cred); err != nil {
		return fmt.Errorf("approval: update passkey: %w", err)
	}
	return nil
}

func normalizeUserCode(code string) (string, bool) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !userCodePattern.MatchString(code) {
		return "", false
	}
	return code, true
}

// DeviceForApproval looks up a pending, unexpired device request by user code.
func (s *Service) DeviceForApproval(ctx context.Context, userCode string) (auth.DeviceRequest, error) {
	code, ok := normalizeUserCode(userCode)
	if !ok {
		return auth.DeviceRequest{}, auth.ErrNotFound
	}
	req, err := s.store.GetDeviceRequestByUserCode(ctx, code)
	if err != nil {
		return auth.DeviceRequest{}, err
	}
	if req.Status != auth.StatusPending {
		return auth.DeviceRequest{}, ErrDeviceNotPending
	}
	if !s.cfg.Now().Before(req.ExpiresAt) {
		return auth.DeviceRequest{}, ErrDeviceExpired
	}
	return req, nil
}

// Wallets returns the wallets owned by userID.
func (s *Service) Wallets(ctx context.Context, userID string) ([]Wallet, error) {
	return s.store.ListWalletsByUser(ctx, userID)
}

// ApprovalInput is the raw approval form from /link.
type ApprovalInput struct {
	WalletID               string
	Scopes                 []string
	SpendPerLeaseMax       string
	SpendPerMonthMax       string
	UsagePerLeasePerDayMax string
	MaxConcurrentLeases    int
	RenewalMode            string
	RenewPeriodDays        int
	MaxCostPerRenewal      string
	TopupEnabled           bool
	TopupIfBalanceBelow    string
	TopupMaxTopup          string
}

func parseMoney(value, currency string) (money.Amount, error) {
	return money.Parse(strings.TrimSpace(value), currency)
}

func canonicalCap(name, value, currency string) (string, error) {
	amount, err := parseMoney(value, currency)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrInvalidInput, name, err)
	}
	if amount.IsNegative() {
		return "", fmt.Errorf("%w: %s must not be negative", ErrInvalidInput, name)
	}
	return amount.ValueString(), nil
}

// ValidateApproval checks the device request, wallet ownership, scopes and
// policy values, returning a server-validated PendingApproval.
func (s *Service) ValidateApproval(ctx context.Context, userID, userCode string, in ApprovalInput) (PendingApproval, error) {
	if _, err := s.DeviceForApproval(ctx, userCode); err != nil {
		return PendingApproval{}, err
	}
	code, _ := normalizeUserCode(userCode)
	if strings.TrimSpace(in.WalletID) == "" {
		return PendingApproval{}, fmt.Errorf("%w: wallet is required", ErrInvalidInput)
	}
	wallet, err := s.store.GetWalletForUser(ctx, userID, in.WalletID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) || errors.Is(err, ErrWalletNotFound) {
			return PendingApproval{}, ErrWalletNotFound
		}
		return PendingApproval{}, err
	}
	scopes, err := policy.NormalizeScopes(in.Scopes)
	if err != nil {
		return PendingApproval{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	leaseCap, err := canonicalCap("spend_per_lease_max", in.SpendPerLeaseMax, wallet.Currency)
	if err != nil {
		return PendingApproval{}, err
	}
	monthCap, err := canonicalCap("spend_per_month_max", in.SpendPerMonthMax, wallet.Currency)
	if err != nil {
		return PendingApproval{}, err
	}
	usageCap, err := canonicalCap("usage_per_lease_per_day_max", in.UsagePerLeasePerDayMax, wallet.Currency)
	if err != nil {
		return PendingApproval{}, err
	}
	renewCost, err := canonicalCap("max_cost_per_renewal", in.MaxCostPerRenewal, wallet.Currency)
	if err != nil {
		return PendingApproval{}, err
	}
	if in.MaxConcurrentLeases < 0 {
		return PendingApproval{}, fmt.Errorf("%w: max_concurrent_leases must not be negative", ErrInvalidInput)
	}
	pol := policy.Policy{
		Agent:    "pending",
		Version:  1,
		Currency: wallet.Currency,
		Caps: policy.Caps{
			SpendPerLeaseMax:       leaseCap,
			SpendPerMonthMax:       monthCap,
			UsagePerLeasePerDayMax: usageCap,
			MaxConcurrentLeases:    in.MaxConcurrentLeases,
		},
		Renewal: policy.Renewal{
			Mode:              in.RenewalMode,
			RenewPeriodDays:   in.RenewPeriodDays,
			MaxCostPerRenewal: renewCost,
		},
	}
	if in.TopupEnabled {
		below, err := canonicalCap("topup.if_balance_below", in.TopupIfBalanceBelow, wallet.Currency)
		if err != nil {
			return PendingApproval{}, err
		}
		maxTopup, err := canonicalCap("topup.max_topup", in.TopupMaxTopup, wallet.Currency)
		if err != nil {
			return PendingApproval{}, err
		}
		pol.Topup = &policy.Topup{Enabled: true, IfBalanceBelow: below, MaxTopup: maxTopup}
	}
	if err := pol.Validate(); err != nil {
		return PendingApproval{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return PendingApproval{
		UserCode: code,
		WalletID: wallet.ID,
		Scopes:   scopes,
		Policy:   pol,
	}, nil
}

// ApproveResult is returned after a device request has been approved.
type ApproveResult struct {
	AgentID       string
	PolicyID      string
	WalletID      string
	PolicyVersion int
	Scopes        []string
	PolicyBody    []byte
	PolicyHash    [32]byte
}

// ApproveDevice re-validates the pending request and atomically creates the
// agent and policy v1 and approves the device request.
func (s *Service) ApproveDevice(ctx context.Context, userID string, pa PendingApproval) (ApproveResult, error) {
	code, ok := normalizeUserCode(pa.UserCode)
	if !ok {
		return ApproveResult{}, auth.ErrNotFound
	}
	device, err := s.store.GetDeviceRequestByUserCode(ctx, code)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return ApproveResult{}, ErrDeviceNotPending
		}
		return ApproveResult{}, err
	}
	if device.Status != auth.StatusPending {
		return ApproveResult{}, ErrDeviceNotPending
	}
	now := s.cfg.Now()
	if !now.Before(device.ExpiresAt) {
		return ApproveResult{}, ErrDeviceExpired
	}
	wallet, err := s.store.GetWalletForUser(ctx, userID, pa.WalletID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return ApproveResult{}, ErrWalletNotFound
		}
		return ApproveResult{}, err
	}
	scopes, err := policy.NormalizeScopes(pa.Scopes)
	if err != nil {
		return ApproveResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	agentID, err := s.NewID("ag")
	if err != nil {
		return ApproveResult{}, err
	}
	policyID, err := s.NewID("pol")
	if err != nil {
		return ApproveResult{}, err
	}
	pol := pa.Policy
	pol.Agent = agentID
	pol.Version = 1
	pol.Currency = wallet.Currency
	if err := pol.Validate(); err != nil {
		return ApproveResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		return ApproveResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	params := ApproveParams{
		UserCode:      code,
		UserID:        userID,
		AgentID:       agentID,
		PolicyID:      policyID,
		WalletID:      wallet.ID,
		Wallet:        wallet,
		Scopes:        scopes,
		PolicyBody:    body,
		PolicyHash:    hash,
		PolicyVersion: 1,
		Now:           now,
	}
	if err := s.store.ApproveDeviceRequest(ctx, params); err != nil {
		return ApproveResult{}, err
	}
	return ApproveResult{
		AgentID:       agentID,
		PolicyID:      policyID,
		WalletID:      wallet.ID,
		PolicyVersion: 1,
		Scopes:        scopes,
		PolicyBody:    body,
		PolicyHash:    hash,
	}, nil
}
