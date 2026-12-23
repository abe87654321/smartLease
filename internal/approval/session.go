package approval

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/internal/policy"
)

// CookieName is the signed approval-web session cookie.
const CookieName = "ql_session"

// SessionTTL is the lifetime of an approval-web session cookie.
const SessionTTL = time.Hour

var (
	// ErrInvalidSession is returned for missing, malformed or tampered cookies.
	ErrInvalidSession = errors.New("invalid session")
	// ErrSessionExpired is returned for expired session cookies.
	ErrSessionExpired = errors.New("session expired")
)

const (
	CeremonyRegister       = "register"
	CeremonyLogin          = "login"
	CeremonyRecover        = "recover"
	CeremonyApprove        = "approve"
	CeremonyConfirmLogin   = "confirm_login"
	CeremonyConfirmApprove = "confirm_approve"
	// CeremonyConsoleAction is the B3-09 admin console step-up: a passkey
	// assertion bound to ONE audited admin action (deny/suspend/dispute/
	// shorten). The action's params are carried in the ceremony so the
	// finish step runs exactly the server-validated begin choice.
	CeremonyConsoleAction = "console_action"
	// CeremonyAccountLogin is the customer account console sign-in ceremony
	// (C1-01): a discoverable passkey assertion that needs no pending device
	// code and is never interchangeable with the /link login ceremony.
	CeremonyAccountLogin = "account_login"
	// CeremonyAccountAction is the customer account console fresh-passkey
	// step-up for a settings change (C4-02..C4-04): limits, disconnect,
	// passkey add/remove, recovery codes. The validated form values and
	// expected state live in the signed session ceremony; finish runs them.
	CeremonyAccountAction = "account_action"
	// CeremonyAccountPasskeyAdd is the second step of account action
	// passkey_add: a registration ceremony for the same signed-in user after
	// the fresh passkey assertion succeeded.
	CeremonyAccountPasskeyAdd = "account_passkey_add"
	// CeremonyRecoveryCodes is the legacy /link fresh-passkey step-up in
	// front of POST /link/recovery/codes.
	CeremonyRecoveryCodes = "recovery_codes"
)

// Account console action names (section 6.2 step-up targets).
const (
	AccountActionLimits        = "limits"
	AccountActionDisconnect    = "disconnect"
	AccountActionPasskeyRemove = "passkey_remove"
	AccountActionPasskeyAdd    = "passkey_add"
	AccountActionRecoveryCodes = "recovery_codes"
)

// Session is the signed stateless state of the approval web flow.
type Session struct {
	UserID      string    `json:"u,omitempty"`
	CSRF        string    `json:"c"`
	PendingCode string    `json:"p,omitempty"`
	Ceremony    *Ceremony `json:"y,omitempty"`
	ExpiresAt   time.Time `json:"e"`
}

// Ceremony holds a WebAuthn ceremony in progress and any server-side approval
// choices bound to it.
type Ceremony struct {
	Kind       string                `json:"k"`
	UserID     string                `json:"u,omitempty"`
	RecoveryID int64                 `json:"r,omitempty"`
	WebAuthn   *webauthn.SessionData `json:"w,omitempty"`
	Approve    *PendingApproval      `json:"a,omitempty"`
	ConfirmID  string                `json:"i,omitempty"`
	// Console is the B3-09 admin console action bound to the console_action
	// ceremony (nil for the other kinds).
	Console *PendingConsoleAction `json:"n,omitempty"`
	// Account is the C4 customer console action bound to the account_action
	// ceremony (nil for other kinds).
	Account *PendingAccountAction `json:"q,omitempty"`

	// RecoveryHighestID is the expected recovery_codes.id for the legacy
	// /link recovery-codes fresh-passkey ceremony.
	RecoveryHighestID int64 `json:"h,omitempty"`
	// PasskeyAddExpiresAt is the explicit 5-minute expiry of the second
	// registration ceremony of account action passkey_add.
	PasskeyAddExpiresAt time.Time `json:"x,omitempty"`
}

// PendingAccountAction is the server-validated customer console settings
// change bound to the account_action step-up ceremony (section 6.2). Finish
// runs these values from the signed session, never values sent with finish.
// The cookie is readable by its owner and never carries recovery codes or
// tokens.
type PendingAccountAction struct {
	Action                 string `json:"a"`
	AgentID                string `json:"g,omitempty"`
	ExpectedVersion        int    `json:"v,omitempty"`
	SpendPerMonthMax       string `json:"m,omitempty"`
	SpendPerLeaseMax       string `json:"l,omitempty"`
	UsagePerLeasePerDayMax string `json:"d,omitempty"`
	MaxConcurrentLeases    int    `json:"c,omitempty"`
	RenewalMode            string `json:"r,omitempty"`
	PasskeyID              string `json:"p,omitempty"`
	RecoveryHighestID      int64  `json:"h,omitempty"`
}

// PendingConsoleAction is the server-validated admin console action bound to
// the console_action step-up ceremony (B3-09). Exactly one of the action's
// fields is set, matching Action. The finish step re-validates the ceremony
// (kind/user/action) before running it, so a client cannot swap the target.
type PendingConsoleAction struct {
	// Action is one of ConsoleActionDeny / ConsoleActionSuspend /
	// ConsoleActionDispute / ConsoleActionShorten.
	Action string `json:"a"`
	// Confirmation (Action=deny): the lessor_onboarding confirmation id.
	Confirmation string `json:"c,omitempty"`
	// LessorUserID (Action=suspend): the lessor to suspend.
	LessorUserID string `json:"l,omitempty"`
	// NodeID (Action=shorten): the node whose retirement is shortened.
	NodeID string `json:"n,omitempty"`
	// Days (Action=shorten): whole days from now for the new effective time.
	Days int `json:"d,omitempty"`
	// Dispute (Action=dispute): the dispute's dedupe ref + owner + note.
	DisputeRefID   string `json:"r,omitempty"`
	DisputeOwnerID string `json:"o,omitempty"`
	DisputeNodeID  string `json:"m,omitempty"`
	DisputeNote    string `json:"note,omitempty"`
	// Maintenance (Action=maintenance): region + announced window bounds.
	MaintenanceRegion string    `json:"rg,omitempty"`
	MaintenanceStart  time.Time `json:"ms,omitempty"`
	MaintenanceEnd    time.Time `json:"me,omitempty"`
}

// PendingApproval is the server-validated approval form bound to the approval
// assertion ceremony.
type PendingApproval struct {
	UserCode string        `json:"c"`
	WalletID string        `json:"w"`
	Scopes   []string      `json:"s"`
	Policy   policy.Policy `json:"p"`
}

// SessionCodec signs and verifies session cookies with HMAC-SHA256.
type SessionCodec struct {
	secret []byte
	now    func() time.Time
}

// NewSessionCodec requires a secret of at least 32 bytes.
func NewSessionCodec(secret []byte, now func() time.Time) (*SessionCodec, error) {
	if len(secret) < 32 {
		return nil, errors.New("approval: session secret must be at least 32 bytes")
	}
	if now == nil {
		now = time.Now
	}
	return &SessionCodec{secret: append([]byte(nil), secret...), now: now}, nil
}

func randomURL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// New creates an anonymous session with a fresh CSRF token.
func (c *SessionCodec) New() (*Session, error) {
	csrf, err := randomURL(32)
	if err != nil {
		return nil, err
	}
	return &Session{
		CSRF:      csrf,
		ExpiresAt: c.now().Add(SessionTTL),
	}, nil
}

// Encode serializes and signs s as cookie value "payload.mac".
func (c *SessionCodec) Encode(s *Session) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, c.secret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

// Decode verifies the MAC, decodes the session and enforces expiry.
func (c *SessionCodec) Decode(value string) (*Session, error) {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok || payload == "" || sig == "" || strings.Contains(sig, ".") {
		return nil, fmt.Errorf("%w: malformed", ErrInvalidSession)
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed signature", ErrInvalidSession)
	}
	mac := hmac.New(sha256.New, c.secret)
	mac.Write([]byte(payload))
	wantSig := mac.Sum(nil)
	if len(gotSig) != len(wantSig) || subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return nil, fmt.Errorf("%w: bad signature", ErrInvalidSession)
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed payload", ErrInvalidSession)
	}
	var s Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("%w: bad json", ErrInvalidSession)
	}
	if s.CSRF == "" {
		return nil, fmt.Errorf("%w: missing csrf", ErrInvalidSession)
	}
	if !c.now().Before(s.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	return &s, nil
}

// CSRFValid compares a submitted token with the session's CSRF token.
func CSRFValid(s *Session, token string) bool {
	if s == nil || token == "" || len(token) != len(s.CSRF) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}
