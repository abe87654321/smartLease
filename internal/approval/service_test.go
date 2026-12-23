package approval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/tests/testauth"
)

const (
	testRPID   = "app.ql.example"
	testOrigin = "https://app.ql.example"
)

type fakeHumanToken struct {
	confirmationID string
	userID         string
	used           bool
	expiresAt      time.Time
}

type fakeRecoveryCode struct {
	id     int64
	userID string
	hash   string
	used   bool
}

type fakeApprovalStore struct {
	mu             sync.Mutex
	users          map[string]*User
	wallets        map[string][]Wallet
	device         map[string]auth.DeviceRequest
	approved       []ApproveParams
	confirmations  map[string]Confirmation
	humanTokens    map[string]fakeHumanToken
	recoveryCodes  map[string]*fakeRecoveryCode // key hex(hash)
	passkeyCreated map[string]time.Time         // key string(cred.ID)
	nextRecovery   int64
}

func newFakeApprovalStore() *fakeApprovalStore {
	return &fakeApprovalStore{
		users:          make(map[string]*User),
		wallets:        make(map[string][]Wallet),
		device:         make(map[string]auth.DeviceRequest),
		confirmations:  make(map[string]Confirmation),
		humanTokens:    make(map[string]fakeHumanToken),
		recoveryCodes:  make(map[string]*fakeRecoveryCode),
		passkeyCreated: make(map[string]time.Time),
	}
}

func (f *fakeApprovalStore) CreateUserWithPasskey(_ context.Context, userID string, cred webauthn.Credential, recoveryCodeHashes [][]byte, createdAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[userID]; ok {
		return errors.New("duplicate user")
	}
	f.users[userID] = &User{ID: userID, Credentials: []webauthn.Credential{cred}}
	f.passkeyCreated[string(cred.ID)] = createdAt
	for _, h := range recoveryCodeHashes {
		f.nextRecovery++
		f.recoveryCodes[hex.EncodeToString(h)] = &fakeRecoveryCode{id: f.nextRecovery, userID: userID, hash: hex.EncodeToString(h)}
	}
	return nil
}

func (f *fakeApprovalStore) rotateRecoveryLocked(userID string, hashes [][]byte) error {
	if _, ok := f.users[userID]; !ok {
		return auth.ErrNotFound
	}
	for _, rc := range f.recoveryCodes {
		if rc.userID == userID && !rc.used {
			rc.used = true
		}
	}
	for _, h := range hashes {
		f.nextRecovery++
		f.recoveryCodes[hex.EncodeToString(h)] = &fakeRecoveryCode{id: f.nextRecovery, userID: userID, hash: hex.EncodeToString(h)}
	}
	return nil
}

func (f *fakeApprovalStore) SetRecoveryCodes(_ context.Context, userID string, hashes [][]byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rotateRecoveryLocked(userID, hashes)
}

func (f *fakeApprovalStore) RotateRecoveryCodes(_ context.Context, userID string, expectedHighestID int64, hashes [][]byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var highest int64
	for _, rc := range f.recoveryCodes {
		if rc.userID == userID && rc.id > highest {
			highest = rc.id
		}
	}
	if highest != expectedHighestID {
		return ErrRecoveryCodesChanged
	}
	return f.rotateRecoveryLocked(userID, hashes)
}

func (f *fakeApprovalStore) CountUnusedRecoveryCodes(_ context.Context, userID string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, rc := range f.recoveryCodes {
		if rc.userID == userID && !rc.used {
			n++
		}
	}
	return n, nil
}

func (f *fakeApprovalStore) HighestRecoveryCodeID(_ context.Context, userID string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var highest int64
	for _, rc := range f.recoveryCodes {
		if rc.userID == userID && rc.id > highest {
			highest = rc.id
		}
	}
	return highest, nil
}

func (f *fakeApprovalStore) ListPasskeysForUser(_ context.Context, userID string) ([]PasskeyInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []PasskeyInfo{}
	u, ok := f.users[userID]
	if !ok {
		return out, nil
	}
	for _, cred := range u.Credentials {
		out = append(out, PasskeyInfo{
			ID: append([]byte(nil), cred.ID...), CreatedAt: f.passkeyCreated[string(cred.ID)],
		})
	}
	return out, nil
}

func (f *fakeApprovalStore) AddPasskeyForUser(_ context.Context, userID string, cred webauthn.Credential, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return auth.ErrNotFound
	}
	u.Credentials = append(u.Credentials, cred)
	f.passkeyCreated[string(cred.ID)] = now
	return nil
}

func (f *fakeApprovalStore) RemovePasskeyForUser(_ context.Context, userID string, passkeyID []byte, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return auth.ErrNotFound
	}
	idx := -1
	for i, cred := range u.Credentials {
		if bytes.Equal(cred.ID, passkeyID) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrPasskeyNotFound
	}
	if len(u.Credentials) <= 1 {
		return ErrLastPasskey
	}
	u.Credentials = append(u.Credentials[:idx], u.Credentials[idx+1:]...)
	return nil
}

func (f *fakeApprovalStore) LookupActiveRecoveryCodeByHash(_ context.Context, codeHash []byte) (RecoveryCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rc, ok := f.recoveryCodes[hex.EncodeToString(codeHash)]
	if !ok || rc.used {
		return RecoveryCode{}, ErrRecoveryCodeInvalid
	}
	return RecoveryCode{ID: rc.id, UserID: rc.userID}, nil
}

func (f *fakeApprovalStore) ConsumeRecoveryCodeAndAddPasskey(_ context.Context, userID string, codeID int64, cred webauthn.Credential, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found *fakeRecoveryCode
	for _, rc := range f.recoveryCodes {
		if rc.id == codeID && rc.userID == userID {
			found = rc
			break
		}
	}
	if found == nil || found.used {
		return ErrRecoveryCodeInvalid
	}
	u, ok := f.users[userID]
	if !ok {
		return auth.ErrNotFound
	}
	found.used = true
	u.Credentials = append(u.Credentials, cred)
	f.passkeyCreated[string(cred.ID)] = now
	return nil
}

func (f *fakeApprovalStore) GetUser(_ context.Context, userID string) (*User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return nil, auth.ErrNotFound
	}
	return &User{ID: u.ID, Credentials: append([]webauthn.Credential(nil), u.Credentials...)}, nil
}

func (f *fakeApprovalStore) UpdatePasskey(_ context.Context, cred webauthn.Credential) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		for i := range u.Credentials {
			if bytes.Equal(u.Credentials[i].ID, cred.ID) {
				u.Credentials[i] = cred
				return nil
			}
		}
	}
	return errors.New("passkey not found")
}

func (f *fakeApprovalStore) GetDeviceRequestByUserCode(_ context.Context, userCode string) (auth.DeviceRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.device[userCode]
	if !ok {
		return auth.DeviceRequest{}, auth.ErrNotFound
	}
	return d, nil
}

func (f *fakeApprovalStore) ListWalletsByUser(_ context.Context, userID string) ([]Wallet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Wallet(nil), f.wallets[userID]...), nil
}

func (f *fakeApprovalStore) GetWalletForUser(_ context.Context, userID, walletID string) (Wallet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, w := range f.wallets[userID] {
		if w.ID == walletID {
			return w, nil
		}
	}
	return Wallet{}, ErrWalletNotFound
}

func (f *fakeApprovalStore) ApproveDeviceRequest(_ context.Context, params ApproveParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.device[params.UserCode]
	if !ok {
		return auth.ErrNotFound
	}
	if d.Status != auth.StatusPending {
		return ErrDeviceNotPending
	}
	if !params.Now.Before(d.ExpiresAt) {
		return ErrDeviceExpired
	}
	foundWallet := false
	for _, w := range f.wallets[params.UserID] {
		if w.ID == params.WalletID {
			foundWallet = true
			break
		}
	}
	if !foundWallet {
		return ErrWalletNotFound
	}
	d.Status = auth.StatusApproved
	d.AgentID = params.AgentID
	d.Scopes = append([]string(nil), params.Scopes...)
	f.device[params.UserCode] = d
	f.approved = append(f.approved, params)
	return nil
}

func (f *fakeApprovalStore) GetConfirmation(_ context.Context, id string) (Confirmation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.confirmations[id]
	if !ok {
		return Confirmation{}, ErrConfirmationNotFound
	}
	c.Subject = append([]byte(nil), c.Subject...)
	return c, nil
}

func (f *fakeApprovalStore) ApproveConfirmation(_ context.Context, p ApproveConfirmationParams) (Confirmation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.confirmations[p.ConfirmationID]
	if !ok {
		return Confirmation{}, ErrConfirmationNotFound
	}
	if c.Status != ConfirmationPending {
		return Confirmation{}, ErrConfirmationNotPending
	}
	if !p.Now.Before(c.Deadline) {
		return Confirmation{}, ErrConfirmationExpired
	}
	if c.WalletUserID != p.UserID {
		return Confirmation{}, ErrConfirmationForbidden
	}
	c.Status = ConfirmationApproved
	c.ApprovedAt = p.Now
	f.confirmations[p.ConfirmationID] = c
	f.humanTokens[hex.EncodeToString(p.TokenHash)] = fakeHumanToken{
		confirmationID: p.ConfirmationID, userID: p.UserID, expiresAt: p.ExpiresAt,
	}
	c.Subject = append([]byte(nil), c.Subject...)
	return c, nil
}

func (f *fakeApprovalStore) ConsumeHumanToken(_ context.Context, p ConsumeHumanTokenParams) (Confirmation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.confirmations[p.ConfirmationID]
	if !ok {
		return Confirmation{}, ErrConfirmationNotFound
	}
	if c.AgentID != p.AgentID {
		return Confirmation{}, ErrConfirmationForbidden
	}
	if !p.Now.Before(c.Deadline) {
		return Confirmation{}, ErrConfirmationExpired
	}
	tok, ok := f.humanTokens[hex.EncodeToString(p.TokenHash)]
	if !ok {
		return Confirmation{}, ErrHumanTokenInvalid
	}
	if tok.confirmationID != c.ID {
		return Confirmation{}, ErrConfirmationMismatch
	}
	if tok.used {
		return Confirmation{}, ErrHumanTokenUsed
	}
	if !p.Now.Before(tok.expiresAt) {
		return Confirmation{}, ErrHumanTokenExpired
	}
	if tok.userID != c.WalletUserID {
		return Confirmation{}, ErrConfirmationForbidden
	}
	if c.Status != ConfirmationApproved {
		return Confirmation{}, ErrConfirmationNotPending
	}
	tok.used = true
	f.humanTokens[hex.EncodeToString(p.TokenHash)] = tok
	c.Status = ConfirmationConsumed
	f.confirmations[p.ConfirmationID] = c
	c.Subject = append([]byte(nil), c.Subject...)
	return c, nil
}

func newTestService(t *testing.T, store Store, now *time.Time) *Service {
	t.Helper()
	svc, err := NewService(store, Config{
		RPID:      testRPID,
		RPOrigins: []string{testOrigin},
		Now:       func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestPasskeyRegistrationLoginAndApproval(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	ctx := context.Background()

	userID, err := svc.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(userID, "u_") {
		t.Fatalf("userID = %q", userID)
	}
	creation, regSession, err := svc.StartRegistration(userID)
	if err != nil {
		t.Fatalf("StartRegistration: %v", err)
	}
	creationJSON, _ := json.Marshal(creation)
	challenge, userHandle, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatalf("ParseCreationOptions: %v", err)
	}
	authenticator, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := authenticator.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/link/passkey/register/finish", bytes.NewReader(regResp))
	req.Header.Set("Content-Type", "application/json")
	cred, _, err := svc.FinishRegistration(ctx, userID, *regSession, req)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if len(cred.ID) == 0 {
		t.Fatal("credential has no ID")
	}
	storedUser, err := store.GetUser(ctx, userID)
	if err != nil || storedUser == nil || len(storedUser.Credentials) != 1 {
		t.Fatalf("stored user = %+v err=%v", storedUser, err)
	}
	if string(storedUser.Credentials[0].ID) != string(authenticator.CredentialID) {
		t.Fatal("stored credential id mismatch")
	}

	// Wallet seeded for the registered user.
	store.mu.Lock()
	store.wallets[userID] = []Wallet{{
		ID: "w_1", RegionID: "cn-gd", Currency: "CNY", Balance: "100.00", Held: "0.00",
	}}
	store.mu.Unlock()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.device["ABCD-2345"] = auth.DeviceRequest{
		UserCode:    "ABCD-2345",
		AgentName:   "test agent",
		AgentPubkey: pub,
		RequesterIP: "203.0.113.9",
		Status:      auth.StatusPending,
		ExpiresAt:   now.Add(10 * time.Minute),
		CreatedAt:   now,
	}
	store.mu.Unlock()

	device, err := svc.DeviceForApproval(ctx, "ABCD-2345")
	if err != nil {
		t.Fatalf("DeviceForApproval: %v", err)
	}
	if device.AgentName != "test agent" {
		t.Fatalf("device = %+v", device)
	}
	wallets, err := svc.Wallets(ctx, userID)
	if err != nil || len(wallets) != 1 || wallets[0].ID != "w_1" {
		t.Fatalf("Wallets = %+v err=%v", wallets, err)
	}

	input := ApprovalInput{
		WalletID:               "w_1",
		Scopes:                 []string{"lease", "read", "read"},
		SpendPerLeaseMax:       "200",
		SpendPerMonthMax:       "3000.00",
		UsagePerLeasePerDayMax: "50",
		MaxConcurrentLeases:    2,
		RenewalMode:            "auto",
		RenewPeriodDays:        1,
		MaxCostPerRenewal:      "80",
		TopupEnabled:           true,
		TopupIfBalanceBelow:    "100",
		TopupMaxTopup:          "500",
	}
	pending, err := svc.ValidateApproval(ctx, userID, "ABCD-2345", input)
	if err != nil {
		t.Fatalf("ValidateApproval: %v", err)
	}
	if pending.UserCode != "ABCD-2345" || pending.WalletID != "w_1" {
		t.Fatalf("pending = %+v", pending)
	}
	if len(pending.Scopes) != 2 || pending.Scopes[0] != "read" || pending.Scopes[1] != "lease" {
		t.Fatalf("scopes = %v", pending.Scopes)
	}
	if pending.Policy.Caps.SpendPerLeaseMax != "200.00" || pending.Policy.Caps.UsagePerLeasePerDayMax != "50.00" ||
		pending.Policy.Renewal.MaxCostPerRenewal != "80.00" || pending.Policy.Currency != "CNY" ||
		pending.Policy.Topup == nil || !pending.Policy.Topup.Enabled ||
		pending.Policy.Topup.IfBalanceBelow != "100.00" || pending.Policy.Topup.MaxTopup != "500.00" {
		t.Fatalf("policy = %+v", pending.Policy)
	}

	// Invalid approval inputs.
	badInputs := []struct {
		name   string
		mutate func(*ApprovalInput)
		want   error
	}{
		{"unknown scope", func(in *ApprovalInput) { in.Scopes = []string{"admin"} }, ErrInvalidInput},
		{"empty scopes", func(in *ApprovalInput) { in.Scopes = nil }, ErrInvalidInput},
		{"negative cap", func(in *ApprovalInput) { in.SpendPerLeaseMax = "-1" }, ErrInvalidInput},
		{"bad amount", func(in *ApprovalInput) { in.SpendPerMonthMax = "lots" }, ErrInvalidInput},
		{"bad renewal mode", func(in *ApprovalInput) { in.RenewalMode = "always" }, ErrInvalidInput},
		{"bad period", func(in *ApprovalInput) { in.RenewPeriodDays = 0 }, ErrInvalidInput},
		{"bad topup max", func(in *ApprovalInput) { in.TopupMaxTopup = "lots" }, ErrInvalidInput},
		{"negative topup below", func(in *ApprovalInput) { in.TopupIfBalanceBelow = "-1" }, ErrInvalidInput},
		{"other wallet", func(in *ApprovalInput) { in.WalletID = "w_other" }, ErrWalletNotFound},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			in := input
			in.Scopes = append([]string(nil), input.Scopes...)
			tc.mutate(&in)
			if _, err := svc.ValidateApproval(ctx, userID, "ABCD-2345", in); !errors.Is(err, tc.want) {
				t.Fatalf("ValidateApproval error = %v, want %v", err, tc.want)
			}
		})
	}

	// Approval assertion ceremony.
	assertion, assertSession, err := svc.StartAssertion(ctx, userID)
	if err != nil {
		t.Fatalf("StartAssertion: %v", err)
	}
	assertionJSON, _ := json.Marshal(assertion)
	assertChallenge, err := testauth.ParseRequestOptions(assertionJSON)
	if err != nil {
		t.Fatal(err)
	}
	assertResp, err := authenticator.AssertionResponse(assertChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest(http.MethodPost, "/link/approve/finish", bytes.NewReader(assertResp))
	req2.Header.Set("Content-Type", "application/json")
	if err := svc.FinishAssertion(ctx, userID, *assertSession, req2); err != nil {
		t.Fatalf("FinishAssertion: %v", err)
	}
	uAfter, _ := store.GetUser(ctx, userID)
	if uAfter.Credentials[0].Authenticator.SignCount != 1 {
		t.Errorf("sign count after assertion = %d, want 1", uAfter.Credentials[0].Authenticator.SignCount)
	}

	res, err := svc.ApproveDevice(ctx, userID, pending)
	if err != nil {
		t.Fatalf("ApproveDevice: %v", err)
	}
	if !strings.HasPrefix(res.AgentID, "ag_") || !strings.HasPrefix(res.PolicyID, "pol_") || res.PolicyVersion != 1 {
		t.Fatalf("approve result = %+v", res)
	}
	store.mu.Lock()
	if len(store.approved) != 1 {
		store.mu.Unlock()
		t.Fatalf("approved count = %d", len(store.approved))
	}
	params := store.approved[0]
	storedDevice := store.device["ABCD-2345"]
	store.mu.Unlock()
	if params.AgentID != res.AgentID || params.WalletID != "w_1" || params.UserID != userID {
		t.Errorf("approve params = %+v", params)
	}
	if storedDevice.Status != auth.StatusApproved || storedDevice.AgentID != res.AgentID {
		t.Errorf("device after approval = %+v", storedDevice)
	}
	parsedPolicy, err := policy.Parse(params.PolicyBody)
	if err != nil {
		t.Fatalf("stored policy invalid: %v", err)
	}
	if parsedPolicy.Agent != res.AgentID || parsedPolicy.Version != 1 || parsedPolicy.Currency != "CNY" ||
		parsedPolicy.Caps != pending.Policy.Caps || parsedPolicy.Renewal != pending.Policy.Renewal {
		t.Errorf("stored policy = %+v", parsedPolicy)
	}
	wantHash := sha256.Sum256(params.PolicyBody)
	if hex.EncodeToString(params.PolicyHash[:]) != hex.EncodeToString(wantHash[:]) ||
		hex.EncodeToString(params.PolicyHash[:]) != hex.EncodeToString(func() []byte { b, h, _ := policy.CanonicalBody(parsedPolicy); _ = b; return h[:] }()) {
		t.Error("policy hash mismatch")
	}

	if _, err := svc.ApproveDevice(ctx, userID, pending); !errors.Is(err, ErrDeviceNotPending) {
		t.Fatalf("second ApproveDevice error = %v, want ErrDeviceNotPending", err)
	}

	// Discoverable login (returning user on a new device).
	loginAssertion, loginSession, err := svc.StartDiscoverableLogin()
	if err != nil {
		t.Fatalf("StartDiscoverableLogin: %v", err)
	}
	loginJSON, _ := json.Marshal(loginAssertion)
	loginChallenge, err := testauth.ParseRequestOptions(loginJSON)
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := authenticator.AssertionResponse(loginChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest(http.MethodPost, "/link/passkey/login/finish", bytes.NewReader(loginResp))
	req3.Header.Set("Content-Type", "application/json")
	gotUserID, err := svc.FinishLogin(ctx, *loginSession, req3)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if gotUserID != userID {
		t.Fatalf("FinishLogin user = %q, want %q", gotUserID, userID)
	}
}

func TestDeviceForApprovalErrors(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	ctx := context.Background()

	if _, err := svc.DeviceForApproval(ctx, "ZZZZ-ZZZZ"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("missing code error = %v, want auth.ErrNotFound", err)
	}
	store.device["OLD1-2345"] = auth.DeviceRequest{UserCode: "OLD1-2345", Status: auth.StatusPending, ExpiresAt: now.Add(-time.Second)}
	if _, err := svc.DeviceForApproval(ctx, "OLD1-2345"); !errors.Is(err, ErrDeviceExpired) {
		t.Fatalf("expired code error = %v, want ErrDeviceExpired", err)
	}
	store.device["DONE-2345"] = auth.DeviceRequest{UserCode: "DONE-2345", Status: auth.StatusApproved, ExpiresAt: now.Add(time.Minute)}
	if _, err := svc.DeviceForApproval(ctx, "DONE-2345"); !errors.Is(err, ErrDeviceNotPending) {
		t.Fatalf("approved code error = %v, want ErrDeviceNotPending", err)
	}

	// Approval race: store reports expiry/status change.
	store.device["RACE-2345"] = auth.DeviceRequest{UserCode: "RACE-2345", Status: auth.StatusPending, ExpiresAt: now.Add(time.Minute)}
	store.wallets["u_x"] = []Wallet{{ID: "w_x", RegionID: "cn-gd", Currency: "CNY"}}
	now = now.Add(2 * time.Minute)
	pa := PendingApproval{
		UserCode: "RACE-2345", WalletID: "w_x", Scopes: []string{"read"},
		Policy: policy.Policy{Agent: "pending", Version: 1, Currency: "CNY",
			Caps:    policy.Caps{SpendPerLeaseMax: "1.00", SpendPerMonthMax: "2.00", UsagePerLeasePerDayMax: "1.00"},
			Renewal: policy.Renewal{Mode: "off", RenewPeriodDays: 1, MaxCostPerRenewal: "1.00"}},
	}
	if _, err := svc.ApproveDevice(ctx, "u_x", pa); !errors.Is(err, ErrDeviceExpired) {
		t.Fatalf("expired ApproveDevice error = %v, want ErrDeviceExpired", err)
	}
}

func TestApproximateCityAndNow(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc, err := NewService(store, Config{
		RPID:      testRPID,
		RPOrigins: []string{testOrigin},
		Now:       func() time.Time { return now },
		City:      func(ip string) string { return "city:" + ip },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := svc.ApproximateCity("203.0.113.9"); got != "city:203.0.113.9" {
		t.Errorf("city = %q", got)
	}
	if !svc.Now().Equal(now) {
		t.Errorf("Now = %v", svc.Now())
	}
}

func TestFinishRegistrationRejectsBadResponse(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	ctx := context.Background()
	userID, err := svc.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	_, sd, err := svc.StartRegistration(userID)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/link/passkey/register/finish", strings.NewReader("not json"))
	req.Header.Set("Content-Type", "application/json")
	if _, _, err := svc.FinishRegistration(ctx, userID, *sd, req); err == nil {
		t.Fatal("invalid registration response accepted")
	}
	if _, err := store.GetUser(ctx, userID); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("user persisted despite failed registration: %v", err)
	}
}
