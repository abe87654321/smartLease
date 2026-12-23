package approval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/tests/testauth"
)

func TestRecoveryCodesGenerateAndNormalize(t *testing.T) {
	codes, hashes, err := generateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		t.Fatalf("generateRecoveryCodes: %v", err)
	}
	if len(codes) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("codes=%d hashes=%d, want %d", len(codes), len(hashes), RecoveryCodeCount)
	}
	seen := map[string]bool{}
	for i, code := range codes {
		if !recoveryCodePattern.MatchString(code) || seen[code] {
			t.Fatalf("bad/duplicate code %q", code)
		}
		seen[code] = true
		if len(hashes[i]) != 32 {
			t.Fatalf("hash length = %d, want 32", len(hashes[i]))
		}
		sum := sha256.Sum256([]byte(code))
		if !bytes.Equal(hashes[i], sum[:]) {
			t.Fatal("hash is not sha256 of the canonical code")
		}
		// Normalization: case-insensitive, spaces/hyphens ignored, prefix optional.
		variants := []string{
			strings.ToLower(code),
			strings.ReplaceAll(code, "-", ""),
			"  " + strings.ToLower(strings.ReplaceAll(code, "-", " ")) + "  ",
		}
		for _, raw := range variants {
			got, ok := NormalizeRecoveryCode(raw)
			if !ok || got != code {
				t.Fatalf("NormalizeRecoveryCode(%q) = %q,%v want %q", raw, got, ok, code)
			}
		}
	}
	for _, bad := range []string{"", "QLRC-0000-0000-0000-0000-0000", "QLRC-1111-1111-1111-1111-1111", "QLRC-AAAA", "not a code!", "QLRC-AAAA-AAAA-AAAA-AAAA-AAA$"} {
		if got, ok := NormalizeRecoveryCode(bad); ok {
			t.Errorf("NormalizeRecoveryCode(%q) accepted as %q", bad, got)
		}
	}
}

func TestRecoveryRegistrationReplacesLostPasskey(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	ctx := context.Background()
	userID, err := svc.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	// Initial registration issues the recovery codes in the same store call.
	creation, regSession, err := svc.StartRegistration(userID)
	if err != nil {
		t.Fatal(err)
	}
	creationJSON, _ := json.Marshal(creation)
	challenge, _, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatal(err)
	}
	auth1, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := auth1.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/link/passkey/register/finish", bytes.NewReader(regResp))
	req.Header.Set("Content-Type", "application/json")
	_, codes, err := svc.FinishRegistration(ctx, userID, *regSession, req)
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatalf("FinishRegistration codes=%d err=%v", len(codes), err)
	}
	// Only hashes are stored: the plaintext code is not a key or value.
	store.mu.Lock()
	if len(store.recoveryCodes) != RecoveryCodeCount {
		t.Fatalf("stored recovery codes = %d, want %d", len(store.recoveryCodes), RecoveryCodeCount)
	}
	for k, rc := range store.recoveryCodes {
		if k == codes[0] || rc.hash == codes[0] {
			t.Fatal("plaintext recovery code stored")
		}
	}
	store.mu.Unlock()

	// Begin recovery with a human-typed variant of the code (no consumption
	// until finish). An abandoned ceremony leaves the code usable.
	typed := " " + strings.ToLower(strings.ReplaceAll(codes[0], "-", "")) + " "
	start, err := svc.StartRecoveryRegistration(ctx, typed)
	if err != nil {
		t.Fatalf("StartRecoveryRegistration: %v", err)
	}
	if start.UserID != userID || start.CodeID <= 0 || start.Creation == nil || start.Session == nil {
		t.Fatalf("start = %+v", start)
	}
	startJSON, _ := json.Marshal(start.Creation)
	_, userHandle, err := testauth.ParseCreationOptions(startJSON)
	if err != nil {
		t.Fatal(err)
	}
	if string(userHandle) != userID {
		t.Fatalf("recovery user handle = %q, want existing user id %q", userHandle, userID)
	}
	// A failed attestation leaves the code unused.
	badReq := httptest.NewRequest(http.MethodPost, "/link/passkey/recover/finish", strings.NewReader("not json"))
	if err := svc.FinishRecoveryRegistration(ctx, start.UserID, start.CodeID, *start.Session, badReq); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("bad recovery finish err = %v, want ErrPasskeyRejected", err)
	}
	if _, err := svc.StartRecoveryRegistration(ctx, codes[0]); err != nil {
		t.Fatalf("code consumed by failed attestation: %v", err)
	}
	// Start a fresh ceremony and finish with a second authenticator.
	start, err = svc.StartRecoveryRegistration(ctx, codes[0])
	if err != nil {
		t.Fatal(err)
	}
	startJSON, _ = json.Marshal(start.Creation)
	recChallenge, _, err := testauth.ParseCreationOptions(startJSON)
	if err != nil {
		t.Fatal(err)
	}
	auth2, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	recResp, err := auth2.RegistrationResponse(recChallenge)
	if err != nil {
		t.Fatal(err)
	}
	finishReq := httptest.NewRequest(http.MethodPost, "/link/passkey/recover/finish", bytes.NewReader(recResp))
	finishReq.Header.Set("Content-Type", "application/json")
	if err := svc.FinishRecoveryRegistration(ctx, start.UserID, start.CodeID, *start.Session, finishReq); err != nil {
		t.Fatalf("FinishRecoveryRegistration: %v", err)
	}
	u, err := store.GetUser(ctx, userID)
	if err != nil || len(u.Credentials) != 2 {
		t.Fatalf("user credentials after recovery = %+v err=%v, want 2", u, err)
	}
	if string(u.Credentials[1].ID) != string(auth2.CredentialID) {
		t.Fatal("replacement passkey not stored")
	}
	// The used code is rejected (one generic error); a fresh issue revokes
	// unused old codes and enables the new ones.
	if _, err := svc.StartRecoveryRegistration(ctx, codes[0]); !errors.Is(err, ErrRecoveryCodeInvalid) {
		t.Fatalf("used code err = %v, want ErrRecoveryCodeInvalid", err)
	}
	if _, err := svc.StartRecoveryRegistration(ctx, "QLRC-AAAA-AAAA-AAAA-AAAA-AAAA"); !errors.Is(err, ErrRecoveryCodeInvalid) {
		t.Fatalf("unknown code err = %v, want ErrRecoveryCodeInvalid", err)
	}
	newCodes, err := svc.SetRecoveryCodes(ctx, userID)
	if err != nil || len(newCodes) != RecoveryCodeCount {
		t.Fatalf("SetRecoveryCodes = %d err=%v", len(newCodes), err)
	}
	if _, err := svc.StartRecoveryRegistration(ctx, codes[1]); !errors.Is(err, ErrRecoveryCodeInvalid) {
		t.Fatalf("old unused code after regeneration err = %v, want ErrRecoveryCodeInvalid", err)
	}
	if _, err := svc.StartRecoveryRegistration(ctx, newCodes[0]); err != nil {
		t.Fatalf("new code rejected: %v", err)
	}
	// A second recovery passkey can sign in by assertion.
	loginOpts, loginSession, err := svc.StartDiscoverableLogin()
	if err != nil {
		t.Fatal(err)
	}
	loginJSON, _ := json.Marshal(loginOpts)
	assertChallenge, err := testauth.ParseRequestOptions(loginJSON)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth2.AssertionResponse(assertChallenge, []byte(userID))
	if err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/link/passkey/login/finish", bytes.NewReader(assertion))
	loginReq.Header.Set("Content-Type", "application/json")
	gotUser, err := svc.FinishLogin(ctx, *loginSession, loginReq)
	if err != nil || gotUser != userID {
		t.Fatalf("login with recovered passkey user=%q err=%v", gotUser, err)
	}
}

func TestRecoveryHandlersFlowAndCodes(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	h, svc, b := newTestHandlerAndBrowser(t, store, &now)
	_ = h
	// Seed a pending device so the registration/approval pages work.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.device["ABCD-2345"] = auth.DeviceRequest{
		UserCode: "ABCD-2345", AgentName: "agent", AgentPubkey: pub,
		Status: auth.StatusPending, ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now,
	}
	store.mu.Unlock()
	// Register a user through HTTP and capture the one-time recovery codes.
	rec := b.request(http.MethodGet, "/link", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /link = %d", rec.Code)
	}
	form := url.Values{"user_code": {"ABCD-2345"}, "_csrf": {b.csrf}}
	rec = b.request(http.MethodPost, "/link/code", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /link/code = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = b.request(http.MethodPost, "/link/passkey/register/begin", nil, "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("register/begin = %d", rec.Code)
	}
	challenge, userHandle, err := testauth.ParseCreationOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	userID := string(userHandle)
	auth1, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := auth1.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/link/passkey/register/finish", bytes.NewReader(regResp), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("register/finish = %d body=%s", rec.Code, rec.Body.String())
	}
	var regOut struct {
		Next          string   `json:"next"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &regOut); err != nil || regOut.Next != "/link/approve" || len(regOut.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("register/finish body = %s err=%v", rec.Body.String(), err)
	}
	// Recovery page is reachable while signed in as well; new browser without
	// the session cookie uses a recovery code to add a passkey.
	rec = b.request(http.MethodGet, "/link/recover", nil, "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "recover-btn") || !strings.Contains(rec.Body.String(), "recovery-code") {
		t.Fatalf("GET /link/recover = %d body=%s", rec.Code, rec.Body.String())
	}
	b2 := &testBrowser{t: t, mux: b.mux, codec: b.codec}
	rec = b2.request(http.MethodGet, "/link/recover", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /link/recover (fresh) = %d", rec.Code)
	}
	// Missing CSRF -> 403; invalid code -> generic 401 (no oracle).
	rec = b2.request(http.MethodPost, "/link/passkey/recover/begin", strings.NewReader(`{"code":"`+regOut.RecoveryCodes[0]+`"}`), "application/json", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("recover/begin without CSRF = %d, want 403", rec.Code)
	}
	rec = b2.request(http.MethodPost, "/link/passkey/recover/begin", strings.NewReader(`{"code":"QLRC-AAAA-AAAA-AAAA-AAAA-AAAA"}`), "application/json", true)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "recovery code invalid") {
		t.Fatalf("invalid recover/begin = %d body=%s", rec.Code, rec.Body.String())
	}
	// Valid recovery code -> creation options -> finish with a new passkey.
	rec = b2.request(http.MethodPost, "/link/passkey/recover/begin",
		strings.NewReader(`{"code":"`+strings.ToLower(regOut.RecoveryCodes[0])+`"}`), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("recover/begin = %d body=%s", rec.Code, rec.Body.String())
	}
	recChallenge, recUser, err := testauth.ParseCreationOptions(rec.Body.Bytes())
	if err != nil || string(recUser) != userID {
		t.Fatalf("recover begin options err=%v user=%q want %q", err, recUser, userID)
	}
	auth2, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	recResp, err := auth2.RegistrationResponse(recChallenge)
	if err != nil {
		t.Fatal(err)
	}
	rec = b2.request(http.MethodPost, "/link/passkey/recover/finish", bytes.NewReader(recResp), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("recover/finish = %d body=%s", rec.Code, rec.Body.String())
	}
	var recOut struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &recOut); err != nil || recOut.Next == "" {
		t.Fatalf("recover/finish body = %s err=%v", rec.Body.String(), err)
	}
	sess, err := b2.codec.Decode(b2.cookie)
	if err != nil || sess.UserID != userID {
		t.Fatalf("session after recovery = %+v err=%v, want user %q", sess, err, userID)
	}
	// Reposting the same used code fails generically.
	b3 := &testBrowser{t: t, mux: b.mux, codec: b.codec}
	b3.request(http.MethodGet, "/link/recover", nil, "", false)
	rec = b3.request(http.MethodPost, "/link/passkey/recover/begin",
		strings.NewReader(`{"code":"`+regOut.RecoveryCodes[0]+`"}`), "application/json", true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code = %d body=%s, want 401", rec.Code, rec.Body.String())
	}
	// Signed-in user can regenerate codes only after a fresh passkey check
	// (C4-04): posting directly without the assertion ceremony is refused.
	rec = b.request(http.MethodPost, "/link/recovery/codes", strings.NewReader(`{}`), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "passkey confirmation required") {
		t.Fatalf("recovery codes without passkey check = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = b.request(http.MethodPost, "/link/recovery/codes/begin", strings.NewReader(`{}`), "application/json", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("recovery codes begin without CSRF = %d, want 403", rec.Code)
	}
	rec = b.request(http.MethodPost, "/link/recovery/codes/begin", strings.NewReader(`{}`), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /link/recovery/codes/begin = %d body=%s", rec.Code, rec.Body.String())
	}
	oldCookie, oldCSRF := b.cookie, b.csrf
	regenChallenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("parse recovery codes assertion options: %v", err)
	}
	regenAssertion, err := auth1.AssertionResponse(regenChallenge, []byte(userID))
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/link/recovery/codes", bytes.NewReader(regenAssertion), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /link/recovery/codes = %d body=%s", rec.Code, rec.Body.String())
	}
	var gen struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gen); err != nil || len(gen.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("regenerate body = %s err=%v", rec.Body.String(), err)
	}
	_, highestAfter, err := svc.RecoveryCodeState(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	// Replaying the old signed cookie + captured assertion within the 5-minute
	// window must not rotate the codes a second time (expected highest id is
	// re-checked in the write transaction) -> 409.
	replay := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: oldCookie, csrf: oldCSRF}
	rec = replay.request(http.MethodPost, "/link/recovery/codes", bytes.NewReader(regenAssertion), "application/json", true)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "recovery codes changed") {
		t.Fatalf("replayed recovery codes finish = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if _, highestAfterReplay, _ := svc.RecoveryCodeState(context.Background(), userID); highestAfterReplay != highestAfter {
		t.Fatalf("replayed recovery codes rotated again: highest %d -> %d", highestAfter, highestAfterReplay)
	}
	sessAfterRegen, err := b.codec.Decode(b.cookie)
	if err != nil || sessAfterRegen.Ceremony != nil {
		t.Fatalf("recovery codes ceremony after finish = %+v err=%v, want cleared", sessAfterRegen, err)
	}
	// Plaintext codes are never in the session cookie.
	for _, code := range gen.RecoveryCodes {
		if strings.Contains(b.cookie, code) {
			t.Fatal("recovery code leaked into session cookie")
		}
	}
	_ = sess
	// The replaced unused codes are invalid now; the new code works.
	rec = b3.request(http.MethodPost, "/link/passkey/recover/begin",
		strings.NewReader(`{"code":"`+regOut.RecoveryCodes[1]+`"}`), "application/json", true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old unused code after regeneration = %d, want 401", rec.Code)
	}
	rec = b3.request(http.MethodPost, "/link/passkey/recover/begin",
		strings.NewReader(`{"code":"`+gen.RecoveryCodes[0]+`"}`), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("new code after regeneration = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = b3.request(http.MethodPost, "/link/recovery/codes", strings.NewReader(`{}`), "application/json", true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned recovery codes = %d, want 401", rec.Code)
	}
	// Signed-in helper sanity: the service has codes for the user.
	if _, err := svc.SetRecoveryCodes(context.Background(), userID); err != nil {
		t.Fatalf("SetRecoveryCodes: %v", err)
	}
}
