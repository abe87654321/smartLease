package approval

// C4-04 passkeys and recovery codes tests.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/tests/testauth"
)

func TestAccountSettingsPasskeysUIAndRecoveryCount(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
	}
	h, svc, b := newSettingsHandler(t, &now, ad)
	_ = h
	createAccountTestPasskey(t, svc, "u_1")
	rec := b.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Passkeys", "Passkey 1 — added 2026-12-23",
		"The last passkey cannot be removed.", "Add a passkey",
		`data-account-action="passkey_add"`,
		"Recovery codes", "Unused recovery codes: <strong>10</strong>",
		"Create new codes", `data-account-action="recovery_codes"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings passkeys/recovery UI missing %q", want)
		}
	}
	if strings.Contains(body, `data-account-action="passkey_remove"`) {
		t.Error("last passkey rendered a Remove button")
	}
}

func TestAccountPasskeyAddThenRemoveFlow(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	auth1, userHandle := createAccountTestPasskey(t, svc, "u_1")

	// passkey_add step 1: fresh assertion on the existing passkey.
	rec := postForm(t, b, "/account/action/passkey_add/begin", url.Values{})
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey_add begin = %d body=%s", rec.Code, rec.Body.String())
	}
	var begin struct {
		Preview accountActionPreview `json:"preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil || begin.Preview.Action != AccountActionPasskeyAdd ||
		len(begin.Preview.Bullets) == 0 {
		t.Fatalf("passkey_add preview = %+v err=%v", begin.Preview, err)
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth1.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/passkey_add/finish",
		strings.NewReader(string(assertion)), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey_add finish step1 = %d body=%s", rec.Code, rec.Body.String())
	}
	var step struct {
		Status   string          `json:"status"`
		Creation json.RawMessage `json:"creation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &step); err != nil || step.Status != "passkey_registration" || len(step.Creation) == 0 {
		t.Fatalf("passkey_add step1 body = %s err=%v", rec.Body.String(), err)
	}
	// Exclusions contain the existing passkey (no duplicate registration).
	firstID := base64.RawURLEncoding.EncodeToString(auth1.CredentialID)
	if !strings.Contains(string(step.Creation), "excludeCredentials") || !strings.Contains(string(step.Creation), firstID) {
		t.Fatalf("creation options missing excludeCredentials for existing passkey: %s", step.Creation)
	}
	regChallenge, regHandle, err := testauth.ParseCreationOptions(step.Creation)
	if err != nil || string(regHandle) != "u_1" {
		t.Fatalf("parse creation options err=%v handle=%q", err, regHandle)
	}
	auth2, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := auth2.RegistrationResponse(regChallenge)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/passkey_add/finish",
		strings.NewReader(string(regResp)), "application/json", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"action":"passkey_add"`) {
		t.Fatalf("passkey_add finish step2 = %d body=%s", rec.Code, rec.Body.String())
	}
	passkeys, err := svc.ListPasskeys(context.Background(), "u_1")
	if err != nil || len(passkeys) != 2 {
		t.Fatalf("passkeys after add = %+v err=%v, want 2", passkeys, err)
	}
	sess, err := b.codec.Decode(b.cookie)
	if err != nil || sess.Ceremony != nil {
		t.Fatalf("session after passkey add = %+v err=%v, want ceremony cleared", sess, err)
	}
	// Settings now offers Remove on both passkeys.
	rec = b.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-account-action="passkey_remove"`) ||
		!strings.Contains(rec.Body.String(), "Passkey 2 — added 2026-12-23") {
		t.Fatalf("settings after add missing remove/passkey 2: %s", rec.Body.String())
	}

	// Remove the second passkey (auth2's) after a fresh assertion.
	secondID := base64.RawURLEncoding.EncodeToString(auth2.CredentialID)
	rec = postForm(t, b, "/account/action/passkey_remove/begin", url.Values{"passkey_id": {secondID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey_remove begin = %d body=%s", rec.Code, rec.Body.String())
	}
	var rmBegin struct {
		Preview accountActionPreview `json:"preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rmBegin); err != nil || rmBegin.Preview.Action != AccountActionPasskeyRemove ||
		len(rmBegin.Preview.Bullets) == 0 || !strings.Contains(strings.Join(rmBegin.Preview.Bullets, " "), "2026-12-23") {
		t.Fatalf("passkey_remove preview = %+v err=%v", rmBegin.Preview, err)
	}
	challenge, err = testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err = auth1.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/passkey_remove/finish",
		strings.NewReader(string(assertion)), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey_remove finish = %d body=%s", rec.Code, rec.Body.String())
	}
	passkeys, err = svc.ListPasskeys(context.Background(), "u_1")
	if err != nil || len(passkeys) != 1 || string(passkeys[0].ID) != string(auth1.CredentialID) {
		t.Fatalf("passkeys after remove = %+v err=%v, want only auth1", passkeys, err)
	}

	// Another user's / unknown passkey is 404; removing the last passkey is 409.
	rec = postForm(t, b, "/account/action/passkey_remove/begin", url.Values{
		"passkey_id": {base64.RawURLEncoding.EncodeToString([]byte("not-a-passkey"))},
	})
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "That passkey was not found.") {
		t.Fatalf("unknown passkey begin = %d body=%s, want 404", rec.Code, rec.Body.String())
	}
	rec = postForm(t, b, "/account/action/passkey_remove/begin", url.Values{
		"passkey_id": {base64.RawURLEncoding.EncodeToString(auth1.CredentialID)},
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The last passkey cannot be removed.") {
		t.Fatalf("last passkey begin = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
}

func TestAccountRecoveryCodesActionShowsOnceAndChecksHighestID(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	auth1, userHandle := createAccountTestPasskey(t, svc, "u_1")
	oldCodes, err := svc.SetRecoveryCodes(context.Background(), "u_1")
	if err != nil || len(oldCodes) != RecoveryCodeCount {
		t.Fatalf("seed old codes = %d err=%v", len(oldCodes), err)
	}

	// Begin shows old/new counts; finish returns codes once in the JSON body.
	rec := b.request(http.MethodPost, "/account/action/recovery_codes/begin",
		strings.NewReader(""), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery_codes begin = %d body=%s", rec.Code, rec.Body.String())
	}
	var begin struct {
		Preview accountActionPreview `json:"preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil || len(begin.Preview.Rows) != 1 ||
		begin.Preview.Rows[0].Old != "10" || begin.Preview.Rows[0].New != "10" {
		t.Fatalf("recovery preview = %+v err=%v", begin.Preview, err)
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth1.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/recovery_codes/finish",
		strings.NewReader(string(assertion)), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery_codes finish = %d body=%s", rec.Code, rec.Body.String())
	}
	var gen struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gen); err != nil || len(gen.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("recovery finish body = %s err=%v", rec.Body.String(), err)
	}
	// Codes are never in the cookie or the next page.
	for _, code := range gen.RecoveryCodes {
		if strings.Contains(b.cookie, code) {
			t.Fatal("recovery code leaked into session cookie")
		}
		for _, c := range rec.Result().Cookies() {
			if strings.Contains(c.Value, code) {
				t.Fatal("recovery code leaked into Set-Cookie")
			}
		}
	}
	next := b.request(http.MethodGet, "/account/settings", nil, "", false)
	if next.Code != http.StatusOK {
		t.Fatalf("settings after recovery codes = %d", next.Code)
	}
	for _, code := range gen.RecoveryCodes {
		if strings.Contains(next.Body.String(), code) {
			t.Fatal("recovery code appeared on the next settings page")
		}
	}
	if !strings.Contains(next.Body.String(), "Unused recovery codes: <strong>10</strong>") {
		t.Error("settings did not show unused recovery code count 10")
	}
	// Old codes are useless now; a new code works.
	if _, err := svc.StartRecoveryRegistration(context.Background(), oldCodes[0]); err != ErrRecoveryCodeInvalid {
		t.Fatalf("old code after rotation err = %v, want ErrRecoveryCodeInvalid", err)
	}
	reg, err := svc.StartRecoveryRegistration(context.Background(), gen.RecoveryCodes[0])
	if err != nil || reg.UserID != "u_1" {
		t.Fatalf("new code after rotation = %+v err=%v", reg, err)
	}

	// Expected highest id: start a second rotation, let codes change before
	// finish -> 409 and no second rotation.
	rec = postForm(t, b, "/account/action/recovery_codes/begin", url.Values{})
	if rec.Code != http.StatusOK {
		t.Fatalf("second recovery begin = %d body=%s", rec.Code, rec.Body.String())
	}
	challenge, err = testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetRecoveryCodes(context.Background(), "u_1"); err != nil {
		t.Fatal(err)
	}
	highestBefore, _ := svc.store.(*fakeApprovalStore).HighestRecoveryCodeID(context.Background(), "u_1")
	assertion2, err := auth1.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/recovery_codes/finish",
		strings.NewReader(string(assertion2)), "application/json", true)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The recovery codes changed") {
		t.Fatalf("stale recovery finish = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "QLRC-") {
		t.Fatal("stale recovery finish returned recovery codes")
	}
	highestAfter, _ := svc.store.(*fakeApprovalStore).HighestRecoveryCodeID(context.Background(), "u_1")
	if highestAfter != highestBefore {
		t.Fatalf("stale recovery finish rotated codes: highest %d -> %d", highestBefore, highestAfter)
	}
}

func newSettingsLogHandler(t *testing.T, now *time.Time, ad *fakeAccountData) (*Handler, *Service, *testBrowser, *bytes.Buffer) {
	t.Helper()
	store := newFakeApprovalStore()
	svc := newTestService(t, store, now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	h, err := NewHandler(HandlerConfig{
		Service: svc, Codec: codec, SecureCookies: false,
		Logger: slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.SetAccountData(ad)
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	signInAccountBrowser(t, b, "u_1")
	return h, svc, b, logs
}

func TestAccountPasskeyAddRegistrationExpiresAfterFiveMinutes(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	auth1, userHandle := createAccountTestPasskey(t, svc, "u_1")
	rec := postForm(t, b, "/account/action/passkey_add/begin", url.Values{})
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey_add begin = %d", rec.Code)
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth1.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/passkey_add/finish",
		strings.NewReader(string(assertion)), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey_add step1 = %d body=%s", rec.Code, rec.Body.String())
	}
	var step struct {
		Creation json.RawMessage `json:"creation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &step); err != nil {
		t.Fatal(err)
	}
	regChallenge, _, err := testauth.ParseCreationOptions(step.Creation)
	if err != nil {
		t.Fatal(err)
	}
	auth2, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := auth2.RegistrationResponse(regChallenge)
	if err != nil {
		t.Fatal(err)
	}
	// Advance the server clock past the 5-minute registration ceremony window.
	now = now.Add(6 * time.Minute)
	rec = b.request(http.MethodPost, "/account/action/passkey_add/finish",
		strings.NewReader(string(regResp)), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "passkey registration expired") {
		t.Fatalf("expired passkey registration finish = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	passkeys, err := svc.ListPasskeys(context.Background(), "u_1")
	if err != nil || len(passkeys) != 1 {
		t.Fatalf("passkeys after expired registration = %+v err=%v, want 1", passkeys, err)
	}
}

func TestAccountRecoveryCodesNeverInLogs(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
	}
	_, svc, b, logs := newSettingsLogHandler(t, &now, ad)
	auth1, userHandle := createAccountTestPasskey(t, svc, "u_1")
	rec := b.request(http.MethodPost, "/account/action/recovery_codes/begin",
		strings.NewReader(""), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery begin = %d body=%s", rec.Code, rec.Body.String())
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth1.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/recovery_codes/finish",
		strings.NewReader(string(assertion)), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery finish = %d body=%s", rec.Code, rec.Body.String())
	}
	var gen struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gen); err != nil || len(gen.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("recovery finish body = %s err=%v", rec.Body.String(), err)
	}
	logText := logs.String()
	if strings.Contains(logText, "QLRC-") {
		t.Fatalf("recovery code prefix leaked into logs: %s", logText)
	}
	for _, code := range gen.RecoveryCodes {
		if strings.Contains(logText, code) {
			t.Fatalf("recovery code %q leaked into logs", code)
		}
	}
}
