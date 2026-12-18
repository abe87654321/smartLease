package approval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/tests/testauth"
)

func TestConfirmPagePasskeyApprovalMintsSingleUseHumanToken(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	ctx := context.Background()

	userID, err := svc.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	creation, regSession, err := svc.StartRegistration(userID)
	if err != nil {
		t.Fatal(err)
	}
	creationJSON, _ := json.Marshal(creation)
	challenge, userHandle, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := authenticator.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	regReq := httptest.NewRequest(http.MethodPost, "/link/passkey/register/finish", bytes.NewReader(regResp))
	regReq.Header.Set("Content-Type", "application/json")
	if _, err := svc.FinishRegistration(ctx, userID, *regSession, regReq); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	subjectRaw := []byte(`{"action":"policy_change","currency":"CNY","policy_id":"pol_1","current_version":1,"proposed_version":2,"changes":[{"field":"caps.spend_per_month_max","current":"3000.00","proposed":"3500.00"}]}`)
	subject, err := canonjson.Canonicalize(subjectRaw)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(subject)
	conf := Confirmation{
		ID: "pp_confirm1", AgentID: "ag_1", Kind: "policy_change",
		Subject: subject, SubjectHash: hash, Status: ConfirmationPending,
		Deadline: now.Add(time.Hour), CreatedAt: now,
		AgentName: "test agent", AgentKeyFP: "ed25519:abcd1234", WalletUserID: userID,
	}
	conf2 := conf
	conf2.ID = "pp_confirm2"
	store.mu.Lock()
	store.confirmations[conf.ID] = conf
	store.confirmations[conf2.ID] = conf2
	store.mu.Unlock()

	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{Service: svc, Codec: codec, SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	sess, _ := codec.New()
	sess.UserID = userID
	cookie, err := codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	b.cookie = cookie
	b.csrf = sess.CSRF

	rec := b.request(http.MethodGet, "/confirm/pp_confirm1", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /confirm status=%d body=%s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	if !strings.Contains(page, "test agent") || !strings.Contains(page, "name chosen by the agent") ||
		!strings.Contains(page, "caps.spend_per_month_max") || !strings.Contains(page, "confirm-approve-btn") {
		t.Fatalf("confirm page missing expected server data:\n%s", page)
	}

	rec = b.request(http.MethodPost, "/confirm/pp_confirm1/approve/begin", nil, "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve/begin status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertChallenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseRequestOptions: %v", err)
	}
	assertResp, err := authenticator.AssertionResponse(assertChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	// Not minted until the passkey assertion finishes.
	store.mu.Lock()
	if store.confirmations[conf.ID].Status != ConfirmationPending || len(store.humanTokens) != 0 {
		store.mu.Unlock()
		t.Fatalf("confirmation/token mutated before passkey finish: %+v tokens=%d", store.confirmations[conf.ID], len(store.humanTokens))
	}
	store.mu.Unlock()

	rec = b.request(http.MethodPost, "/confirm/pp_confirm1/approve/finish", bytes.NewReader(assertResp), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve/finish status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Status         string `json:"status"`
		ConfirmationID string `json:"confirmation_id"`
		HumanToken     string `json:"human_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode approve/finish: %v body=%s", err, rec.Body.String())
	}
	if out.Status != "approved" || out.ConfirmationID != conf.ID || !strings.HasPrefix(out.HumanToken, humanTokenPrefix) || len(out.HumanToken) < 32 {
		t.Fatalf("approve/finish = %+v", out)
	}
	if strings.Contains(b.cookie, out.HumanToken) {
		t.Fatal("human_token plaintext leaked into session cookie")
	}

	tokenHash := sha256.Sum256([]byte(out.HumanToken))
	store.mu.Lock()
	storedConf := store.confirmations[conf.ID]
	storedTok, tokOK := store.humanTokens[hex.EncodeToString(tokenHash[:])]
	store.mu.Unlock()
	if storedConf.Status != ConfirmationApproved || !storedConf.ApprovedAt.Equal(now) {
		t.Fatalf("stored confirmation = %+v", storedConf)
	}
	if !tokOK || storedTok.confirmationID != conf.ID || storedTok.userID != userID || !storedTok.expiresAt.Equal(now.Add(HumanTokenTTL)) || storedTok.used {
		t.Fatalf("stored human token = %+v ok=%v", storedTok, tokOK)
	}

	// Token is bound to this confirmation: another confirmation rejects it.
	if _, err := svc.ConsumeHumanToken(ctx, conf2.ID, "ag_1", out.HumanToken); !errors.Is(err, ErrConfirmationMismatch) {
		t.Fatalf("cross-confirmation token err = %v, want ErrConfirmationMismatch", err)
	}
	consumed, err := svc.ConsumeHumanToken(ctx, conf.ID, "ag_1", out.HumanToken)
	if err != nil || consumed.Status != ConfirmationConsumed {
		t.Fatalf("ConsumeHumanToken = %+v err=%v", consumed, err)
	}
	if _, err := svc.ConsumeHumanToken(ctx, conf.ID, "ag_1", out.HumanToken); !errors.Is(err, ErrHumanTokenUsed) {
		t.Fatalf("token reuse err = %v, want ErrHumanTokenUsed", err)
	}
}

func TestConfirmApproveFinishRejectsWithoutPasskeyCeremony(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	codec, _ := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return now })
	h, err := NewHandler(HandlerConfig{Service: svc, Codec: codec, SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	sess, _ := codec.New()
	sess.UserID = "u_1"
	cookie, _ := codec.Encode(sess)
	b.cookie = cookie
	b.csrf = sess.CSRF
	rec := b.request(http.MethodPost, "/confirm/pp_missing/approve/finish", bytes.NewReader([]byte(`{}`)), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("approve/finish without ceremony status=%d body=%s", rec.Code, rec.Body.String())
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.humanTokens) != 0 {
		t.Fatal("human token minted without passkey ceremony")
	}
}
