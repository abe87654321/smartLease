package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
)

type walletAPIRequest struct {
	method        string
	path          string
	body          []byte
	authorization string
	signature     string
	idempotency   string
}

type fakeWalletAPI struct {
	mu           sync.Mutex
	pub          ed25519.PublicKey
	clock        *fakeClock
	server       *httptest.Server
	requests     []walletAPIRequest
	wallet       api.Wallet
	disabled     bool
	transactions api.WalletTransactionsResponse
}

func newFakeWalletAPI(t *testing.T, clock *fakeClock) *fakeWalletAPI {
	t.Helper()
	f := &fakeWalletAPI{
		clock: clock,
		wallet: api.Wallet{
			SpecVersion: api.N11,
			Id:          "w_cli",
			Region:      "cn-gd",
			Currency:    "CNY",
			Balance:     api.Money{Amount: "100.00", Currency: "CNY"},
			Held:        api.Money{Amount: "20.00", Currency: "CNY"},
			Available:   api.Money{Amount: "80.00", Currency: "CNY"},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/wallet", f.handleGet)
	mux.HandleFunc("POST /v1/wallet/topup", f.handleTopup)
	mux.HandleFunc("GET /v1/wallet/transactions", f.handleTransactions)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeWalletAPI) Close()      { f.server.Close() }
func (f *fakeWalletAPI) URL() string { return f.server.URL }

func (f *fakeWalletAPI) takeRequests() []walletAPIRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]walletAPIRequest(nil), f.requests...)
	f.requests = nil
	return out
}

func (f *fakeWalletAPI) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, r.URL.RequestURI(), body, quoteTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	f.mu.Lock()
	f.requests = append(f.requests, walletAPIRequest{
		method: r.Method, path: r.URL.RequestURI(), body: append([]byte(nil), body...),
		authorization: r.Header.Get("Authorization"), signature: r.Header.Get("X-QL-Agent-Sig"),
		idempotency: r.Header.Get("Idempotency-Key"),
	})
	f.mu.Unlock()
	return true
}

func (f *fakeWalletAPI) handleGet(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	f.mu.Lock()
	w2 := f.wallet
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, w2)
}

func (f *fakeWalletAPI) handleTransactions(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	f.mu.Lock()
	res := f.transactions
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, res)
}

func (f *fakeWalletAPI) handleTopup(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	f.mu.Lock()
	disabled := f.disabled
	f.mu.Unlock()
	if disabled {
		writeFakeQuoteError(w, http.StatusForbidden, apierr.CodeHumanApprovalRequired,
			"top-up requires human approval; fake payments are disabled", []string{"top up through the human approval flow"})
		return
	}
	var req api.WalletTopupRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid JSON request body", nil)
		return
	}
	if req.Amount.Currency != "CNY" {
		writeFakeQuoteError(w, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch, "currency mismatch", nil)
		return
	}
	amt, err := money.Parse(req.Amount.Amount, "CNY")
	if err != nil || !amt.IsPositive() {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid amount", nil)
		return
	}
	f.mu.Lock()
	bal, _ := money.Parse(f.wallet.Balance.Amount, "CNY")
	avail, _ := money.Parse(f.wallet.Available.Amount, "CNY")
	newBal, _ := bal.Add(amt)
	newAvail, _ := avail.Add(amt)
	f.wallet.Balance = api.Money{Amount: newBal.ValueString(), Currency: "CNY"}
	f.wallet.Available = api.Money{Amount: newAvail.ValueString(), Currency: "CNY"}
	updated := f.wallet
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, updated)
}

func newSignedInWalletApp(t *testing.T, fake *fakeWalletAPI, clock *fakeClock, stdout, stderr *bytes.Buffer) *App {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.pub = pub
	fake.mu.Unlock()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_wallet_cli", AgentName: "wallet cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     quoteTestToken,
		RefreshToken:    quoteTestRefresh,
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	return newQuoteCLIApp(t, fake.URL(), clock, store, stdout, stderr)
}

func TestCLIWalletGetAndTopup(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	fake := newFakeWalletAPI(t, clock)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newSignedInWalletApp(t, fake, clock, &out, &errOut)

	// wallet get JSON
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "wallet", "get"}); code != ExitOK {
		t.Fatalf("wallet get exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var w api.Wallet
	if err := json.Unmarshal(out.Bytes(), &w); err != nil {
		t.Fatalf("decode wallet JSON: %v (%s)", err, out.String())
	}
	if w.SpecVersion != api.N11 || w.Id != "w_cli" || w.Region != "cn-gd" || w.Currency != "CNY" ||
		w.Balance.Amount != "100.00" || w.Held.Amount != "20.00" || w.Available.Amount != "80.00" {
		t.Errorf("wallet JSON = %+v", w)
	}
	reqs := fake.takeRequests()
	if len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != "/v1/wallet" ||
		!strings.HasPrefix(reqs[0].authorization, "Bearer qla_") || reqs[0].signature == "" {
		t.Fatalf("wallet get requests = %+v", reqs)
	}

	// wallet get markdown
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "wallet", "get"}); code != ExitOK {
		t.Fatalf("wallet get md exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{"# Wallet", "w_cli", "cn-gd", "100.00 CNY", "20.00 CNY", "80.00 CNY"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("wallet md missing %q:\n%s", want, out.String())
		}
	}
	fake.takeRequests()

	// wallet topup JSON: fetches wallet for currency, then sends amount + idempotency key.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "wallet", "topup", "--amount", "50"}); code != ExitOK {
		t.Fatalf("wallet topup exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	w = api.Wallet{}
	if err := json.Unmarshal(out.Bytes(), &w); err != nil {
		t.Fatalf("decode topup JSON: %v (%s)", err, out.String())
	}
	if w.Balance.Amount != "150.00" || w.Available.Amount != "130.00" || w.Held.Amount != "20.00" {
		t.Errorf("topup wallet JSON = %+v", w)
	}
	reqs = fake.takeRequests()
	if len(reqs) != 2 || reqs[0].path != "/v1/wallet" || reqs[1].method != http.MethodPost || reqs[1].path != "/v1/wallet/topup" {
		t.Fatalf("topup requests = %+v", reqs)
	}
	if !strings.HasPrefix(reqs[1].idempotency, "ag_wallet_cli:") || len(reqs[1].idempotency) <= len("ag_wallet_cli:") {
		t.Errorf("topup idempotency key = %q", reqs[1].idempotency)
	}
	var sent api.WalletTopupRequest
	if err := json.Unmarshal(reqs[1].body, &sent); err != nil {
		t.Fatalf("decode sent topup body: %v", err)
	}
	if sent.Amount.Amount != "50.00" || sent.Amount.Currency != "CNY" {
		t.Errorf("sent topup = %+v", sent)
	}

	// wallet topup markdown
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "wallet", "topup", "--amount", "25.50"}); code != ExitOK {
		t.Fatalf("wallet topup md exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{"# Wallet topup", "w_cli", "175.50 CNY", "155.50 CNY"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("wallet topup md missing %q:\n%s", want, out.String())
		}
	}
}

func TestCLIWalletTransactions(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	fake := newFakeWalletAPI(t, clock)
	defer fake.Close()
	next := "9:ch_3"
	fake.transactions = api.WalletTransactionsResponse{
		SpecVersion: api.N11,
		NextCursor:  &next,
		Transactions: []api.WalletTransaction{{
			Id: "ch_3", Kind: api.WalletTransactionKindUsage,
			Amount:    api.Money{Amount: "1.200000", Currency: "CNY"},
			CreatedAt: time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC),
			LedgerSeq: 10, SourceRef: func() *string { s := "ls_1"; return &s }(),
		}, {
			Id: "ch_2", Kind: api.WalletTransactionKindPlanPurchase,
			Amount:    api.Money{Amount: "10.000000", Currency: "CNY"},
			CreatedAt: time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC),
			LedgerSeq: 9,
		}},
	}
	var out, errOut bytes.Buffer
	app := newSignedInWalletApp(t, fake, clock, &out, &errOut)

	// JSON default.
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "wallet", "tx", "--limit", "2", "--from", "24h", "--to", "2026-12-17T16:00:00Z", "--cursor", "11:ch_9"}); code != ExitOK {
		t.Fatalf("wallet tx exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var got api.WalletTransactionsResponse
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode wallet tx JSON: %v (%s)", err, out.String())
	}
	if got.SpecVersion != api.N11 || len(got.Transactions) != 2 || got.NextCursor == nil || *got.NextCursor != next ||
		got.Transactions[0].Id != "ch_3" || got.Transactions[0].SourceRef == nil || *got.Transactions[0].SourceRef != "ls_1" {
		t.Fatalf("wallet tx response = %+v", got)
	}
	reqs := fake.takeRequests()
	if len(reqs) != 1 || reqs[0].method != http.MethodGet || !strings.HasPrefix(reqs[0].path, "/v1/wallet/transactions?") ||
		!strings.Contains(reqs[0].path, "limit=2") || !strings.Contains(reqs[0].path, "from=24h") ||
		!strings.Contains(reqs[0].path, "cursor=11%3Ach_9") || reqs[0].signature == "" {
		t.Fatalf("wallet tx requests = %+v", reqs)
	}

	// Markdown table with next cursor.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "wallet", "tx"}); code != ExitOK {
		t.Fatalf("wallet tx md exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{"# Wallet transactions", "Time (UTC)", "usage", "1.200000 CNY", "plan_purchase", "ls_1", "Next cursor: `9:ch_3`"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("wallet tx md missing %q:\n%s", want, out.String())
		}
	}
	fake.takeRequests()

	// Local limit validation exits 2 without an API call.
	for _, args := range [][]string{
		{"wallet", "tx", "--limit", "101"},
		{"wallet", "tx", "--limit", "-1"},
	} {
		errOut.Reset()
		if code := app.Run(context.Background(), append([]string{"--api", fake.URL()}, args...)); code != ExitUsage {
			t.Errorf("%v exit=%d, want %d (stderr=%s)", args, code, ExitUsage, errOut.String())
		}
	}
	if reqs := fake.takeRequests(); len(reqs) != 0 {
		t.Errorf("local wallet tx validation called API: %+v", reqs)
	}
}

func TestCLIWalletErrors(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	fake := newFakeWalletAPI(t, clock)
	var out, errOut bytes.Buffer
	app := newSignedInWalletApp(t, fake, clock, &out, &errOut)

	// Local amount validation exits 2 without calling the API.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing amount", []string{"wallet", "topup"}},
		{"blank amount", []string{"wallet", "topup", "--amount", "   "}},
		{"zero amount", []string{"wallet", "topup", "--amount", "0"}},
		{"negative amount", []string{"wallet", "topup", "--amount", "-5"}},
		{"non-decimal amount", []string{"wallet", "topup", "--amount", "abc"}},
		{"too many decimals", []string{"wallet", "topup", "--amount", "1.1234567"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errOut.Reset()
			args := append([]string{"--api", fake.URL()}, tc.args...)
			if code := app.Run(context.Background(), args); code != ExitUsage {
				t.Errorf("exit=%d, want %d (stderr=%s stdout=%s)", code, ExitUsage, errOut.String(), out.String())
			}
		})
	}
	if reqs := fake.takeRequests(); len(reqs) != 0 {
		t.Errorf("local validation called the API: %+v", reqs)
	}

	// Disabled Fake rail -> 403 HUMAN_APPROVAL_REQUIRED, exit 4 with JSON error.
	fake.mu.Lock()
	fake.disabled = true
	fake.mu.Unlock()
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "wallet", "topup", "--amount", "10"}); code != ExitAPIError {
		t.Fatalf("disabled topup exit=%d, want %d (stdout=%s)", code, ExitAPIError, out.String())
	}
	if !strings.Contains(out.String(), `"code":"HUMAN_APPROVAL_REQUIRED"`) || !strings.Contains(out.String(), `"http":403`) {
		t.Errorf("disabled topup output = %s", out.String())
	}
	fake.takeRequests()

	// Not logged in -> usage error without API calls.
	emptyStore := NewFileStore(filepath.Join(t.TempDir(), "empty.json"))
	notLogged := newQuoteCLIApp(t, fake.URL(), clock, emptyStore, &out, &errOut)
	out.Reset()
	errOut.Reset()
	if code := notLogged.Run(context.Background(), []string{"--api", fake.URL(), "wallet", "get"}); code != ExitUsage {
		t.Fatalf("not logged in exit=%d, want %d (stderr=%s)", code, ExitUsage, errOut.String())
	}
	if reqs := fake.takeRequests(); len(reqs) != 0 {
		t.Errorf("not-logged-in wallet get called API: %+v", reqs)
	}

	fake.Close()
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "wallet", "get"}); code != ExitNetwork {
		t.Fatalf("closed server exit=%d, want %d", code, ExitNetwork)
	}
}
