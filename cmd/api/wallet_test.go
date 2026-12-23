package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/wallet"
)

// walletPolicyStore is a policy.Store fake for wallet top-up policy gating
// tests: one policy served for any agent id (Agent normalized to the caller).
type walletPolicyStore struct {
	pol *policy.Policy
	err error
}

func (s *walletPolicyStore) GetLatestPolicy(_ context.Context, agentID string) (policy.PolicyRecord, error) {
	if s.err != nil {
		return policy.PolicyRecord{}, s.err
	}
	if s.pol == nil {
		return policy.PolicyRecord{}, policy.ErrNotFound
	}
	p := *s.pol
	p.Agent = agentID
	body, hash, err := policy.CanonicalBody(p)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	return policy.PolicyRecord{ID: "pol_wallet", Version: 1, AgentID: agentID, Body: body, BodyHash: hash}, nil
}
func (s *walletPolicyStore) GetPolicyAgentContext(context.Context, string) (policy.AgentContext, error) {
	return policy.AgentContext{}, policy.ErrNotFound
}
func (s *walletPolicyStore) CreateProposal(context.Context, policy.CreateProposalParams) error {
	return errors.New("not implemented")
}
func (s *walletPolicyStore) ApproveProposal(context.Context, policy.ApproveProposalParams) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, errors.New("not implemented")
}
func (s *walletPolicyStore) SetPolicyAsOwner(context.Context, policy.SetPolicyAsOwnerParams) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, errors.New("not implemented")
}

func defaultWalletPolicy() policy.Policy {
	return policy.Policy{
		Version:  1,
		Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "auto", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
		Topup:   &policy.Topup{Enabled: true, IfBalanceBelow: "100.00", MaxTopup: "500.00"},
	}
}

func (f *fakeAuthStore) GetWalletByID(_ context.Context, walletID string) (wallet.Wallet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wallet == nil || f.wallet.ID != walletID {
		return wallet.Wallet{}, wallet.ErrNotFound
	}
	return *f.wallet, nil
}

func (f *fakeAuthStore) ListWalletTransactions(_ context.Context, params wallet.ListTransactionsParams) ([]wallet.Transaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wallet == nil || f.wallet.ID != params.WalletID {
		return nil, wallet.ErrNotFound
	}
	out := make([]wallet.Transaction, 0, len(f.transactions))
	for _, tx := range f.transactions {
		if params.From != nil && tx.CreatedAt.Before(*params.From) {
			continue
		}
		if params.To != nil && !tx.CreatedAt.Before(*params.To) {
			continue
		}
		if params.BeforeSeq > 0 {
			if tx.LedgerSeq > params.BeforeSeq || (tx.LedgerSeq == params.BeforeSeq && tx.ID >= params.BeforeID) {
				continue
			}
		}
		out = append(out, tx)
	}
	if len(out) > params.FetchLimit {
		out = out[:params.FetchLimit]
	}
	return out, nil
}

func (f *fakeAuthStore) TopupWallet(_ context.Context, params wallet.TopupParams) (wallet.Wallet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.topupCalls++
	f.topupParams = append(f.topupParams, params)
	if f.wallet == nil || f.wallet.ID != params.WalletID {
		return wallet.Wallet{}, wallet.ErrNotFound
	}
	bal, err := money.Parse(f.wallet.Balance, f.wallet.Currency)
	if err != nil {
		return wallet.Wallet{}, err
	}
	newBal, err := bal.Add(params.Amount)
	if err != nil {
		return wallet.Wallet{}, err
	}
	updated := *f.wallet
	updated.Balance = newBal.ValueString()
	f.wallet = &updated
	return updated, nil
}

type walletTestEnv struct {
	handler     http.Handler
	store       *fakeAuthStore
	policyStore *walletPolicyStore
	priv        ed25519.PrivateKey
	token       string
	agent       string
	now         time.Time
}

func newWalletTestEnv(t *testing.T, devFakePayments bool) *walletTestEnv {
	t.Helper()
	def := defaultWalletPolicy()
	return newWalletTestEnvWithPolicy(t, devFakePayments, &walletPolicyStore{pol: &def})
}

func newWalletTestEnvWithPolicy(t *testing.T, devFakePayments bool, polStore *walletPolicyStore) *walletTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	store.wallet = &wallet.Wallet{
		ID: "w_1", UserID: "u_1", RegionID: "cn-gd", Currency: "CNY",
		Balance: "100.000000", Held: "0.000000",
	}
	const token = "qla_wallet_access_token_value"
	hash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
		TokenHash: hash[:], AgentID: "ag_wallet", WalletID: "w_1",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(store, stubApprovalStore{}, polStore, store, store, Config{
		AppBaseURL:      "https://app.ql.example",
		SessionSecret:   []byte("0123456789abcdef0123456789abcdef"),
		Now:             func() time.Time { return now },
		DevFakePayments: devFakePayments,
		Logger:          redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &walletTestEnv{handler: h, store: store, policyStore: polStore, priv: priv, token: token, agent: "ag_wallet", now: now}
}

func (e *walletTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, raw, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func assertAPIMoney(t *testing.T, name string, got api.Money, wantAmount, wantCurrency string) {
	t.Helper()
	if got.Amount != wantAmount || got.Currency != wantCurrency {
		t.Errorf("%s = %+v, want %s %s", name, got, wantAmount, wantCurrency)
	}
}

func TestWalletGetEndpoint(t *testing.T) {
	env := newWalletTestEnv(t, false)

	status, body := env.do(t, http.MethodGet, "/v1/wallet", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/wallet status = %d body=%s", status, body)
	}
	var w api.Wallet
	if err := json.Unmarshal(body, &w); err != nil {
		t.Fatalf("decode wallet: %v (%s)", err, body)
	}
	if w.SpecVersion != api.N11 || w.Id != "w_1" || w.Region != "cn-gd" || w.Currency != "CNY" {
		t.Errorf("wallet identity = %+v", w)
	}
	assertAPIMoney(t, "balance", w.Balance, "100.00", "CNY")
	assertAPIMoney(t, "held", w.Held, "0.00", "CNY")
	assertAPIMoney(t, "available", w.Available, "100.00", "CNY")

	// API balance is total funds; available excludes holds (DB balance).
	env.store.wallet.Balance = "31.000000"
	env.store.wallet.Held = "69.000000"
	status, body = env.do(t, http.MethodGet, "/v1/wallet", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/wallet (held) status = %d body=%s", status, body)
	}
	w = api.Wallet{}
	if err := json.Unmarshal(body, &w); err != nil {
		t.Fatal(err)
	}
	assertAPIMoney(t, "balance", w.Balance, "100.00", "CNY")
	assertAPIMoney(t, "held", w.Held, "69.00", "CNY")
	assertAPIMoney(t, "available", w.Available, "31.00", "CNY")

	// Wallet lookup is scoped to the token principal's wallet, never others.
	env.store.wallet = &wallet.Wallet{ID: "w_other", RegionID: "cn-gd", Currency: "CNY", Balance: "999.00", Held: "0.00"}
	status, body = env.do(t, http.MethodGet, "/v1/wallet", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("missing principal wallet status = %d body=%s, want 404", status, body)
	}
	envErr := decodeQuoteError(t, body)
	if envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 404 {
		t.Errorf("missing wallet error = %+v", envErr)
	}

	// Unsigned read is rejected.
	req := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "UNAUTHENTICATED") {
		t.Errorf("unsigned GET /v1/wallet status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestWalletTransactionsEndpoint(t *testing.T) {
	env := newWalletTestEnv(t, true)
	base := env.now.Add(-time.Hour)
	env.store.transactions = []wallet.Transaction{
		{ID: "ch_3", Kind: "usage", Amount: "1.200000", Currency: "CNY", CreatedAt: base.Add(time.Hour), LedgerSeq: 9, SourceRef: "ls_1"},
		{ID: "ch_2", Kind: "plan_purchase", Amount: "10.000000", Currency: "CNY", CreatedAt: base, LedgerSeq: 8, SourceRef: "ct_1"},
		{ID: "ch_1", Kind: "credit", Amount: "2.000000", Currency: "CNY", CreatedAt: base.Add(-time.Hour), LedgerSeq: 7, SourceRef: "ls_1"},
	}

	status, body := env.do(t, http.MethodGet, "/v1/wallet/transactions?limit=2", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("transactions status=%d body=%s", status, body)
	}
	var page api.WalletTransactionsResponse
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode transactions: %v (%s)", err, body)
	}
	if page.SpecVersion != api.N11 || len(page.Transactions) != 2 || page.NextCursor == nil || *page.NextCursor != "8:ch_2" {
		t.Fatalf("first page = %+v", page)
	}
	tx := page.Transactions[0]
	if tx.Id != "ch_3" || tx.Kind != api.WalletTransactionKindUsage || tx.Amount.Amount != "1.200000" ||
		tx.Amount.Currency != "CNY" || tx.LedgerSeq != 9 || tx.SourceRef == nil || *tx.SourceRef != "ls_1" {
		t.Fatalf("first transaction = %+v", tx)
	}
	if page.Transactions[1].Kind != api.WalletTransactionKindPlanPurchase {
		t.Fatalf("second transaction kind = %q, want plan_purchase", page.Transactions[1].Kind)
	}
	// Follow next_cursor: older page, no cursor on the last page.
	status, body = env.do(t, http.MethodGet, "/v1/wallet/transactions?limit=2&cursor=8:ch_2", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("second page status=%d body=%s", status, body)
	}
	var page2 api.WalletTransactionsResponse
	if err := json.Unmarshal(body, &page2); err != nil {
		t.Fatalf("decode second page: %v", err)
	}
	if len(page2.Transactions) != 1 || page2.Transactions[0].Id != "ch_1" || page2.NextCursor != nil {
		t.Fatalf("second page = %+v", page2)
	}
	// Window filters (from relative duration and RFC3339 to).
	status, body = env.do(t, http.MethodGet, "/v1/wallet/transactions?from=30m&to="+uriEscape(base.Add(30*time.Minute).Format(time.RFC3339)), nil, nil)
	if status != http.StatusOK {
		t.Fatalf("filtered status=%d body=%s", status, body)
	}
	var filtered api.WalletTransactionsResponse
	if err := json.Unmarshal(body, &filtered); err != nil {
		t.Fatal(err)
	}
	if len(filtered.Transactions) != 1 || filtered.Transactions[0].Id != "ch_2" {
		t.Fatalf("filtered transactions = %+v", filtered)
	}
	// Bad query values are 400 and unauthenticated is 401.
	for _, path := range []string{
		"/v1/wallet/transactions?limit=0",
		"/v1/wallet/transactions?limit=101",
		"/v1/wallet/transactions?cursor=bad",
		"/v1/wallet/transactions?from=not-a-time",
		"/v1/wallet/transactions?from=2026-12-17T12:00:00Z&to=2026-12-17T11:00:00Z",
	} {
		status, body := env.do(t, http.MethodGet, path, nil, nil)
		if status != http.StatusBadRequest {
			t.Errorf("GET %s status=%d body=%s, want 400", path, status, body)
		}
	}
}

func uriEscape(s string) string {
	r := strings.NewReplacer(":", "%3A", "+", "%2B")
	return r.Replace(s)
}

func TestWalletTopupEndpoint(t *testing.T) {
	env := newWalletTestEnv(t, true)

	topupBody := func(amount, currency string) []byte {
		raw, _ := json.Marshal(map[string]any{"amount": map[string]string{"amount": amount, "currency": currency}})
		return raw
	}
	idem := map[string]string{"Idempotency-Key": "ag_wallet:key-1"}

	status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), idem)
	if status != http.StatusOK {
		t.Fatalf("topup status = %d body=%s", status, body)
	}
	var w api.Wallet
	if err := json.Unmarshal(body, &w); err != nil {
		t.Fatalf("decode topup wallet: %v (%s)", err, body)
	}
	if w.SpecVersion != api.N11 || w.Id != "w_1" || w.Currency != "CNY" {
		t.Errorf("topup wallet = %+v", w)
	}
	assertAPIMoney(t, "balance", w.Balance, "150.00", "CNY")
	assertAPIMoney(t, "held", w.Held, "0.00", "CNY")
	assertAPIMoney(t, "available", w.Available, "150.00", "CNY")

	env.store.mu.Lock()
	calls := env.store.topupCalls
	params := append([]wallet.TopupParams(nil), env.store.topupParams...)
	env.store.mu.Unlock()
	if calls != 1 || len(params) != 1 {
		t.Fatalf("topup store calls = %d params = %+v", calls, params)
	}
	p := params[0]
	if p.WalletID != "w_1" || p.AgentID != "ag_wallet" || p.Amount.Currency() != "CNY" ||
		p.Amount.ValueString() != "50.00" || p.Rail != "fake" || !strings.HasPrefix(p.PaymentRef, "fake_") ||
		!p.At.Equal(env.now) || p.At.Location() != time.UTC {
		t.Errorf("topup params = %+v", p)
	}

	// Top-up preserves held funds and credits available balance.
	env.store.wallet.Balance = "31.000000"
	env.store.wallet.Held = "69.000000"
	status, body = env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), map[string]string{"Idempotency-Key": "ag_wallet:key-2"})
	if status != http.StatusOK {
		t.Fatalf("topup with holds status = %d body=%s", status, body)
	}
	w = api.Wallet{}
	if err := json.Unmarshal(body, &w); err != nil {
		t.Fatal(err)
	}
	assertAPIMoney(t, "balance", w.Balance, "150.00", "CNY")
	assertAPIMoney(t, "held", w.Held, "69.00", "CNY")
	assertAPIMoney(t, "available", w.Available, "81.00", "CNY")
}

func TestWalletTopupEndpointErrors(t *testing.T) {
	topupBody := func(amount, currency string) []byte {
		raw, _ := json.Marshal(map[string]any{"amount": map[string]string{"amount": amount, "currency": currency}})
		return raw
	}
	idem := map[string]string{"Idempotency-Key": "ag_wallet:key-1"}

	t.Run("dev fake disabled requires human approval", func(t *testing.T) {
		env := newWalletTestEnv(t, false)
		status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), idem)
		if status != http.StatusForbidden {
			t.Fatalf("disabled topup status = %d body=%s, want 403", status, body)
		}
		envErr := decodeQuoteError(t, body)
		if envErr.Error.Code != "HUMAN_APPROVAL_REQUIRED" || envErr.Error.HTTP != 403 {
			t.Errorf("disabled topup error = %+v", envErr)
		}
		if env.store.topupCalls != 0 || env.store.wallet.Balance != "100.000000" {
			t.Errorf("disabled topup credited wallet: calls=%d balance=%s", env.store.topupCalls, env.store.wallet.Balance)
		}
	})

	t.Run("idempotency key required", func(t *testing.T) {
		env := newWalletTestEnv(t, true)
		status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), nil)
		if status != http.StatusBadRequest {
			t.Fatalf("missing idempotency status = %d body=%s, want 400", status, body)
		}
		envErr := decodeQuoteError(t, body)
		if envErr.Error.Code != "IDEMPOTENCY_KEY_REQUIRED" || envErr.Error.HTTP != 400 {
			t.Errorf("missing idempotency error = %+v", envErr)
		}

		status, body = env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), map[string]string{"Idempotency-Key": "   "})
		if status != http.StatusBadRequest {
			t.Fatalf("blank idempotency status = %d body=%s, want 400", status, body)
		}
		envErr = decodeQuoteError(t, body)
		if envErr.Error.Code != "IDEMPOTENCY_KEY_REQUIRED" || envErr.Error.HTTP != 400 {
			t.Errorf("blank idempotency error = %+v", envErr)
		}
		if env.store.topupCalls != 0 {
			t.Errorf("missing idempotency credited wallet")
		}
	})

	t.Run("invalid amounts", func(t *testing.T) {
		env := newWalletTestEnv(t, true)
		for i, tc := range []struct {
			name string
			body []byte
		}{
			{"malformed JSON", []byte("{bad")},
			{"missing amount", []byte(`{}`)},
			{"zero amount", topupBody("0.00", "CNY")},
			{"negative amount", topupBody("-5.00", "CNY")},
			{"non-decimal amount", topupBody("abc", "CNY")},
			{"bad currency", topupBody("10.00", "ZZZ")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				headers := map[string]string{"Idempotency-Key": fmt.Sprintf("ag_wallet:invalid-%d", i)}
				status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", tc.body, headers)
				if status != http.StatusBadRequest {
					t.Fatalf("status = %d body=%s, want 400", status, body)
				}
				envErr := decodeQuoteError(t, body)
				if envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 400 {
					t.Errorf("error = %+v", envErr)
				}
			})
		}
		if env.store.topupCalls != 0 || env.store.wallet.Balance != "100.000000" {
			t.Errorf("invalid amounts credited wallet: calls=%d balance=%s", env.store.topupCalls, env.store.wallet.Balance)
		}
	})

	t.Run("currency mismatch REGION_MISMATCH", func(t *testing.T) {
		env := newWalletTestEnv(t, true)
		status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "USD"), idem)
		if status != http.StatusUnprocessableEntity {
			t.Fatalf("currency mismatch status = %d body=%s, want 422", status, body)
		}
		envErr := decodeQuoteError(t, body)
		if envErr.Error.Code != "REGION_MISMATCH" || envErr.Error.HTTP != 422 {
			t.Errorf("currency mismatch error = %+v", envErr)
		}
		if env.store.topupCalls != 0 || env.store.wallet.Balance != "100.000000" {
			t.Errorf("currency mismatch credited wallet: calls=%d balance=%s", env.store.topupCalls, env.store.wallet.Balance)
		}
	})

	t.Run("missing wallet", func(t *testing.T) {
		env := newWalletTestEnv(t, true)
		env.store.wallet = &wallet.Wallet{ID: "w_other", Currency: "CNY", Balance: "1", Held: "0"}
		status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), idem)
		if status != http.StatusNotFound {
			t.Fatalf("missing wallet status = %d body=%s, want 404", status, body)
		}
		envErr := decodeQuoteError(t, body)
		if envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 404 {
			t.Errorf("missing wallet error = %+v", envErr)
		}
		if env.store.topupCalls != 0 {
			t.Errorf("missing wallet credited")
		}
	})

	t.Run("lease scope required", func(t *testing.T) {
		env := newWalletTestEnv(t, true)
		hash := sha256.Sum256([]byte(env.token))
		rec := env.store.accessTokens[hex.EncodeToString(hash[:])]
		rec.Scopes = []string{"read"}
		env.store.accessTokens[hex.EncodeToString(hash[:])] = rec
		status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody("50.00", "CNY"), idem)
		if status != http.StatusForbidden {
			t.Fatalf("read-only topup status=%d body=%s, want 403", status, body)
		}
		envErr := decodeQuoteError(t, body)
		if envErr.Error.Code != "FORBIDDEN_SCOPE" || envErr.Error.HTTP != 403 {
			t.Errorf("read-only topup error = %+v", envErr)
		}
		if env.store.topupCalls != 0 || env.store.wallet.Balance != "100.000000" {
			t.Errorf("read-only topup credited: calls=%d balance=%s", env.store.topupCalls, env.store.wallet.Balance)
		}
	})

	t.Run("policy gate requires enabled and within max_topup", func(t *testing.T) {
		cases := []struct {
			name    string
			store   *walletPolicyStore
			amount  string
			wantErr bool
		}{
			{"policy missing", &walletPolicyStore{}, "50.00", true},
			{"policy lookup error", &walletPolicyStore{err: errors.New("boom")}, "50.00", true},
			{"topup section missing", func() *walletPolicyStore {
				p := defaultWalletPolicy()
				p.Topup = nil
				return &walletPolicyStore{pol: &p}
			}(), "50.00", true},
			{"topup disabled", func() *walletPolicyStore {
				p := defaultWalletPolicy()
				p.Topup.Enabled = false
				return &walletPolicyStore{pol: &p}
			}(), "50.00", true},
			{"bad max_topup", func() *walletPolicyStore {
				p := defaultWalletPolicy()
				p.Topup.MaxTopup = "not-a-number"
				return &walletPolicyStore{pol: &p}
			}(), "50.00", true},
			{"over max_topup", &walletPolicyStore{pol: func() *policy.Policy {
				p := defaultWalletPolicy()
				return &p
			}()}, "500.01", true},
			{"at max_topup allowed", &walletPolicyStore{pol: func() *policy.Policy {
				p := defaultWalletPolicy()
				return &p
			}()}, "500.00", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newWalletTestEnvWithPolicy(t, true, tc.store)
				status, body := env.do(t, http.MethodPost, "/v1/wallet/topup", topupBody(tc.amount, "CNY"),
					map[string]string{"Idempotency-Key": "ag_wallet:policy-" + strings.ReplaceAll(tc.name, " ", "-")})
				if tc.wantErr {
					if status != http.StatusForbidden {
						t.Fatalf("status=%d body=%s, want 403", status, body)
					}
					envErr := decodeQuoteError(t, body)
					if envErr.Error.Code != "HUMAN_APPROVAL_REQUIRED" || envErr.Error.HTTP != 403 {
						t.Fatalf("policy refusal error = %+v", envErr)
					}
					if env.store.topupCalls != 0 || env.store.wallet.Balance != "100.000000" {
						t.Fatalf("policy refusal credited: calls=%d balance=%s", env.store.topupCalls, env.store.wallet.Balance)
					}
					return
				}
				if status != http.StatusOK {
					t.Fatalf("status=%d body=%s, want 200", status, body)
				}
				var w api.Wallet
				if err := json.Unmarshal(body, &w); err != nil {
					t.Fatal(err)
				}
				assertAPIMoney(t, "balance", w.Balance, "600.00", "CNY")
			})
		}
	})

	t.Run("unsigned topup rejected", func(t *testing.T) {
		env := newWalletTestEnv(t, true)
		req := httptest.NewRequest(http.MethodPost, "/v1/wallet/topup", bytes.NewReader(topupBody("50.00", "CNY")))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "ag_wallet:key-1")
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "UNAUTHENTICATED") {
			t.Errorf("unsigned topup status=%d body=%s", rec.Code, rec.Body.String())
		}
		if env.store.topupCalls != 0 {
			t.Errorf("unsigned topup credited")
		}
	})
}
