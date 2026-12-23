package approval

// C2-04 Statement page tests.

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

type statementCompany struct {
	legal, address, reg string
}

func newStatementTestHandler(t *testing.T, now *time.Time, ad AccountData, company statementCompany) (*Handler, *testBrowser, *bytes.Buffer) {
	t.Helper()
	store := newFakeApprovalStore()
	svc := newTestService(t, store, now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h, err := NewHandler(HandlerConfig{
		Service: svc, Codec: codec, SecureCookies: false, Logger: logger,
		CompanyLegalName: company.legal, CompanyAddress: company.address, CompanyRegNo: company.reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.SetAccountData(ad)
	mux := http.NewServeMux()
	h.Register(mux)
	return h, &testBrowser{t: t, mux: mux, codec: codec}, &logs
}

func statementFake() *fakeAccountData {
	return &fakeAccountData{
		wallets:         map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "135.00", Held: "0.00"}}},
		statementMonths: map[string][]string{"w_1": {"2026-11"}},
		statements: map[string]AccountStatement{"w_1|2026-11": {
			AccountBilling: AccountBilling{
				Month: "2026-11", Timezone: "Asia/Shanghai", Currency: "CNY",
				Wallet: AccountWallet{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "135.00", Held: "0.00"},
				Topups: "50.00", Charges: "20.00", Credits: "5.00", Spent: "15.00",
				OpeningBalance: "100.00", ClosingBalance: "135.00",
				Entries: []AccountEntry{{ID: "ch_1", Kind: "rental_hour", Amount: "20.00", Currency: "CNY", LedgerSeq: 3, LedgerRegion: "cn-gd", BookedAt: time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC), Model: "m1"}},
			},
			Number: "cn-gd/2026-11/w_1",
		}},
	}
}

func TestAccountStatementMissingCompanySettings(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	full := statementCompany{legal: "SmartLease Ltd", address: "1 Main Road", reg: "REG-123"}
	for _, tc := range []struct {
		name string
		c    statementCompany
	}{
		{"missing legal name", statementCompany{address: full.address, reg: full.reg}},
		{"missing address", statementCompany{legal: full.legal, reg: full.reg}},
		{"missing registration number", statementCompany{legal: full.legal, address: full.address}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, b, _ := newStatementTestHandler(t, &now, statementFake(), tc.c)
			signInAccountBrowser(t, b, "u_1")
			rec := b.request(http.MethodGet, "/account/statement?wallet=w_1&month=2026-11", nil, "", false)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Statements are not ready yet.") {
				t.Errorf("missing ready message: %s", body)
			}
			if strings.Contains(body, "Statement number") || strings.Contains(body, "cn-gd/2026-11/w_1") {
				t.Errorf("statement rendered despite missing company setting")
			}
		})
	}
}

func TestAccountStatementRendersTotalsAndPrintButton(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	company := statementCompany{legal: "SmartLease Ltd", address: "1 Main Road", reg: "REG-123"}
	_, b, logs := newStatementTestHandler(t, &now, statementFake(), company)
	signInAccountBrowser(t, b, "u_1")
	// No month parameter picks the newest available statement month.
	rec := b.request(http.MethodGet, "/account/statement?wallet=w_1", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("statement status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Statement", "cn-gd/2026-11/w_1", "SmartLease Ltd", "1 Main Road", "REG-123",
		"Opening balance", "100.00", "Top-ups", "50.00", "Charges", "20.00",
		"Credits and refunds", "5.00", "Closing balance", "135.00",
		"This statement is not a tax invoice.", `id="print-btn"`, `/account/static/account.css`, `/account/static/account.js`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("statement missing %q", want)
		}
	}
	if strings.Contains(body, "style=\"") || strings.Contains(body, "<style") || strings.Contains(body, "<script>") {
		t.Error("statement page contains inline style/script")
	}
	checkSecurityHeaders(t, rec)
	if logs.Len() != 0 {
		t.Errorf("valid statement logged: %s", logs.String())
	}
}

func TestAccountStatementUnavailableMonthAndBadMonth(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	company := statementCompany{legal: "SmartLease Ltd", address: "1 Main Road", reg: "REG-123"}
	_, b, _ := newStatementTestHandler(t, &now, statementFake(), company)
	signInAccountBrowser(t, b, "u_1")
	// December is not over; September is before the opening row.
	for _, month := range []string{"2026-12", "2026-09"} {
		rec := b.request(http.MethodGet, "/account/statement?wallet=w_1&month="+month, nil, "", false)
		if rec.Code != http.StatusNotFound {
			t.Errorf("unavailable month %s status = %d, want 404", month, rec.Code)
			continue
		}
		if strings.Contains(rec.Body.String(), "Closing balance") {
			t.Errorf("statement data rendered for unavailable month %s", month)
		}
	}
	if rec := b.request(http.MethodGet, "/account/statement?wallet=w_1&month=bad", nil, "", false); rec.Code != http.StatusBadRequest {
		t.Errorf("bad month status = %d, want 400", rec.Code)
	}
	if rec := b.request(http.MethodGet, "/account/statement?wallet=w_other", nil, "", false); rec.Code != http.StatusNotFound {
		t.Errorf("other wallet status = %d, want 404", rec.Code)
	}
}

func TestAccountStatementBalanceMismatchShowsCheckingAndLogsWallet(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	company := statementCompany{legal: "SmartLease Ltd", address: "1 Main Road", reg: "REG-123"}
	ad := statementFake()
	ad.statementErr = func(walletID, month string) error {
		if walletID == "w_1" && month == "2026-11" {
			return ErrConsoleConflict
		}
		return nil
	}
	_, b, logs := newStatementTestHandler(t, &now, ad, company)
	signInAccountBrowser(t, b, "u_1")
	rec := b.request(http.MethodGet, "/account/statement?wallet=w_1&month=2026-11", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("mismatch statement status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "This statement is being checked.") {
		t.Errorf("mismatch page missing checking message: %s", body)
	}
	if strings.Contains(body, "Closing balance") || strings.Contains(body, "cn-gd/2026-11/w_1") {
		t.Error("unbalanced statement rendered")
	}
	logOut := logs.String()
	if strings.Count(logOut, "\n") != 1 || !strings.Contains(logOut, `"wallet_id":"w_1"`) {
		t.Errorf("expected one error log line with wallet_id w_1, got: %s", logOut)
	}
}

func TestAccountBillingListsAvailableStatementMonths(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		billing: map[string]AccountBilling{"w_1": {
			Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
			Wallet: AccountWallet{ID: "w_1", Region: "cn-gd", Currency: "CNY"},
		}},
		statementMonths: map[string][]string{"w_1": {"2026-11", "2026-10"}},
	}
	_, b, _ := newStatementTestHandler(t, &now, ad, statementCompany{})
	signInAccountBrowser(t, b, "u_1")
	rec := b.request(http.MethodGet, "/account/billing?wallet=w_1", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("billing status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"/account/statement?wallet=w_1&amp;month=2026-11", "/account/statement?wallet=w_1&amp;month=2026-10"} {
		if !strings.Contains(body, want) {
			t.Errorf("billing missing statement link %q", want)
		}
	}
}

var _ context.Context
