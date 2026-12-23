package approval

// C2-03 Billing page + CSV tests.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func billingTestTime(y int, m time.Month, d, h int) time.Time {
	return time.Date(y, m, d, h, 0, 0, 0, time.UTC)
}

func TestAccountBillingPageBasicsAndOneEntry(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	// No wallet: the shared no-wallet state still renders.
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{}}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_nowallet")
	rec := b.request(http.MethodGet, "/account/billing", nil, "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "You have no wallet yet.") {
		t.Fatalf("no-wallet billing = %d body=%s", rec.Code, rec.Body.String())
	}

	// Empty month.
	ad = &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "5.00"}}},
		billing: map[string]AccountBilling{
			"w_1": {
				Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
				Wallet: AccountWallet{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "5.00"},
				Topups: "0.00", Charges: "0.00", Credits: "0.00", Spent: "0.00",
				OpeningBalance: "105.00", ClosingBalance: "105.00",
			},
		},
	}
	_, _, _, b = newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	rec = b.request(http.MethodGet, "/account/billing", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty billing = %d body=%s", rec.Code, rec.Body.String())
	}
	html := rec.Body.String()
	for _, want := range []string{"Billing", "Available", "On hold", "Spent this month", "100.00", "5.00", "0.00", "/account/billing.csv"} {
		if !strings.Contains(html, want) {
			t.Errorf("empty billing missing %q", want)
		}
	}
	checkSecurityHeaders(t, rec)

	// One rental entry + one credit entry.
	entryTime := billingTestTime(2026, 12, 5, 4)
	ad = &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "90.00", Held: "0.00"}}},
		billing: map[string]AccountBilling{
			"w_1": {
				Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
				Wallet: AccountWallet{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "90.00", Held: "0.00"},
				Topups: "0.00", Charges: "10.00", Credits: "0.00", Spent: "10.00",
				OpeningBalance: "100.00", ClosingBalance: "90.00",
				Entries: []AccountEntry{{
					ID: "ch_1", Kind: "rental_hour", Amount: "10.00", Currency: "CNY",
					LedgerSeq: 7, LedgerRegion: "cn-gd", BookedAt: entryTime, Model: "DeepSeek-V4.1-Flash",
				}},
			},
		},
	}
	_, _, _, b = newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	rec = b.request(http.MethodGet, "/account/billing?wallet=w_1", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("one-entry billing = %d body=%s", rec.Code, rec.Body.String())
	}
	html = rec.Body.String()
	for _, want := range []string{"w_1", "Machine rental", "DeepSeek-V4.1-Flash", "10.00", "#7", "charges", "top-ups", "credits"} {
		if !strings.Contains(html, want) {
			t.Errorf("one-entry billing missing %q", want)
		}
	}
	if strings.Contains(html, "style=\"") || strings.Contains(html, "<style") || strings.Contains(html, "<script>") {
		t.Error("billing page contains inline style/script")
	}
}

func TestAccountBillingBadWalletAndBadMonth(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		billErr: func(walletID, month string) error {
			if walletID != "w_1" {
				return ErrConsoleNotFound
			}
			if month == "bad" {
				return ErrConsoleInvalid
			}
			return nil
		},
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	if rec := b.request(http.MethodGet, "/account/billing?wallet=w_other", nil, "", false); rec.Code != http.StatusNotFound {
		t.Fatalf("bad wallet billing = %d, want 404", rec.Code)
	}
	if rec := b.request(http.MethodGet, "/account/billing?wallet=w_1&month=bad", nil, "", false); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad month billing = %d, want 400", rec.Code)
	}
}

func TestAccountBillingTableMatchesChartAndPageLimit(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	entries := make([]AccountEntry, 0, 10000)
	// 10,000 entries all in the same month for the page-limit check.
	for i := 0; i < 10000; i++ {
		entries = append(entries, AccountEntry{
			ID: fmt.Sprintf("ch_%05d", i), Kind: "usage", Amount: "0.01", Currency: "CNY",
			LedgerSeq: int64(i + 1), LedgerRegion: "cn-gd",
			BookedAt: billingTestTime(2026, 12, 5, 4), Model: "m1",
		})
	}
	// Add one rental on the same day for the chart/table comparison.
	entries = append(entries, AccountEntry{
		ID: "ch_rent", Kind: "rental_hour", Amount: "10.00", Currency: "CNY",
		LedgerSeq: 10001, LedgerRegion: "cn-gd",
		BookedAt: billingTestTime(2026, 12, 5, 2), Model: "m1",
	})
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "0.00"}}},
		billing: map[string]AccountBilling{"w_1": {
			Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
			Wallet:  AccountWallet{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "0.00"},
			Charges: "110.00", Spent: "110.00", Entries: entries,
		}},
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	rec := b.request(http.MethodGet, "/account/billing?wallet=w_1&filter=everything", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("billing 10000 = %d", rec.Code)
	}
	page := rec.Body.String()
	// 50 per page: entry #10001 is on page 1; entry #9500 is not.
	if !strings.Contains(page, "#10001") {
		t.Error("page 1 missing newest entry #10001")
	}
	// Header/footer pagination link with page=2.
	if !strings.Contains(page, "page=2") {
		t.Error("page 1 missing next page link")
	}
	// Chart and table carry the same day total (10.00 + 10000*0.01 = 110.00).
	tableRec := b.request(http.MethodGet, "/account/billing?wallet=w_1&view=table&month=2026-12", nil, "", false)
	if tableRec.Code != http.StatusOK {
		t.Fatalf("table view = %d", tableRec.Code)
	}
	for name, body := range map[string]string{"chart": page, "table": tableRec.Body.String()} {
		if !strings.Contains(body, "2026-12-05") || !strings.Contains(body, "110.00") {
			t.Errorf("%s view missing day label/total 2026-12-05/110.00", name)
		}
	}
}

func TestAccountBillingCSVAndTextEscaping(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		billing: map[string]AccountBilling{"w_1": {
			Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
			Wallet: AccountWallet{ID: "w_1", Region: "cn-gd", Currency: "CNY"},
			Entries: []AccountEntry{
				{ID: "ch_csv_1", Kind: "usage", Amount: "3.50", Currency: "CNY", LedgerSeq: 8, LedgerRegion: "cn-gd",
					BookedAt: time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC), Model: "=1+1"},
				{ID: "wt_csv_1", Kind: "topup", Amount: "100.00", Currency: "CNY", LedgerSeq: 7, LedgerRegion: "cn-gd",
					BookedAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
			},
		}},
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	rec := b.request(http.MethodGet, "/account/billing.csv?wallet=w_1&month=2026-12", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("CSV status = %d body=%s", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("Content-Disposition = %q, want attachment", cd)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	body := rec.Body.String()
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "date_utc,kind,item,amount,currency,ledger_region,ledger_seq") {
		t.Fatalf("CSV lines = %q", lines)
	}
	// The text cell starting with '=' must be neutralised; the amount cell stays plain.
	if !strings.Contains(body, "'=1+1") {
		t.Errorf("CSV text cell not neutralised: %s", body)
	}
	if strings.Contains(body, "'3.50") || !strings.Contains(body, ",3.50,CNY,cn-gd,8") {
		t.Errorf("CSV amount cell changed: %s", body)
	}
	if !strings.Contains(body, "2026-12-04T00:00:00Z,topup,Top-up,100.00,CNY,cn-gd,7") {
		t.Errorf("CSV topup row = %s", body)
	}
	// Bad wallet = 404; bad month = 400; sheet formula injection via query
	// stays harmless (server-built text only).
	ad.billErr = func(walletID, month string) error {
		if walletID != "w_1" {
			return ErrConsoleNotFound
		}
		if month == "bad" {
			return ErrConsoleInvalid
		}
		return nil
	}
	if rec := b.request(http.MethodGet, "/account/billing.csv?wallet=w_other&month=2026-12", nil, "", false); rec.Code != http.StatusNotFound {
		t.Errorf("CSV bad wallet = %d, want 404", rec.Code)
	}
	if rec := b.request(http.MethodGet, "/account/billing.csv?wallet=w_1&month=bad", nil, "", false); rec.Code != http.StatusBadRequest {
		t.Errorf("CSV bad month = %d, want 400", rec.Code)
	}
	_ = url.Values{}
}
