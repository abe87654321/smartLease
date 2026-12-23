package security

// SI-45: the B5-14 provider performance billboard page (/market...) is a
// HUMAN surface behind the signed-in passkey session cookie:
//   (a) no session user -> 401 and no board/contract data;
//   (b) another user's contract -> 404 (no existence oracle);
//   (c) every write without a valid CSRF token -> 403 and no backend call;
//   (d) third-party provider names are HTML-escaped and labelled as the
//       provider's own text; no agent credential is accepted as a session.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/approval"
)

type si45MarketData struct {
	board      approval.MarketBoard
	contracts  []approval.MarketContract
	choiceCall int
	lockCall   int
	otherErr   bool
}

func (f *si45MarketData) MarketContracts(context.Context, string) ([]approval.MarketContract, error) {
	return f.contracts, nil
}
func (f *si45MarketData) MarketPreference(_ context.Context, _, contractID string) (approval.MarketPreference, error) {
	if f.otherErr && contractID == "ct_other" {
		return approval.MarketPreference{}, approval.ErrMarketNotFound
	}
	return approval.MarketPreference{ContractID: contractID, Mode: "default", Fallback: "next_best", RequestType: "chat"}, nil
}
func (f *si45MarketData) MarketBoard(_ context.Context, _ string, q approval.MarketBoardQuery) (approval.MarketBoard, error) {
	if f.otherErr && q.ContractID == "ct_other" {
		return approval.MarketBoard{}, approval.ErrMarketNotFound
	}
	b := f.board
	if q.ContractID != "" {
		b.SelectedContractID = q.ContractID
	}
	return b, nil
}
func (f *si45MarketData) MarketSetChoice(_ context.Context, _ string, in approval.MarketChoiceInput) (approval.MarketChoiceResult, error) {
	if f.otherErr && in.ContractID == "ct_other" {
		return approval.MarketChoiceResult{}, approval.ErrMarketNotFound
	}
	f.choiceCall++
	return approval.MarketChoiceResult{}, nil
}
func (f *si45MarketData) MarketSetLock(_ context.Context, _ string, in approval.MarketLockInput) (approval.MarketPreference, error) {
	if f.otherErr && in.ContractID == "ct_other" {
		return approval.MarketPreference{}, approval.ErrMarketNotFound
	}
	f.lockCall++
	return approval.MarketPreference{}, nil
}
func (f *si45MarketData) MarketHistory(_ context.Context, _ string, q approval.MarketHistoryQuery) (approval.MarketHistory, error) {
	if f.otherErr && q.ContractID == "ct_other" {
		return approval.MarketHistory{}, approval.ErrMarketNotFound
	}
	return approval.MarketHistory{Contract: f.board.Contracts[0], Contracts: f.contracts}, nil
}
func (f *si45MarketData) MarketSnapshot(context.Context, string, approval.MarketSnapshotQuery) (approval.MarketSnapshot, error) {
	return approval.MarketSnapshot{}, approval.ErrMarketNotFound
}
func (f *si45MarketData) MarketEvidence(context.Context, string, string, string, string) (approval.MarketEvidence, error) {
	return approval.MarketEvidence{}, approval.ErrMarketNotFound
}

func si45Handler(t *testing.T, now *time.Time, userID string, md approval.MarketData) (*http.ServeMux, string) {
	t.Helper()
	svc, err := approval.NewService(&si15Store{}, approval.Config{
		RPID: "app.ql.example", RPOrigins: []string{"https://app.ql.example"},
		Now: func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := approval.NewSessionCodec([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := approval.NewHandler(approval.HandlerConfig{Service: svc, Codec: codec, SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	h.SetMarketData(md)
	mux := http.NewServeMux()
	h.Register(mux)
	if userID == "" {
		return mux, ""
	}
	sess, err := codec.New()
	if err != nil {
		t.Fatal(err)
	}
	sess.UserID = userID
	cookie, err := codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	return mux, cookie
}

func si45Request(mux *http.ServeMux, method, path, cookie, csrf string, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if cookie != "" {
		req.Header.Set("Cookie", approval.CookieName+"="+cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func si45Fixture() *si45MarketData {
	md := &si45MarketData{otherErr: true}
	md.board = approval.MarketBoard{
		Region: "cn-gd", Currency: "CNY", Models: []string{"DeepSeek-V4.1-Flash"},
		Contracts: []approval.MarketContract{{
			ID: "ct_mine", Kind: "flow", WalletID: "w_mine", Region: "cn-gd",
			Currency: "CNY", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12", Quant: "fp8",
		}},
		SelectedContractID: "ct_mine", Model: "DeepSeek-V4.1-Flash",
		RequestType: "chat", Sort: "answer_time",
		Preference: approval.MarketPreference{ContractID: "ct_mine", Mode: "default", Fallback: "next_best", RequestType: "chat"},
		Variants: []approval.MarketVariant{{
			RecipeID: "rc-12", Quant: "fp8",
			ComputedAt: time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC), HasComputed: true, SnapshotID: 5,
			Rows: []approval.MarketRow{{
				OfferID:   "of_a",
				Provider:  approval.MarketText{Text: `<script>alert('si45')</script>`, Untrusted: true},
				NodeClass: "dgx-spark-128g", NodeCount: 1, NodesUp: 1, State: "ranked",
				Status: "ok", TypicalMS: si45Int64(1500), SlowCaseMS: si45Int64(2500),
				SuccessPct: "99.9", Checks: 100, Failures: 0, Rounds: 72,
				PriceAmount: "0.004400", PriceCurrency: "CNY", SameContract: true,
				Recommended: true, Reasons: []approval.MarketReason{{Code: "leads", Text: "Fastest."}},
			}},
		}},
	}
	md.contracts = md.board.Contracts
	return md
}

func si45Int64(v int64) *int64 { return &v }

func TestSec_SI45_MarketPageHumanOnlyAndEscapesProviderText(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 5, 0, 0, time.UTC)
	md := si45Fixture()
	mux, cookie := si45Handler(t, &now, "u_owner", md)

	// (a) signed out: every page/route is 401 and leaks no board data.
	for _, path := range []string{"/market", "/market/rows", "/market/history?contract=ct_mine", "/market/history.json?contract=ct_mine"} {
		rec := si45Request(mux, http.MethodGet, path, "", "", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s anonymous status=%d, want 401", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "si45") || strings.Contains(rec.Body.String(), "ct_mine") {
			t.Errorf("GET %s anonymous leaked data", path)
		}
	}

	// (a2) an agent Bearer credential is never a web session: no session cookie
	// still gets 401 on the pages and on the writes, with no board data.
	for _, tc := range []struct {
		method string
		path   string
		form   url.Values
	}{
		{http.MethodGet, "/market", nil},
		{http.MethodGet, "/market/rows", nil},
		{http.MethodPost, "/market/choice", url.Values{"contract_id": {"ct_mine"}, "mode": {"pinned"}, "offer_id": {"of_a"}}},
		{http.MethodPost, "/market/lock", url.Values{"contract_id": {"ct_mine"}, "locked": {"1"}}},
	} {
		var body *strings.Reader
		if tc.form != nil {
			body = strings.NewReader(tc.form.Encode())
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(tc.method, tc.path, body)
		if tc.form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.Header.Set("Authorization", "Bearer qla_si45_agent_token")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s with agent Bearer and no session status=%d, want 401", tc.method, tc.path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "ct_mine") || strings.Contains(rec.Body.String(), "Lessor") {
			t.Errorf("%s %s agent Bearer leaked board data", tc.method, tc.path)
		}
	}

	// (b) another user's contract is a 404 on pages and writes.
	for _, path := range []string{
		"/market?contract=ct_other", "/market/history?contract=ct_other", "/market/history.json?contract=ct_other",
	} {
		rec := si45Request(mux, http.MethodGet, path, cookie, "", nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s other contract status=%d, want 404", path, rec.Code)
		}
	}
	form := url.Values{"contract_id": {"ct_other"}, "mode": {"pinned"}, "offer_id": {"of_a"}, "request_type": {"chat"}}
	rec := si45Request(mux, http.MethodPost, "/market/choice", cookie, "", form)
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST choice without CSRF status=%d, want 403", rec.Code)
	}
	// Valid CSRF but another user's contract -> 404.
	codec, err := approval.NewSessionCodec([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	sess, err := codec.Decode(cookie)
	if err != nil {
		t.Fatal(err)
	}
	rec = si45Request(mux, http.MethodPost, "/market/choice", cookie, sess.CSRF, form)
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST choice other contract with CSRF status=%d, want 404", rec.Code)
	}
	if md.choiceCall != 0 {
		t.Fatal("a refused write reached the backend")
	}

	// (c) missing CSRF on both writes -> 403, no backend call.
	for _, path := range []string{"/market/choice", "/market/lock"} {
		rec := si45Request(mux, http.MethodPost, path, cookie, "", url.Values{"contract_id": {"ct_mine"}, "locked": {"1"}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s without CSRF status=%d, want 403", path, rec.Code)
		}
	}
	if md.choiceCall != 0 || md.lockCall != 0 {
		t.Fatal("a CSRF-less write reached the backend")
	}

	// (d) provider <script> name is HTML-escaped and labelled; strict headers
	// stay on and no inline style/script is introduced.
	page := si45Request(mux, http.MethodGet, "/market?contract=ct_mine", cookie, "", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /market status=%d body=%s", page.Code, page.Body.String())
	}
	body := page.Body.String()
	if strings.Contains(body, "<script>alert('si45')</script>") {
		t.Fatal("provider name rendered as raw HTML")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(&#39;si45&#39;)&lt;/script&gt;") {
		t.Fatalf("provider name not HTML-escaped:\n%s", body)
	}
	if !strings.Contains(body, "provider's own name") {
		t.Fatal("provider name not labelled as the provider's own text")
	}
	if strings.Count(strings.ToLower(body), "<script") != 1 {
		t.Errorf("expected one external script tag, got %d", strings.Count(strings.ToLower(body), "<script"))
	}
	if strings.Contains(body, " style=") {
		t.Error("inline style attribute present (CSP blocks it)")
	}
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	if page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing strict headers: Cache-Control=%q XFO=%q", page.Header().Get("Cache-Control"), page.Header().Get("X-Frame-Options"))
	}
	_ = errors.Is
}
