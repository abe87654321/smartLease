package approval

// B5-14 provider billboard / switch / history page tests.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeMarketData struct {
	contracts   []MarketContract
	prefs       map[string]MarketPreference
	board       MarketBoard
	boardErr    error
	history     MarketHistory
	historyErr  error
	snapshot    MarketSnapshot
	snapshotErr error
	evidence    MarketEvidence
	evidenceErr error

	choiceCalls []MarketChoiceInput
	lockCalls   []MarketLockInput
	trail       []MarketHistoryEntry
}

func newFakeMarketData() *fakeMarketData {
	return &fakeMarketData{prefs: map[string]MarketPreference{}}
}

func (f *fakeMarketData) MarketContracts(context.Context, string) ([]MarketContract, error) {
	return f.contracts, nil
}

func (f *fakeMarketData) MarketPreference(_ context.Context, _ string, contractID string) (MarketPreference, error) {
	if p, ok := f.prefs[contractID]; ok {
		return p, nil
	}
	for _, c := range f.contracts {
		if c.ID == contractID {
			return defaultFakePreference(contractID), nil
		}
	}
	return MarketPreference{}, ErrMarketNotFound
}

func defaultFakePreference(contractID string) MarketPreference {
	return MarketPreference{ContractID: contractID, Mode: "default", Fallback: "next_best", RequestType: "chat"}
}

func (f *fakeMarketData) MarketBoard(_ context.Context, _ string, q MarketBoardQuery) (MarketBoard, error) {
	if f.boardErr != nil {
		return MarketBoard{}, f.boardErr
	}
	if q.ContractID != "" && q.ContractID == "ct_other" {
		return MarketBoard{}, ErrMarketNotFound
	}
	b := f.board
	if q.ContractID != "" {
		b.SelectedContractID = q.ContractID
	}
	if p, ok := f.prefs[b.SelectedContractID]; ok {
		b.Preference = p
	}
	return b, nil
}

func fakeProvider(name string) MarketText {
	return MarketText{Text: name, Untrusted: true}
}

func (f *fakeMarketData) MarketSetChoice(_ context.Context, _ string, in MarketChoiceInput) (MarketChoiceResult, error) {
	if in.ContractID == "ct_other" {
		return MarketChoiceResult{}, ErrMarketNotFound
	}
	f.choiceCalls = append(f.choiceCalls, in)
	prev, ok := f.prefs[in.ContractID]
	if !ok {
		prev = defaultFakePreference(in.ContractID)
	}
	if in.ExpectedVersion != prev.Version {
		return MarketChoiceResult{}, ErrMarketConflict
	}
	cur := MarketPreference{
		ContractID: in.ContractID, Mode: in.Mode, OfferID: in.OfferID,
		Fallback: in.Fallback, RequestType: in.RequestType,
		OwnerLocked: prev.OwnerLocked, Version: prev.Version + 1, SetByKind: "user", SetByID: "u_m",
	}
	if cur.RouteTypeEmpty() {
		cur.RequestType = "chat"
	}
	if cur.Fallback == "" {
		cur.Fallback = "next_best"
	}
	if cur.Mode == "pinned" {
		if in.OfferID == "of_a" {
			cur.Offer = fakeProvider("Lessor A")
		} else if in.OfferID == "of_b" {
			cur.Offer = fakeProvider("Lessor B")
		}
	}
	f.prefs[in.ContractID] = cur
	f.trail = append(f.trail, MarketHistoryEntry{
		ID: int64(len(f.trail) + 1), Kind: "preference_changed",
		Actor:       MarketHistoryActor{Kind: "user", ID: "u_m"},
		FromOfferID: prev.OfferID, ToOfferID: cur.OfferID,
		From: prefOffer(prev), To: prefOffer(cur),
	})
	res := MarketChoiceResult{Previous: prev, Current: cur, From: prefOffer(prev), To: prefOffer(cur)}
	res.Switched = !(prev.Mode == cur.Mode && prev.OfferID == cur.OfferID && prev.Fallback == cur.Fallback && prev.RequestType == cur.RequestType)
	return res, nil
}

func (p MarketPreference) RouteTypeEmpty() bool { return p.RequestType == "" }

func prefOffer(p MarketPreference) MarketText {
	if p.Mode == "pinned" {
		if p.Offer.Text != "" {
			return p.Offer
		}
		return MarketText{Text: p.OfferID}
	}
	if p.Mode == "auto" {
		return MarketText{Text: "the best provider for chat"}
	}
	return MarketText{}
}

func (f *fakeMarketData) MarketSetLock(_ context.Context, _ string, in MarketLockInput) (MarketPreference, error) {
	if in.ContractID == "ct_other" {
		return MarketPreference{}, ErrMarketNotFound
	}
	f.lockCalls = append(f.lockCalls, in)
	p, ok := f.prefs[in.ContractID]
	if !ok || p.Mode == "default" {
		return MarketPreference{}, ErrMarketConflict
	}
	if in.ExpectedVersion != p.Version {
		return MarketPreference{}, ErrMarketConflict
	}
	p.OwnerLocked = in.Locked
	p.Version++
	f.prefs[in.ContractID] = p
	f.trail = append(f.trail, MarketHistoryEntry{
		ID: int64(len(f.trail) + 1), Kind: "lock_changed",
		Actor: MarketHistoryActor{Kind: "user", ID: "u_m"},
	})
	return p, nil
}

func (f *fakeMarketData) MarketHistory(_ context.Context, _ string, q MarketHistoryQuery) (MarketHistory, error) {
	if f.historyErr != nil {
		return MarketHistory{}, f.historyErr
	}
	if q.ContractID == "ct_other" {
		return MarketHistory{}, ErrMarketNotFound
	}
	h := f.history
	if h.Contract.ID == "" {
		for _, c := range f.contracts {
			if c.ID == q.ContractID {
				h.Contract = c
				break
			}
		}
	}
	h.Contracts = f.contracts
	if len(f.trail) > 0 && len(h.Changes) == 0 {
		h.Changes = f.trail
	}
	return h, nil
}

func (f *fakeMarketData) MarketSnapshot(_ context.Context, _ string, q MarketSnapshotQuery) (MarketSnapshot, error) {
	if f.snapshotErr != nil {
		return MarketSnapshot{}, f.snapshotErr
	}
	if q.ContractID == "ct_other" || q.SnapshotID <= 0 {
		return MarketSnapshot{}, ErrMarketNotFound
	}
	s := f.snapshot
	s.SnapshotID = q.SnapshotID
	return s, nil
}

func (f *fakeMarketData) MarketEvidence(_ context.Context, _ string, _ string, offerID, _ string) (MarketEvidence, error) {
	if f.evidenceErr != nil {
		return MarketEvidence{}, f.evidenceErr
	}
	if offerID == "" {
		return MarketEvidence{}, ErrMarketNotFound
	}
	ev := f.evidence
	ev.OfferID = offerID
	return ev, nil
}

func newMarketTestHandler(t *testing.T, now *time.Time, userID string, md MarketData) (*Handler, *Service, *testBrowser) {
	t.Helper()
	store := newFakeApprovalStore()
	svc := newTestService(t, store, now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{Service: svc, Codec: codec, SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	if md != nil {
		h.SetMarketData(md)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	if userID != "" {
		sess, err := codec.New()
		if err != nil {
			t.Fatal(err)
		}
		sess.UserID = userID
		cookie, err := codec.Encode(sess)
		if err != nil {
			t.Fatal(err)
		}
		b.cookie = cookie
		b.csrf = sess.CSRF
	}
	return h, svc, b
}

func marketTestBoard() MarketBoard {
	return MarketBoard{
		Region: "cn-gd", Currency: "CNY", Models: []string{"DeepSeek-V4.1-Flash"},
		Contracts: []MarketContract{{
			ID: "ct_1", Kind: "flow", WalletID: "w_1", Region: "cn-gd", Currency: "CNY",
			Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12", Quant: "fp8",
		}},
		SelectedContractID: "ct_1", Model: "DeepSeek-V4.1-Flash", RequestType: "chat", Sort: "answer_time",
		Preference: defaultFakePreference("ct_1"),
		Variants: []MarketVariant{{
			RecipeID: "rc-12", Quant: "fp8",
			ComputedAt: time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC), HasComputed: true,
			SnapshotID: 77,
			Rows: []MarketRow{{
				OfferID: "of_a", Provider: fakeProvider("Lessor A"), Platform: false,
				NodeClass: "dgx-spark-128g", NodeCount: 2, NodesUp: 2,
				Rank: intPtr(1), Recommended: true, Current: false, State: "ranked",
				Status: "ok", TypicalMS: int64Ptr(1500), SlowCaseMS: int64Ptr(2500),
				SuccessPct: "99.6", Checks: 288, Failures: 1, Rounds: 72,
				PriceAmount: "0.004400", PriceCurrency: "CNY", SameContract: true,
				Reasons:     []MarketReason{{Code: "leads", Text: "Finishes a typical chat answer in 1.5 s."}},
				LastCheckAt: time.Date(2026, 12, 23, 5, 59, 30, 0, time.UTC),
			}, {
				OfferID: "of_b", Provider: fakeProvider("Lessor B"), Platform: false,
				NodeClass: "l40s-48g", NodeCount: 1, NodesUp: 1,
				Rank: intPtr(2), Recommended: false, Current: true, State: "ranked",
				Status: "ok", TypicalMS: int64Ptr(2000), SlowCaseMS: int64Ptr(3000),
				SuccessPct: "99.1", Checks: 288, Failures: 2, Rounds: 72,
				PriceAmount: "0.004400", PriceCurrency: "CNY", SameContract: true,
				Reasons:     []MarketReason{{Code: "behind", Text: "Takes 2.0 s for a typical chat answer."}},
				LastCheckAt: time.Date(2026, 12, 23, 5, 59, 30, 0, time.UTC),
			}},
		}},
	}
}

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestMarketPagesRequireSignIn(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 5, 0, 0, time.UTC)
	md := newFakeMarketData()
	_, _, anon := newMarketTestHandler(t, &now, "", md)
	for _, path := range []string{"/market", "/market/rows", "/market/history", "/market/history.json?contract=ct_1"} {
		rec := anon.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s anonymous status=%d, want 401", path, rec.Code)
		}
	}
}

func TestMarketOtherUsersContractIs404(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 5, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.boardErr = ErrMarketNotFound
	_, _, b := newMarketTestHandler(t, &now, "u_1", md)
	for _, path := range []string{
		"/market?contract=ct_other", "/market/history?contract=ct_other",
		"/market/history.json?contract=ct_other", "/market?contract=ct_other&snapshot=9",
	} {
		rec := b.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s other contract status=%d, want 404", path, rec.Code)
		}
	}
	// An owner POST against another user's contract is also a 404.
	form := url.Values{
		"_csrf": {b.csrf}, "contract_id": {"ct_other"}, "mode": {"pinned"},
		"offer_id": {"of_a"}, "request_type": {"chat"}, "expected_version": {"0"},
	}
	rec := postForm(t, b, "/market/choice", form)
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /market/choice other contract status=%d, want 404", rec.Code)
	}
	lock := url.Values{"_csrf": {b.csrf}, "contract_id": {"ct_other"}, "locked": {"1"}, "expected_version": {"0"}}
	if rec := postForm(t, b, "/market/lock", lock); rec.Code != http.StatusNotFound {
		t.Errorf("POST /market/lock other contract status=%d, want 404", rec.Code)
	}
}

func TestMarketPostsRequireCSRF(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 5, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	_, _, b := newMarketTestHandler(t, &now, "u_1", md)
	for _, path := range []string{"/market/choice", "/market/lock"} {
		rec := b.request(http.MethodPost, path, strings.NewReader("contract_id=ct_1"), "application/x-www-form-urlencoded", false)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s without CSRF status=%d, want 403", path, rec.Code)
		}
	}
	if len(md.choiceCalls) != 0 || len(md.lockCalls) != 0 {
		t.Fatalf("writes without CSRF reached the backend: choice=%d lock=%d", len(md.choiceCalls), len(md.lockCalls))
	}
}

func TestMarketPageEscapesProviderName(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 5, 0, 0, time.UTC)
	malicious := `<script>alert('market-xss')</script>`
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.board.Variants[0].Rows[0].Provider = fakeProvider(malicious)
	md.board.Variants[0].Rows[0].Reasons = []MarketReason{{Code: "leads", Text: "Finishes first, ahead of " + malicious, Untrusted: true}}
	md.contracts = md.board.Contracts
	_, _, b := newMarketTestHandler(t, &now, "u_1", md)
	rec := b.request(http.MethodGet, "/market", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /market status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, malicious) {
		t.Fatal("provider name rendered as raw HTML")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(&#39;market-xss&#39;)&lt;/script&gt;") {
		t.Fatalf("provider name not HTML-escaped:\n%s", body)
	}
	if !strings.Contains(body, "provider's own name") {
		t.Fatal("provider name not labelled as the provider's own text")
	}
	if strings.Contains(body, " style=") {
		t.Error("page contains an inline style attribute (CSP blocks it)")
	}
	if strings.Count(strings.ToLower(body), "<script") != 1 {
		t.Errorf("expected one external script tag, got %d", strings.Count(strings.ToLower(body), "<script"))
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
}

func TestMarketPageStaleBoardShowsNoRecommendation(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.board.Variants[0].Stale = true
	md.board.Variants[0].ComputedAt = time.Date(2026, 12, 23, 14, 5, 0, 0, time.UTC)
	md.contracts = md.board.Contracts
	_, _, b := newMarketTestHandler(t, &now, "u_1", md)
	rec := b.request(http.MethodGet, "/market", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /market status=%d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Live ranking is paused. Last update 14:05.") {
		t.Fatalf("stale board missing pause message:\n%s", body)
	}
	if strings.Contains(body, "Recommended provider:") {
		t.Error("stale board showed a recommendation heading")
	}
	if strings.Contains(body, "You are using the best provider.") {
		t.Error("stale board showed a recommendation")
	}
}

func TestMarketPinSwitchBackAndLockWriteUserTrailRows(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.prefs["ct_1"] = MarketPreference{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_a", Offer: fakeProvider("Lessor A"),
		Fallback: "next_best", RequestType: "chat", Version: 1, SetByKind: "agent", SetByID: "ag_1",
	}
	_, _, b := newMarketTestHandler(t, &now, "u_m", md)

	// Pin Lessor B (from Lessor A): saved choice + trail row actor user; the
	// page shows what changes and a Switch back button.
	pin := url.Values{
		"_csrf": {b.csrf}, "contract_id": {"ct_1"}, "mode": {"pinned"},
		"offer_id": {"of_b"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"expected_version": {"1"},
	}
	rec := postForm(t, b, "/market/choice", pin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST choice status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "New sessions use Lessor B. Answers in progress finish on Lessor A. The first answer may be slower.") {
		t.Fatalf("switch message missing:\n%s", body)
	}
	if !strings.Contains(body, "Switch back") {
		t.Fatalf("Switch back button missing:\n%s", body)
	}
	if len(md.choiceCalls) != 1 || len(md.trail) != 1 || md.trail[0].Actor.Kind != "user" {
		t.Fatalf("after pin: calls=%d trail=%+v", len(md.choiceCalls), md.trail)
	}

	// Switch back posts the previous choice; one more user trail row.
	back := url.Values{
		"_csrf": {b.csrf}, "contract_id": {"ct_1"}, "mode": {"pinned"},
		"offer_id": {"of_a"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"expected_version": {"2"},
	}
	rec = postForm(t, b, "/market/choice", back)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST switch back status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(md.choiceCalls) != 2 || len(md.trail) != 2 || md.trail[1].Actor.Kind != "user" {
		t.Fatalf("after switch back: calls=%d trail=%+v", len(md.choiceCalls), md.trail)
	}

	// Lock toggles the saved choice; one more user trail row.
	lock := url.Values{"_csrf": {b.csrf}, "contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"3"}}
	rec = postForm(t, b, "/market/lock", lock)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST lock status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(md.lockCalls) != 1 || !md.lockCalls[0].Locked {
		t.Fatalf("lock calls = %+v", md.lockCalls)
	}
	if len(md.trail) != 3 || md.trail[2].Actor.Kind != "user" || md.trail[2].Kind != "lock_changed" {
		t.Fatalf("after lock: trail=%+v", md.trail)
	}
}

func TestMarketSwitchResultEscapesAndLabelsProviderNames(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	malicious := `<script>alert('switch')</script>`
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.prefs["ct_1"] = MarketPreference{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_a", Offer: fakeProvider(malicious),
		Fallback: "next_best", RequestType: "chat", Version: 1,
	}
	_, _, b := newMarketTestHandler(t, &now, "u_m", md)
	pin := url.Values{
		"_csrf": {b.csrf}, "contract_id": {"ct_1"}, "mode": {"pinned"},
		"offer_id": {"of_b"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"expected_version": {"1"},
	}
	rec := postForm(t, b, "/market/choice", pin)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST choice status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, malicious) {
		t.Fatal("provider name in switch result rendered as raw HTML")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(&#39;switch&#39;)&lt;/script&gt;") {
		t.Fatalf("provider name in switch result not escaped:\n%s", body)
	}
	if !strings.Contains(body, "Provider names are the providers' own text.") {
		t.Fatal("provider names in switch result not labelled as the providers' own text")
	}
}

func TestMarketHistoryPageAndJSONDownload(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.history = MarketHistory{
		Contract:  md.board.Contracts[0],
		Contracts: md.board.Contracts,
		Changes: []MarketHistoryEntry{{
			ID: 11, At: now.Add(-time.Hour), Kind: "preference_changed",
			Actor:       MarketHistoryActor{Kind: "user", ID: "u_m"},
			FromOfferID: "of_a", ToOfferID: "of_b",
			From: fakeProvider("Lessor <b>A</b>"), To: fakeProvider("Lessor B"),
			Reason: MarketReason{Code: "pinned_by_request", Text: "Choice changed to always use Lessor B.", Untrusted: true},
			Note:   "my own note", SnapshotID: 77,
		}, {
			ID: 12, At: now, Kind: "lock_changed",
			Actor:  MarketHistoryActor{Kind: "agent", ID: "ag_1", Name: "<script>agent</script>"},
			Reason: MarketReason{Code: "locked_by_owner", Text: "The owner locked this choice."},
		}},
	}
	_, _, b := newMarketTestHandler(t, &now, "u_m", md)
	rec := b.request(http.MethodGet, "/market/history?contract=ct_1", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET history status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"You", "Lessor B", "Choice changed to always use Lessor B.", "my own note", "See the ranking at that moment"} {
		if !strings.Contains(body, want) {
			t.Errorf("history page missing %q", want)
		}
	}
	if strings.Contains(body, "<script>agent</script>") || strings.Contains(body, "Lessor <b>A</b>") {
		t.Error("history page rendered untrusted names unescaped")
	}
	if !strings.Contains(body, "Your agent &lt;script&gt;agent&lt;/script&gt;") {
		t.Errorf("agent actor not shown as Your agent <name>:\n%s", body)
	}

	jrec := b.request(http.MethodGet, "/market/history.json?contract=ct_1", nil, "", false)
	if jrec.Code != http.StatusOK {
		t.Fatalf("GET history.json status=%d body=%s", jrec.Code, jrec.Body.String())
	}
	if ct := jrec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("history.json Content-Type = %q", ct)
	}
	if cd := jrec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("history.json Content-Disposition = %q", cd)
	}
	var decoded struct {
		ContractID string `json:"contract_id"`
		Changes    []struct {
			ID     string `json:"id"`
			Reason struct {
				Untrusted bool `json:"untrusted"`
			} `json:"reason"`
			Note *struct {
				Untrusted bool `json:"untrusted"`
			} `json:"note"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(jrec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("history.json invalid: %v\n%s", err, jrec.Body.String())
	}
	if decoded.ContractID != "ct_1" || len(decoded.Changes) != 2 {
		t.Fatalf("history.json decoded = %+v", decoded)
	}
	if !decoded.Changes[0].Reason.Untrusted || decoded.Changes[0].Note == nil || !decoded.Changes[0].Note.Untrusted {
		t.Fatalf("history.json untrusted markers missing: %+v", decoded.Changes[0])
	}
}

func TestMarketSnapshotPageAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.snapshot = MarketSnapshot{
		Contract: md.board.Contracts[0], Region: "cn-gd", Model: "DeepSeek-V4.1-Flash",
		RequestType: "chat", RecipeID: "rc-12", Quant: "fp8",
		ComputedAt:  time.Date(2026, 12, 23, 5, 55, 0, 0, time.UTC),
		PriceAmount: "0.004400", PriceCurrency: "CNY",
		Rows: []MarketRow{{
			OfferID: "of_snap", Provider: fakeProvider("Lessor <script>snap</script>"),
			Rank: intPtr(1), State: "ranked", Status: "ok",
			TypicalMS: int64Ptr(1500), SlowCaseMS: int64Ptr(2500),
			SuccessPct: "99.9", PriceAmount: "0.004400", PriceCurrency: "CNY",
		}},
	}
	_, _, b := newMarketTestHandler(t, &now, "u_m", md)
	rec := b.request(http.MethodGet, "/market?contract=ct_1&snapshot=77", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET snapshot status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Stored ranking at", "Snapshot #77", "Lessor &lt;script&gt;snap&lt;/script&gt;", "1.5 s", "2.5 s", "Back to live ranking"} {
		if !strings.Contains(body, want) {
			t.Errorf("snapshot page missing %q", want)
		}
	}
	if strings.Contains(body, "<script>snap</script>") {
		t.Error("snapshot provider name rendered unescaped")
	}
	if strings.Contains(body, "Use this provider") {
		t.Error("read-only snapshot page rendered a switch button")
	}
	// Invalid snapshot id -> 400; backend not-found -> 404.
	if rec := b.request(http.MethodGet, "/market?contract=ct_1&snapshot=abc", nil, "", false); rec.Code != http.StatusBadRequest {
		t.Errorf("bad snapshot id status=%d, want 400", rec.Code)
	}
	md.snapshotErr = ErrMarketNotFound
	if rec := b.request(http.MethodGet, "/market?contract=ct_1&snapshot=99", nil, "", false); rec.Code != http.StatusNotFound {
		t.Errorf("missing snapshot status=%d, want 404", rec.Code)
	}
}

func TestMarketEvidenceSectionRendered(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.evidence = MarketEvidence{
		OfferID: "of_a", Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RecipeID: "rc-12",
		RequestType: "chat", Provider: fakeProvider("Lessor <b>A</b>"),
		NodeClass: "dgx-spark-128g", NodeCount: 2, NodesUp: 2,
		ComputedAt:  time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC),
		Definitions: map[string]string{"typical_ms": "typical answer time"},
		Checks:      []MarketEvidenceCheck{{Time: now, Node: "node 1", Outcome: "ok", TotalMS: int64Ptr(1500)}},
	}
	_, _, b := newMarketTestHandler(t, &now, "u_m", md)
	rec := b.request(http.MethodGet, "/market?contract=ct_1&evidence=of_a", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET evidence page status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Evidence for of_a", "typical_ms: typical answer time", "node 1", "ok", "1.5 s", "Back to the billboard"} {
		if !strings.Contains(body, want) {
			t.Errorf("evidence section missing %q", want)
		}
	}
	if strings.Contains(body, "<b>A</b>") || !strings.Contains(body, "provider's own name") {
		t.Error("evidence provider label not escaped/labelled")
	}
}

func TestMarketWebStaleVersionConflicts(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	md := newFakeMarketData()
	md.board = marketTestBoard()
	md.contracts = md.board.Contracts
	md.prefs["ct_1"] = MarketPreference{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_a", Offer: fakeProvider("Lessor A"),
		Fallback: "next_best", RequestType: "chat", Version: 4,
	}
	_, _, b := newMarketTestHandler(t, &now, "u_m", md)
	pin := url.Values{
		"_csrf": {b.csrf}, "contract_id": {"ct_1"}, "mode": {"pinned"},
		"offer_id": {"of_b"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"expected_version": {"1"},
	}
	if rec := postForm(t, b, "/market/choice", pin); rec.Code != http.StatusConflict {
		t.Fatalf("stale choice version status=%d, want 409", rec.Code)
	}
	// A hand-made POST with no version is treated as version 0, not as the
	// live version: with an existing choice it also conflicts.
	pin.Del("expected_version")
	if rec := postForm(t, b, "/market/choice", pin); rec.Code != http.StatusConflict {
		t.Fatalf("missing choice version on existing choice status=%d, want 409", rec.Code)
	}
	lock := url.Values{"_csrf": {b.csrf}, "contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"2"}}
	if rec := postForm(t, b, "/market/lock", lock); rec.Code != http.StatusConflict {
		t.Fatalf("stale lock version status=%d, want 409", rec.Code)
	}
}

func TestMarketRoutesAbsentWithoutBackend(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 10, 0, 0, time.UTC)
	_, _, b := newMarketTestHandler(t, &now, "u_m", nil)
	rec := b.request(http.MethodGet, "/market", nil, "", false)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /market without backend status=%d, want 404", rec.Code)
	}
}

func TestMarketDataErrorMapping(t *testing.T) {
	if marketStatus(ErrMarketNotFound) != http.StatusNotFound ||
		marketStatus(ErrMarketConflict) != http.StatusConflict ||
		marketStatus(ErrMarketInvalid) != http.StatusBadRequest ||
		marketStatus(errors.New("boom")) != http.StatusInternalServerError {
		t.Fatal("marketStatus mapping mismatch")
	}
	_ = httptest.NewRecorder
}
