package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type fakeConsoleTokens struct {
	contracts  []tokenflow.OwnerContract
	wallets    []tokenflow.OwnerWallet
	prefs      map[string]tokenflow.PreferenceView
	prefErr    error
	setResult  tokenflow.PreferenceView
	setErr     error
	lockResult tokenflow.PreferenceView
	lockErr    error
	changes    tokenflow.RouteChangesResult
	changesErr error
	lastChoice tokenflow.OwnerPreferenceInput
	lastLock   tokenflow.OwnerLockInput
	ownerUser  string
}

func (f *fakeConsoleTokens) ListOwnerContracts(context.Context, string) ([]tokenflow.OwnerContract, error) {
	return f.contracts, nil
}
func (f *fakeConsoleTokens) GetOwnerContract(_ context.Context, userID, contractID string) (tokenflow.OwnerContract, error) {
	if f.ownerUser != "" && userID != f.ownerUser {
		return tokenflow.OwnerContract{}, tokenflow.ErrContractNotFound
	}
	for _, c := range f.contracts {
		if c.ID == contractID {
			return c, nil
		}
	}
	return tokenflow.OwnerContract{}, tokenflow.ErrContractNotFound
}
func (f *fakeConsoleTokens) ListOwnerWallets(context.Context, string) ([]tokenflow.OwnerWallet, error) {
	return f.wallets, nil
}
func (f *fakeConsoleTokens) GetRoutePreferenceAsOwner(_ context.Context, _, contractID string) (tokenflow.PreferenceView, error) {
	if f.prefErr != nil {
		return tokenflow.PreferenceView{}, f.prefErr
	}
	if p, ok := f.prefs[contractID]; ok {
		return p, nil
	}
	for _, c := range f.contracts {
		if c.ID == contractID {
			return tokenflow.PreferenceView{ContractID: contractID, Mode: "default", Fallback: "next_best", RequestType: "chat"}, nil
		}
	}
	return tokenflow.PreferenceView{}, tokenflow.ErrContractNotFound
}
func (f *fakeConsoleTokens) SetRoutePreferenceAsOwner(_ context.Context, in tokenflow.OwnerPreferenceInput) (tokenflow.PreferenceView, error) {
	f.lastChoice = in
	return f.setResult, f.setErr
}
func (f *fakeConsoleTokens) SetRouteLock(_ context.Context, in tokenflow.OwnerLockInput) (tokenflow.PreferenceView, error) {
	f.lastLock = in
	return f.lockResult, f.lockErr
}
func (f *fakeConsoleTokens) GetOwnerRouteChanges(context.Context, tokenflow.OwnerRouteChangesInput) (tokenflow.RouteChangesResult, error) {
	return f.changes, f.changesErr
}

func consoleFixture() (*fakeConsoleTokens, *fakeMarketService, *marketConsole) {
	tokens := &fakeConsoleTokens{
		ownerUser: "u_1",
		contracts: []tokenflow.OwnerContract{{
			ID: "ct_1", Kind: "flow", WalletID: "w_1", RegionID: "cn-gd", Currency: "CNY",
			Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12", Quant: "fp8",
		}},
		wallets: []tokenflow.OwnerWallet{{ID: "w_1", RegionID: "cn-gd", Currency: "CNY"}},
		prefs: map[string]tokenflow.PreferenceView{
			"ct_1": {
				ContractID: "ct_1", Mode: "pinned", OfferID: "of_a", OfferProviderText: "Lessor A",
				OfferProviderUntrusted: true, Fallback: "next_best", RequestType: "chat", Version: 2,
			},
		},
	}
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	ms := &fakeMarketService{boardResult: market.BoardResult{
		Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RequestType: "chat", Sort: "answer_time",
		Variants: []market.BoardVariant{{
			RecipeID: "rc-12", Quant: "fp8", ComputedAt: &now, SnapshotID: 9,
			Rows: []market.BoardRow{{
				OfferID: "of_a", Provider: market.Provider{Text: "Lessor A", Untrusted: true},
				State: "ranked", Recommended: true, Price: market.Price{Amount: "0.004400", Currency: "CNY"},
				Switch:      market.SwitchView{SameContract: true},
				Reasons:     []market.Reason{{Code: "leads", Text: "Fastest.", Untrusted: true}},
				LastCheckAt: now,
			}},
		}},
	}}
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		panic(err)
	}
	return tokens, ms, newMarketConsole(ms, tokens, cat, nil, func() time.Time { return now })
}

func TestMarketConsoleBoardDefaultsAndMapping(t *testing.T) {
	_, ms, mc := consoleFixture()
	board, err := mc.MarketBoard(context.Background(), "u_1", approval.MarketBoardQuery{})
	if err != nil {
		t.Fatalf("MarketBoard: %v", err)
	}
	if len(ms.boardInputs) != 1 || ms.boardInputs[0] != (market.BoardQuery{
		WalletID: "w_1", Model: "DeepSeek-V4.1-Flash",
	}) {
		t.Fatalf("board inputs = %+v", ms.boardInputs)
	}
	if board.SelectedContractID != "ct_1" || board.Region != "cn-gd" || board.Currency != "CNY" ||
		board.Preference.Mode != "pinned" || board.Preference.Offer.Text != "Lessor A" ||
		board.Preference.Version != 2 || len(board.Variants) != 1 || len(board.Variants[0].Rows) != 1 {
		t.Fatalf("board = %+v", board)
	}
	row := board.Variants[0].Rows[0]
	if row.Provider.Text != "Lessor A" || !row.Provider.Untrusted || !row.SameContract ||
		row.PriceAmount != "0.004400" || len(row.Reasons) != 1 || !row.Reasons[0].Untrusted {
		t.Fatalf("row mapping = %+v", row)
	}
	// Another user's contract never reaches the market read.
	if _, err := mc.MarketBoard(context.Background(), "u_2", approval.MarketBoardQuery{ContractID: "ct_other"}); !errors.Is(err, approval.ErrMarketNotFound) {
		t.Fatalf("cross-user board err = %v, want ErrMarketNotFound", err)
	}
	// Invalid market input maps to 400-class error.
	ms.boardErr = market.ErrInvalidInput
	if _, err := mc.MarketBoard(context.Background(), "u_1", approval.MarketBoardQuery{RequestType: "bogus"}); !errors.Is(err, approval.ErrMarketInvalid) {
		t.Fatalf("invalid input err = %v, want ErrMarketInvalid", err)
	}
}

func TestMarketConsoleChoiceSwitchAndLockMapping(t *testing.T) {
	tokens, _, mc := consoleFixture()
	tokens.setResult = tokenflow.PreferenceView{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_b", OfferProviderText: "Lessor B",
		OfferProviderUntrusted: true, Fallback: "next_best", RequestType: "chat", Version: 3,
	}
	res, err := mc.MarketSetChoice(context.Background(), "u_1", approval.MarketChoiceInput{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_b", Fallback: "next_best",
		RequestType: "chat", ExpectedVersion: 2,
	})
	if err != nil {
		t.Fatalf("MarketSetChoice: %v", err)
	}
	if !res.Switched || res.From.Text != "Lessor A" || !res.From.Untrusted || res.To.Text != "Lessor B" ||
		res.Previous.Version != 2 || res.Current.Version != 3 {
		t.Fatalf("choice result = %+v", res)
	}
	if tokens.lastChoice.UserID != "u_1" || tokens.lastChoice.ExpectedVersion != 2 {
		t.Fatalf("choice input = %+v", tokens.lastChoice)
	}
	// Saving the same choice again is not a switch.
	tokens.prefs["ct_1"] = tokens.setResult
	res, err = mc.MarketSetChoice(context.Background(), "u_1", approval.MarketChoiceInput{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_b", Fallback: "next_best",
		RequestType: "chat", ExpectedVersion: 3,
	})
	if err != nil {
		t.Fatalf("same choice: %v", err)
	}
	if res.Switched || res.From.Text != "Lessor B" || res.To.Text != "Lessor B" {
		t.Fatalf("same choice result = %+v", res)
	}
	// Stale version and no-choice lock map to conflict.
	tokens.setErr = tokenflow.ErrPreferenceVersionConflict
	if _, err := mc.MarketSetChoice(context.Background(), "u_1", approval.MarketChoiceInput{ContractID: "ct_1"}); !errors.Is(err, approval.ErrMarketConflict) {
		t.Fatalf("version conflict err = %v, want ErrMarketConflict", err)
	}
	tokens.lockErr = tokenflow.ErrPreferenceNotFound
	if _, err := mc.MarketSetLock(context.Background(), "u_1", approval.MarketLockInput{ContractID: "ct_1", Locked: true}); !errors.Is(err, approval.ErrMarketConflict) {
		t.Fatalf("lock without choice err = %v, want ErrMarketConflict", err)
	}
	tokens.lockErr = nil
	tokens.lockResult = tokenflow.PreferenceView{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_b", OwnerLocked: true, Version: 4,
	}
	locked, err := mc.MarketSetLock(context.Background(), "u_1", approval.MarketLockInput{
		ContractID: "ct_1", Locked: true, ExpectedVersion: 3,
	})
	if err != nil || !locked.OwnerLocked || locked.Version != 4 || tokens.lastLock.ExpectedVersion != 3 {
		t.Fatalf("lock result = %+v err=%v input=%+v", locked, err, tokens.lastLock)
	}
}

func TestMarketConsoleSnapshotScoping(t *testing.T) {
	_, _, mc := consoleFixture()
	now := time.Date(2026, 12, 23, 5, 55, 0, 0, time.UTC)
	body := []byte(`{
		"computed_at":"2026-12-23T05:55:00Z","leader":"of_snap",
		"price":{"amount":"0.004400","currency":"CNY"},
		"offers":[{"offer_id":"of_snap","node_classes":"dgx-spark-128g","owner_id":"u_lessor",
			"provider_name":"Lessor S","state":"ranked","ranks":{"answer_time":1},
			"typical_ms":1500,"slow_case_ms":2500,"success_pct":"99.9","node_count":2,"nodes_up":2}]
	}`)
	snap := db.BoardSnapshot{
		ID: 77, RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
		RequestType: "chat", ComputedAt: pgtype.Timestamptz{Time: now, Valid: true},
		Body: body,
	}
	mc.snapshotByID = func(_ context.Context, id int64) (db.BoardSnapshot, error) {
		if id == 404 {
			return db.BoardSnapshot{}, pgx.ErrNoRows
		}
		return snap, nil
	}
	got, err := mc.MarketSnapshot(context.Background(), "u_1", approval.MarketSnapshotQuery{
		ContractID: "ct_1", SnapshotID: 77,
	})
	if err != nil {
		t.Fatalf("same-region snapshot: %v", err)
	}
	if got.SnapshotID != 77 || len(got.Rows) != 1 ||
		got.Rows[0].Provider.Text != "Lessor S" || !got.Rows[0].Provider.Untrusted ||
		got.PriceAmount != "0.004400" || got.ComputedAt.IsZero() {
		t.Fatalf("snapshot = %+v", got)
	}
	// Another user's or unknown contract is 404 before any snapshot read.
	if _, err := mc.MarketSnapshot(context.Background(), "u_2", approval.MarketSnapshotQuery{
		ContractID: "ct_1", SnapshotID: 77,
	}); !errors.Is(err, approval.ErrMarketNotFound) {
		t.Fatalf("cross-user snapshot err = %v, want ErrMarketNotFound", err)
	}
	if _, err := mc.MarketSnapshot(context.Background(), "u_1", approval.MarketSnapshotQuery{
		ContractID: "ct_1", SnapshotID: 404,
	}); !errors.Is(err, approval.ErrMarketNotFound) {
		t.Fatalf("missing snapshot err = %v, want ErrMarketNotFound", err)
	}
	// Hard rule 10: region, model and recipe mismatches are all 404.
	for name, mutate := range map[string]func(*db.BoardSnapshot){
		"region": func(s *db.BoardSnapshot) { s.RegionID = "us-east" },
		"model":  func(s *db.BoardSnapshot) { s.Model = "Other-Model" },
		"recipe": func(s *db.BoardSnapshot) { s.RecipeID = "rc-99" },
	} {
		bad := snap
		mutate(&bad)
		mc.snapshotByID = func(context.Context, int64) (db.BoardSnapshot, error) { return bad, nil }
		if _, err := mc.MarketSnapshot(context.Background(), "u_1", approval.MarketSnapshotQuery{
			ContractID: "ct_1", SnapshotID: 77,
		}); !errors.Is(err, approval.ErrMarketNotFound) {
			t.Fatalf("mismatched %s snapshot err = %v, want ErrMarketNotFound", name, err)
		}
	}
}

func TestMarketConsoleHistoryAndEvidenceMapping(t *testing.T) {
	tokens, ms, mc := consoleFixture()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	tokens.changes = tokenflow.RouteChangesResult{Changes: []tokenflow.RouteChangeView{{
		ID: 7, At: now, Kind: "preference_changed",
		Actor:  tokenflow.RouteActorView{Kind: "agent", ID: "ag_1", Name: "My agent"},
		From:   &tokenflow.RouteOfferRefView{OfferID: "of_a", Provider: &tokenflow.RouteProviderView{Text: "Lessor A", Untrusted: true}},
		To:     &tokenflow.RouteOfferRefView{OfferID: "of_b", Provider: &tokenflow.RouteProviderView{Text: "Lessor B", Untrusted: true}},
		Before: &routelog.Preference{Mode: "pinned", OfferID: "of_a", Fallback: "next_best", RequestType: "chat"},
		After:  &routelog.Preference{Mode: "pinned", OfferID: "of_b", Fallback: "next_best", RequestType: "chat"},
		Reason: tokenflow.RouteReasonView{Code: "pinned_by_request", Text: "Choice changed.", Untrusted: true, Params: map[string]string{"to": "Lessor B"}},
		Note:   "my note", SnapshotID: 77,
	}}}
	hist, err := mc.MarketHistory(context.Background(), "u_1", approval.MarketHistoryQuery{ContractID: "ct_1"})
	if err != nil {
		t.Fatalf("MarketHistory: %v", err)
	}
	if hist.Contract.ID != "ct_1" || len(hist.Changes) != 1 {
		t.Fatalf("history = %+v", hist)
	}
	ch := hist.Changes[0]
	if ch.Actor.Name != "My agent" || ch.From.Text != "Lessor A" || ch.To.Text != "Lessor B" ||
		!ch.Reason.Untrusted || ch.Note != "my note" || ch.SnapshotID != 77 || ch.After.OfferID != "of_b" {
		t.Fatalf("history entry = %+v", ch)
	}
	if _, err := mc.MarketHistory(context.Background(), "u_1", approval.MarketHistoryQuery{ContractID: "ct_other"}); !errors.Is(err, approval.ErrMarketNotFound) {
		t.Fatalf("cross-user history err = %v, want ErrMarketNotFound", err)
	}
	ms.evidenceResult = market.EvidenceResult{
		OfferID: "of_a", Model: "DeepSeek-V4.1-Flash", Region: "cn-gd", RecipeID: "rc-12",
		RequestType: "chat", Provider: market.Provider{Text: "Lessor A", Untrusted: true},
		NodeClass: "dgx-spark-128g", NodeCount: 2, NodesUp: 2, ComputedAt: &now,
		Definitions: market.Definitions{Metrics: map[string]string{"typical_ms": "typical answer time"}},
		Checks:      []market.EvidenceCheck{{Time: now, Node: "node 1", Outcome: "ok"}},
	}
	ev, err := mc.MarketEvidence(context.Background(), "u_1", "ct_1", "of_a", "chat")
	if err != nil {
		t.Fatalf("MarketEvidence: %v", err)
	}
	if ev.OfferID != "of_a" || ev.Provider.Text != "Lessor A" || len(ev.Checks) != 1 ||
		ev.Definitions["typical_ms"] != "typical answer time" || ev.ComputedAt.IsZero() {
		t.Fatalf("evidence = %+v", ev)
	}
	if len(ms.evidenceInputs) != 1 || ms.evidenceInputs[0].WalletID != "w_1" || ms.evidenceInputs[0].OfferID != "of_a" {
		t.Fatalf("evidence inputs = %+v", ms.evidenceInputs)
	}
	_ = perf.OfferID
}
