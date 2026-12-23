package main

// C4-01 account console Settings provider-choice adapter tests.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type fakeAccountRouteService struct {
	contracts  []tokenflow.OwnerContract
	pref       tokenflow.PreferenceView
	offers     []tokenflow.OwnerRouteOffer
	history    tokenflow.RouteChangesResult
	err        error
	choiceIn   tokenflow.OwnerPreferenceInput
	lockIn     tokenflow.OwnerLockInput
	historyIn  tokenflow.OwnerRouteChangesInput
	offersUser string
}

func (f *fakeAccountRouteService) ListOwnerContracts(context.Context, string) ([]tokenflow.OwnerContract, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.contracts, nil
}

func (f *fakeAccountRouteService) GetRoutePreferenceAsOwner(context.Context, string, string) (tokenflow.PreferenceView, error) {
	if f.err != nil {
		return tokenflow.PreferenceView{}, f.err
	}
	return f.pref, nil
}

func (f *fakeAccountRouteService) ListOwnerRouteOffers(_ context.Context, userID, _ string) ([]tokenflow.OwnerRouteOffer, error) {
	f.offersUser = userID
	if f.err != nil {
		return nil, f.err
	}
	return f.offers, nil
}

func (f *fakeAccountRouteService) GetOwnerRouteChanges(_ context.Context, in tokenflow.OwnerRouteChangesInput) (tokenflow.RouteChangesResult, error) {
	f.historyIn = in
	if f.err != nil {
		return tokenflow.RouteChangesResult{}, f.err
	}
	return f.history, nil
}

func (f *fakeAccountRouteService) SetRoutePreferenceAsOwner(_ context.Context, in tokenflow.OwnerPreferenceInput) (tokenflow.PreferenceView, error) {
	f.choiceIn = in
	if f.err != nil {
		return tokenflow.PreferenceView{}, f.err
	}
	return f.pref, nil
}

func (f *fakeAccountRouteService) SetRouteLock(_ context.Context, in tokenflow.OwnerLockInput) (tokenflow.PreferenceView, error) {
	f.lockIn = in
	if f.err != nil {
		return tokenflow.PreferenceView{}, f.err
	}
	return f.pref, nil
}

func TestAccountDataRoutesAdapterMapsChoiceOffersAndHistory(t *testing.T) {
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	svc := &fakeAccountRouteService{
		contracts: []tokenflow.OwnerContract{{
			ID: "ct_1", Kind: "flow", WalletID: "w_1", RegionID: "cn-gd",
			Currency: "CNY", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12", Quant: "fp8",
		}},
		pref: tokenflow.PreferenceView{
			ContractID: "ct_1", Mode: "pinned", OfferID: "of_b",
			OfferProviderText: "Lessor B", OfferProviderUntrusted: true,
			Fallback: "stop", RequestType: "chat", OwnerLocked: true,
			Version: 3, SetByKind: "user",
		},
		offers: []tokenflow.OwnerRouteOffer{
			{OfferID: "of_platform", Name: "Platform"},
			{OfferID: "of_b", Name: "Lessor B", Untrusted: true},
		},
		history: tokenflow.RouteChangesResult{Changes: []tokenflow.RouteChangeView{{
			ID: 9, At: at, Kind: "preference_changed",
			Actor:  tokenflow.RouteActorView{Kind: "user", ID: "u_1"},
			Reason: tokenflow.RouteReasonView{Code: "pinned_by_request", Text: "Choice changed to always use Lessor B.", Untrusted: true},
			To:     &tokenflow.RouteOfferRefView{OfferID: "of_b"},
		}}},
	}
	ad := accountData{tokens: svc}
	data, err := ad.AccountRoutes(context.Background(), "u_1")
	if err != nil {
		t.Fatalf("AccountRoutes: %v", err)
	}
	if len(data.Contracts) != 1 {
		t.Fatalf("contracts = %+v", data.Contracts)
	}
	c := data.Contracts[0]
	if c.ID != "ct_1" || c.Model != "DeepSeek-V4.1-Flash" || c.Region != "cn-gd" || len(c.Offers) != 2 {
		t.Fatalf("contract = %+v", c)
	}
	if c.Preference.Mode != "pinned" || c.Preference.OfferName != "Lessor B" || !c.Preference.OfferUntrusted ||
		!c.Preference.OwnerLocked || c.Preference.Version != 3 {
		t.Fatalf("preference = %+v", c.Preference)
	}
	if len(c.Changes) != 1 || c.Changes[0].ActorKind != "user" || c.Changes[0].Reason != "Choice changed to always use Lessor B." ||
		!c.Changes[0].ReasonUntrusted || !c.Changes[0].At.Equal(at) {
		t.Fatalf("changes = %+v", c.Changes)
	}
	if svc.historyIn.UserID != "u_1" || svc.historyIn.ContractID != "ct_1" || svc.historyIn.Limit != 5 {
		t.Fatalf("history input = %+v, want user u_1 contract ct_1 limit 5", svc.historyIn)
	}

	// Set choice maps form fields and uses the session user.
	if _, err := ad.AccountSetRouteChoice(context.Background(), "u_1", approval.AccountRouteChoiceInput{
		ContractID: "ct_1", Mode: "pinned", OfferID: "of_b", Fallback: "stop",
		RequestType: "chat", ExpectedVersion: 3,
	}); err != nil {
		t.Fatalf("AccountSetRouteChoice: %v", err)
	}
	if svc.choiceIn.UserID != "u_1" || svc.choiceIn.ContractID != "ct_1" || svc.choiceIn.Mode != "pinned" ||
		svc.choiceIn.OfferID != "of_b" || svc.choiceIn.ExpectedVersion != 3 {
		t.Fatalf("choice input = %+v", svc.choiceIn)
	}
	if _, err := ad.AccountSetRouteLock(context.Background(), "u_1", approval.AccountRouteLockInput{
		ContractID: "ct_1", Locked: false, ExpectedVersion: 4,
	}); err != nil {
		t.Fatalf("AccountSetRouteLock: %v", err)
	}
	if svc.lockIn.UserID != "u_1" || svc.lockIn.ContractID != "ct_1" || svc.lockIn.Locked || svc.lockIn.ExpectedVersion != 4 {
		t.Fatalf("lock input = %+v", svc.lockIn)
	}

	// Error mapping to the console sentinels.
	for _, tc := range []struct {
		in   error
		want error
	}{
		{tokenflow.ErrContractNotFound, approval.ErrConsoleNotFound},
		{tokenflow.ErrPreferenceVersionConflict, approval.ErrConsoleConflict},
		{tokenflow.ErrPreferenceNotFound, approval.ErrConsoleConflict},
		{tokenflow.ErrOfferNotForContract, approval.ErrConsoleInvalid},
		{tokenflow.ErrInvalidInput, approval.ErrConsoleInvalid},
	} {
		svc.err = tc.in
		if _, err := ad.AccountRoutes(context.Background(), "u_1"); !errors.Is(err, tc.want) {
			t.Errorf("AccountRoutes err %v = %v, want %v", tc.in, err, tc.want)
		}
		if _, err := ad.AccountSetRouteChoice(context.Background(), "u_1", approval.AccountRouteChoiceInput{ContractID: "ct_1"}); !errors.Is(err, tc.want) {
			t.Errorf("AccountSetRouteChoice err %v = %v, want %v", tc.in, err, tc.want)
		}
		if _, err := ad.AccountSetRouteLock(context.Background(), "u_1", approval.AccountRouteLockInput{ContractID: "ct_1"}); !errors.Is(err, tc.want) {
			t.Errorf("AccountSetRouteLock err %v = %v, want %v", tc.in, err, tc.want)
		}
	}

	// Nil token service: empty settings read, write attempts fail closed.
	empty := accountData{}
	if d, err := empty.AccountRoutes(context.Background(), "u_1"); err != nil || len(d.Contracts) != 0 {
		t.Fatalf("nil tokens AccountRoutes = %+v err=%v", d, err)
	}
	if _, err := empty.AccountSetRouteChoice(context.Background(), "u_1", approval.AccountRouteChoiceInput{}); !errors.Is(err, approval.ErrConsoleNotFound) {
		t.Fatalf("nil tokens choice err = %v", err)
	}
}
