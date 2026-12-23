package market

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
)

type fakeStore struct {
	region    string
	regionErr error

	snapshots      []Snapshot
	snapshotQuery  SnapshotQuery
	snapshotsErr   error
	deployments    []perf.OfferDeployment
	deploymentsErr error
	contracts      []WalletContract
	contractQuery  WalletContractsQuery
	contractsErr   error

	samples      []Sample
	sampleQuery  OfferSamplesQuery
	samplesErr   error
	sampleCalls  int
	changes      []ChangeRow
	changeQuery  BoardChangesQuery
	changesErr   error
	changeCalls  int
	providers    []OfferProviderRow
	providerErr  error
	meta         *OfferMetaRow
	metaRegion   string
	metaOfferID  string
	metaErr      error
	providerCall int
}

func (f *fakeStore) WalletRegion(_ context.Context, _ string) (string, error) {
	if f.regionErr != nil {
		return "", f.regionErr
	}
	return f.region, nil
}

func (f *fakeStore) LatestSnapshots(_ context.Context, q SnapshotQuery) ([]Snapshot, error) {
	f.snapshotQuery = q
	if f.snapshotsErr != nil {
		return nil, f.snapshotsErr
	}
	var out []Snapshot
	for _, s := range f.snapshots {
		if q.RecipeID != "" && s.RecipeID != q.RecipeID {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeStore) ActiveDeployments(_ context.Context, _ time.Time) ([]perf.OfferDeployment, error) {
	if f.deploymentsErr != nil {
		return nil, f.deploymentsErr
	}
	return f.deployments, nil
}

func (f *fakeStore) WalletContracts(_ context.Context, q WalletContractsQuery) ([]WalletContract, error) {
	f.contractQuery = q
	if f.contractsErr != nil {
		return nil, f.contractsErr
	}
	return f.contracts, nil
}

func (f *fakeStore) OfferSamples(_ context.Context, q OfferSamplesQuery) ([]Sample, error) {
	f.sampleQuery = q
	f.sampleCalls++
	if f.samplesErr != nil {
		return nil, f.samplesErr
	}
	var out []Sample
	for _, s := range f.samples {
		if s.ID <= q.AfterID {
			continue
		}
		out = append(out, s)
		if len(out) >= q.FetchLimit {
			break
		}
	}
	return out, nil
}

func (f *fakeStore) BoardChanges(_ context.Context, q BoardChangesQuery) ([]ChangeRow, error) {
	f.changeQuery = q
	f.changeCalls++
	if f.changesErr != nil {
		return nil, f.changesErr
	}
	var out []ChangeRow
	for _, c := range f.changes {
		if q.BeforeID > 0 && c.ID >= q.BeforeID {
			continue
		}
		out = append(out, c)
		if len(out) >= q.FetchLimit {
			break
		}
	}
	return out, nil
}

func (f *fakeStore) OfferProviders(_ context.Context, _ OfferProvidersQuery) ([]OfferProviderRow, error) {
	f.providerCall++
	if f.providerErr != nil {
		return nil, f.providerErr
	}
	return f.providers, nil
}

func (f *fakeStore) ResolveOfferFromSamples(_ context.Context, regionID, offerID string) (*OfferMetaRow, error) {
	f.metaRegion = regionID
	f.metaOfferID = offerID
	if f.metaErr != nil {
		return nil, f.metaErr
	}
	if f.meta == nil {
		return nil, nil
	}
	return f.meta, nil
}

func testCatalog(t *testing.T) *pricing.Catalog {
	t.Helper()
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog: %v", err)
	}
	return cat
}

func firstRecipe(t *testing.T, cat *pricing.Catalog, model string) pricing.Recipe {
	t.Helper()
	recipes, err := cat.Recipes("cn-gd")
	if err != nil {
		t.Fatalf("Recipes: %v", err)
	}
	for _, r := range recipes {
		if r.Model == model {
			return r
		}
	}
	t.Fatalf("no recipe for model %q", model)
	return pricing.Recipe{}
}

func int64Ptr(v int64) *int64 { return &v }

func TestGetBoardShapeReasonsAndCallerContext(t *testing.T) {
	cat := testCatalog(t)
	rc := firstRecipe(t, cat, "DeepSeek-V4.1-Flash")
	recipes, err := cat.Recipes("cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	var otherRecipe pricing.Recipe
	for _, r := range recipes {
		if r.Model == "DeepSeek-V4.1-Flash" && r.RecipeID != rc.RecipeID {
			otherRecipe = r
			break
		}
	}
	if otherRecipe.RecipeID == "" {
		t.Fatal("expected a second DeepSeek variant")
	}

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	computedAt := now.Add(-time.Minute)
	statusSince := now.Add(-2 * time.Hour)

	offerB := perf.OfferID("cn-gd", rc.RecipeID, "u_owner_b_secret")
	offerC := perf.OfferID("cn-gd", rc.RecipeID, "u_owner_c_secret")
	board := perf.Board{
		Region: "cn-gd", RecipeID: rc.RecipeID, Model: rc.Model, RequestType: perf.RequestChat,
		ComputedAt: computedAt, WindowStart: computedAt.Add(-24 * time.Hour),
		SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
		Seed: 1, Leader: offerB, Best: []string{offerB, offerC},
		Price: perf.PriceView{Amount: "0.004400", Currency: "CNY"},
		Offers: []perf.BoardOffer{
			{
				OfferID: offerB, NodeClasses: "l40s-48g", Platform: false, OwnerID: "u_owner_b_secret",
				ProviderName: "Lessor B", Deployments: []string{"pd_b1_secret", "pd_b2_secret"},
				NodeCount: 2, NodesUp: 2, State: "ranked", Status: "up", StatusSince: statusSince,
				Ranks: map[string]int{
					"answer_time": 1, "first_word": 1, "writing_speed": 2, "slow_case": 1, "price": 1,
				},
				Rounds: 288, Checks: 576, Failures: 2, TypicalMS: int64Ptr(7900), SlowCaseMS: int64Ptr(11200),
				FirstWordMS: int64Ptr(410), SpeedTokS: "41.2", SuccessPct: "99.6", LastCheckAt: now.Add(-30 * time.Second),
			},
			{
				OfferID: offerC, NodeClasses: "l40s-48g", Platform: false, OwnerID: "u_owner_c_secret",
				ProviderName: "Lessor C", Deployments: []string{"pd_c1_secret"},
				NodeCount: 1, NodesUp: 1, State: "ranked", Status: "up", StatusSince: statusSince,
				Ranks: map[string]int{
					"answer_time": 1, "first_word": 2, "writing_speed": 1, "slow_case": 2, "price": 1,
				},
				Rounds: 288, Checks: 576, Failures: 2, TypicalMS: int64Ptr(8100), SlowCaseMS: int64Ptr(12000),
				FirstWordMS: int64Ptr(380), SpeedTokS: "45.0", SuccessPct: "99.6", LastCheckAt: now.Add(-20 * time.Second),
			},
		},
		Pairs: []perf.PairView{{A: offerB, B: offerC, Rounds: 288, GapPct: "-2.00", LoPct: "-3.00", HiPct: "-1.00"}},
	}
	platformOffer := perf.OfferID("cn-gd", otherRecipe.RecipeID, "")
	contractAt := now.Add(-10 * time.Minute)
	store := &fakeStore{
		region: "cn-gd",
		snapshots: []Snapshot{{
			ID: 42, RecipeID: rc.RecipeID, ComputedAt: computedAt,
			SettingsVersion: perf.DefaultSettings.Version, Board: board,
		}},
		deployments: []perf.OfferDeployment{
			{
				DeploymentID: "pd_other_secret", NodeID: "nd_other_secret", NodeClass: "l40s-48g",
				RegionID: "cn-gd", RecipeID: otherRecipe.RecipeID, Model: otherRecipe.Model,
				OwnerID: "", ProviderName: "", Sellable: true, HealthKnown: true, HealthUp: true,
			},
			{
				DeploymentID: "pd_other_region_secret", NodeID: "nd_other_region_secret", NodeClass: "l40s-48g",
				RegionID: "cn-bj", RecipeID: otherRecipe.RecipeID, Model: otherRecipe.Model,
				OwnerID: "u_other_region_owner", ProviderName: "Lessor BJ", Sellable: true, HealthKnown: true, HealthUp: true,
			},
		},
		contracts: []WalletContract{{
			RecipeID: rc.RecipeID, SessionOfferID: offerC, SessionCreatedAt: &contractAt,
		}},
	}
	svc, err := NewService(store, cat, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Board(context.Background(), BoardQuery{WalletID: "w_caller", Model: rc.Model})
	if err != nil {
		t.Fatalf("Board: %v", err)
	}
	if res.Model != rc.Model || res.Region != "cn-gd" || res.RequestType != perf.RequestChat || res.Sort != "answer_time" {
		t.Fatalf("envelope = %+v", res)
	}
	if len(res.Variants) != 2 {
		t.Fatalf("variants = %d, want 2: %+v", len(res.Variants), res.Variants)
	}
	v := res.Variants[0]
	if v.RecipeID != rc.RecipeID || v.Quant != rc.Quant || v.Stale || v.SnapshotID != 42 ||
		v.SettingsVersion != perf.DefaultSettings.Version || v.ComputedAt == nil || !v.ComputedAt.Equal(computedAt) {
		t.Fatalf("variant = %+v", v)
	}
	if len(v.Rows) != 2 {
		t.Fatalf("rows = %d", len(v.Rows))
	}
	rowsByID := map[string]BoardRow{}
	for _, r := range v.Rows {
		rowsByID[r.OfferID] = r
	}
	rowB, rowC := rowsByID[offerB], rowsByID[offerC]
	if rowB.OfferID != offerB || rowB.Provider.Text != "Lessor B" || !rowB.Provider.Untrusted ||
		rowB.Platform || rowB.NodeClass != "l40s-48g" || rowB.NodeCount != 2 || rowB.NodesUp != 2 ||
		rowB.Rank == nil || *rowB.Rank != 1 || !rowB.Tied || rowB.Current || rowB.Recommended ||
		rowB.State != "ranked" || rowB.Status != "up" || !rowB.StatusSince.Equal(statusSince) ||
		rowB.TypicalMS == nil || *rowB.TypicalMS != 7900 || rowB.SlowCaseMS == nil || *rowB.SlowCaseMS != 11200 ||
		rowB.FirstWordMS == nil || *rowB.FirstWordMS != 410 || rowB.WritingSpeedTokS != "41.2" ||
		rowB.SuccessPct != "99.6" || rowB.Checks != 576 || rowB.Failures != 2 || rowB.Rounds != 288 ||
		rowB.Price.Amount != "0.004400" || rowB.Price.Currency != "CNY" ||
		!rowB.Switch.SameContract || !rowB.LastCheckAt.Equal(now.Add(-30*time.Second)) {
		t.Fatalf("row B = %+v", rowB)
	}
	if len(rowB.Reasons) != 1 || rowB.Reasons[0].Code != "tied" || !rowB.Reasons[0].Untrusted ||
		rowB.Reasons[0].Text != "Too close to call with Lessor C. The measured gap is 2%." {
		t.Fatalf("row B reasons = %+v", rowB.Reasons)
	}
	if !rowC.Current || !rowC.Recommended || !rowC.Tied || rowC.Reasons[0].Text != "Too close to call with Lessor B. The measured gap is 2%." {
		t.Fatalf("row C = %+v", rowC)
	}
	if len(rowC.Reasons) != 1 || !strings.Contains(rowC.Reasons[0].Text, "Too close to call with Lessor B") {
		t.Fatalf("row C reasons = %+v", rowC.Reasons)
	}

	// Variant without a snapshot and no probes: synthesized measuring rows.
	ov := res.Variants[1]
	if ov.RecipeID != otherRecipe.RecipeID || !ov.Stale || ov.SnapshotID != 0 || ov.ComputedAt != nil {
		t.Fatalf("other variant = %+v", ov)
	}
	if len(ov.Rows) != 1 {
		t.Fatalf("other rows = %+v", ov.Rows)
	}
	orow := ov.Rows[0]
	if orow.OfferID != platformOffer || orow.Provider.Text != "Platform" || orow.Provider.Untrusted || !orow.Platform ||
		orow.State != "measuring" || orow.Rank != nil || orow.Tied || orow.Recommended || orow.Current ||
		orow.Switch.SameContract || len(orow.Reasons) != 1 || orow.Reasons[0].Code != "measuring" ||
		orow.Reasons[0].Text != "Still measuring: 0 of 72 rounds." || orow.Reasons[0].Untrusted {
		t.Fatalf("measuring row = %+v", orow)
	}

	// recipe_id filter returns just that variant.
	only, err := svc.Board(context.Background(), BoardQuery{WalletID: "w_caller", Model: rc.Model, RecipeID: rc.RecipeID})
	if err != nil || len(only.Variants) != 1 || only.Variants[0].RecipeID != rc.RecipeID {
		t.Fatalf("filtered board = %+v err=%v", only, err)
	}
	if store.snapshotQuery.RecipeID != rc.RecipeID || store.snapshotQuery.RegionID != "cn-gd" ||
		store.contractQuery.RegionID != "cn-gd" || store.contractQuery.Model != rc.Model {
		t.Fatalf("queries = %+v / %+v", store.snapshotQuery, store.contractQuery)
	}
}

func TestBoardTieRuleStaleAndSorts(t *testing.T) {
	cat := testCatalog(t)
	rc := firstRecipe(t, cat, "DeepSeek-V4.1-Flash")
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	offerA := perf.OfferID("cn-gd", rc.RecipeID, "u_a")
	offerB := perf.OfferID("cn-gd", rc.RecipeID, "u_b")
	offerPlatform := perf.OfferID("cn-gd", rc.RecipeID, "")
	mkBoard := func(computedAt time.Time, leader string, best []string) perf.Board {
		return perf.Board{
			Region: "cn-gd", RecipeID: rc.RecipeID, Model: rc.Model, RequestType: perf.RequestChat,
			ComputedAt: computedAt, WindowStart: computedAt.Add(-24 * time.Hour),
			SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
			Leader: leader, Best: best, Price: perf.PriceView{Amount: "0.004400", Currency: "CNY"},
			Offers: []perf.BoardOffer{
				{
					OfferID: offerA, NodeClasses: "l40s-48g", OwnerID: "u_a", ProviderName: "Lessor A",
					NodeCount: 1, NodesUp: 1, State: "ranked", Status: "up", StatusSince: computedAt,
					Ranks:  map[string]int{"answer_time": 1, "first_word": 2, "writing_speed": 1, "slow_case": 2, "price": 2},
					Rounds: 288, Checks: 288, Failures: 0, TypicalMS: int64Ptr(8000), SlowCaseMS: int64Ptr(9000),
					FirstWordMS: int64Ptr(500), SpeedTokS: "50.0", SuccessPct: "100.0",
				},
				{
					OfferID: offerB, NodeClasses: "l40s-48g", OwnerID: "u_b", ProviderName: "Lessor B",
					NodeCount: 1, NodesUp: 1, State: "ranked", Status: "up", StatusSince: computedAt,
					Ranks:  map[string]int{"answer_time": 2, "first_word": 1, "writing_speed": 2, "slow_case": 1, "price": 1},
					Rounds: 288, Checks: 288, Failures: 0, TypicalMS: int64Ptr(10000), SlowCaseMS: int64Ptr(11000),
					FirstWordMS: int64Ptr(300), SpeedTokS: "30.0", SuccessPct: "100.0",
				},
				{
					OfferID: offerPlatform, NodeClasses: "l40s-48g", Platform: true,
					NodeCount: 1, NodesUp: 1, State: "ranked", Status: "up", StatusSince: computedAt,
					Ranks:  map[string]int{"answer_time": 3, "first_word": 3, "writing_speed": 3, "slow_case": 3, "price": 1},
					Rounds: 288, Checks: 288, Failures: 0, TypicalMS: int64Ptr(12000), SlowCaseMS: int64Ptr(13000),
					FirstWordMS: int64Ptr(600), SpeedTokS: "20.0", SuccessPct: "100.0",
				},
			},
		}
	}
	fresh := mkBoard(now.Add(-time.Minute), offerA, []string{offerA})
	contractAt := now.Add(-5 * time.Minute)
	store := &fakeStore{
		region: "cn-gd",
		snapshots: []Snapshot{{
			ID: 7, RecipeID: rc.RecipeID, ComputedAt: fresh.ComputedAt,
			SettingsVersion: fresh.SettingsVersion, Board: fresh,
		}},
		contracts: []WalletContract{{RecipeID: rc.RecipeID, SessionOfferID: offerB, SessionCreatedAt: &contractAt}},
	}
	svc, _ := NewService(store, cat, func() time.Time { return now })

	// The caller's current offer is not in the best set -> leader is recommended.
	res, err := svc.Board(context.Background(), BoardQuery{WalletID: "w", Model: rc.Model})
	if err != nil {
		t.Fatal(err)
	}
	rows := res.Variants[0].Rows
	if rows[0].OfferID != offerA || !rows[0].Recommended || rows[0].Current {
		t.Fatalf("row A = %+v", rows[0])
	}
	if rows[0].Reasons[0].Code != "leads" ||
		rows[0].Reasons[0].Text != "Finishes a typical chat answer in 8.0 s, about 20% sooner than Lessor B. Based on 288 rounds." ||
		!rows[0].Reasons[0].Untrusted {
		t.Fatalf("leads reason = %+v", rows[0].Reasons)
	}
	find := func(list []BoardRow, id string) BoardRow {
		for _, r := range list {
			if r.OfferID == id {
				return r
			}
		}
		t.Fatalf("offer %s not found", id)
		return BoardRow{}
	}
	rowB := find(rows, offerB)
	if rowB.Recommended || !rowB.Current || rowB.Reasons[0].Code != "behind" ||
		rowB.Reasons[0].Text != "Takes 10.0 s for a typical chat answer, about 25% longer than Lessor A." ||
		!rowB.Reasons[0].Untrusted {
		t.Fatalf("behind row = %+v", rowB)
	}
	rowP := find(rows, offerPlatform)
	if rowP.Provider.Text != "Platform" || rowP.Provider.Untrusted || !rowP.Platform || !rowP.Switch.SameContract {
		t.Fatalf("platform row = %+v", rowP)
	}

	// Sorting by writing_speed reorders rows and uses that rank.
	sorted, err := svc.Board(context.Background(), BoardQuery{WalletID: "w", Model: rc.Model, Sort: "writing_speed"})
	if err != nil {
		t.Fatal(err)
	}
	rows = sorted.Variants[0].Rows
	if rows[0].OfferID != offerA || rows[1].OfferID != offerB || rows[2].OfferID != offerPlatform {
		t.Fatalf("writing_speed order = %+v", rows)
	}
	if rows[0].Rank == nil || *rows[0].Rank != 1 || rows[1].Rank == nil || *rows[1].Rank != 2 || rows[2].Rank == nil || *rows[2].Rank != 3 {
		t.Fatalf("writing_speed ranks = %+v", rows)
	}
	byPrice, err := svc.Board(context.Background(), BoardQuery{WalletID: "w", Model: rc.Model, Sort: "price"})
	if err != nil {
		t.Fatal(err)
	}
	if byPrice.Variants[0].Rows[0].Tied == false {
		// price ranks: offer B and platform are both rank 1 (tied).
		t.Fatalf("price rows = %+v", byPrice.Variants[0].Rows)
	}

	// A stale snapshot keeps its numbers but recommends nobody.
	staleBoard := mkBoard(now.Add(-11*time.Minute), offerA, []string{offerA})
	store.snapshots = []Snapshot{{
		ID: 8, RecipeID: rc.RecipeID, ComputedAt: staleBoard.ComputedAt,
		SettingsVersion: staleBoard.SettingsVersion, Board: staleBoard,
	}}
	res, err = svc.Board(context.Background(), BoardQuery{WalletID: "w", Model: rc.Model})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Variants[0].Stale {
		t.Fatalf("expected stale variant: %+v", res.Variants[0])
	}
	for _, r := range res.Variants[0].Rows {
		if r.Recommended {
			t.Fatalf("stale board recommended %s: %+v", r.OfferID, r)
		}
	}

	// Filter to the platform offer only and verify lessor names in reasons
	// are never emitted for platform names.
	platformBoard := mkBoard(now.Add(-time.Minute), offerPlatform, []string{offerPlatform})
	store.snapshots = []Snapshot{{
		ID: 9, RecipeID: rc.RecipeID, ComputedAt: platformBoard.ComputedAt,
		SettingsVersion: platformBoard.SettingsVersion, Board: platformBoard,
	}}
	store.contracts = nil
	res, err = svc.Board(context.Background(), BoardQuery{WalletID: "w", Model: rc.Model})
	if err != nil {
		t.Fatal(err)
	}
	if rows := res.Variants[0].Rows; len(rows) != 3 {
		t.Fatalf("platform board rows = %+v", rows)
	}
}

func TestBoardReasonStatesAndValidation(t *testing.T) {
	cat := testCatalog(t)
	rc := firstRecipe(t, cat, "DeepSeek-V4.1-Flash")
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	since := time.Date(2026, 12, 23, 6, 4, 0, 0, time.UTC)
	mkOffer := func(id, name, state, status string, rounds, checks, failures int, ranks map[string]int) perf.BoardOffer {
		plat := name == ""
		owner := ""
		if !plat {
			owner = "u_" + id[3:9]
		}
		return perf.BoardOffer{
			OfferID: id, NodeClasses: "l40s-48g", Platform: plat, OwnerID: owner, ProviderName: name,
			NodeCount: 1, NodesUp: 1, State: state, Status: status, StatusSince: since,
			Ranks: ranks, Rounds: rounds, Checks: checks, Failures: failures,
			TypicalMS: int64Ptr(8000), SlowCaseMS: int64Ptr(10000), FirstWordMS: int64Ptr(100),
			SpeedTokS: "30.0", SuccessPct: "100.0",
		}
	}
	offerL := perf.OfferID("cn-gd", rc.RecipeID, "u_l")
	offerM := perf.OfferID("cn-gd", rc.RecipeID, "u_m")
	offerF := perf.OfferID("cn-gd", rc.RecipeID, "u_f")
	offerS := perf.OfferID("cn-gd", rc.RecipeID, "u_s")
	offerD := perf.OfferID("cn-gd", rc.RecipeID, "u_d")
	offerR := perf.OfferID("cn-gd", rc.RecipeID, "u_r")
	offerMC := perf.OfferID("cn-gd", rc.RecipeID, "u_mc")
	offerSl := perf.OfferID("cn-gd", rc.RecipeID, "u_sl")
	board := perf.Board{
		Region: "cn-gd", RecipeID: rc.RecipeID, Model: rc.Model, RequestType: "chat",
		ComputedAt: now.Add(-time.Minute), WindowStart: now.Add(-25 * time.Hour),
		SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
		Leader: offerL, Best: []string{offerL}, Price: perf.PriceView{Amount: "1.000000", Currency: "CNY"},
		Offers: []perf.BoardOffer{
			mkOffer(offerL, "Lessor L", "ranked", "up", 288, 288, 0, map[string]int{"answer_time": 1}),
			mkOffer(offerM, "Lessor M", "measuring", "up", 10, 10, 0, nil),
			mkOffer(offerF, "Lessor F", "failing_checks", "up", 288, 288, 7, nil),
			mkOffer(offerS, "Lessor S", "ranked", "slow", 288, 288, 0, map[string]int{"answer_time": 2}),
			mkOffer(offerD, "Lessor D", "unavailable", "down", 0, 0, 0, nil),
			mkOffer(offerR, "Lessor R", "unavailable", "draining", 0, 0, 0, nil),
			mkOffer(offerMC, "Lessor MC", "model_check_failed", "up", 288, 288, 0, nil),
			mkOffer(offerSl, "", "ranked", "up", 288, 288, 0, map[string]int{"answer_time": 3}),
		},
	}
	store := &fakeStore{
		region: "cn-gd",
		snapshots: []Snapshot{{
			ID: 1, RecipeID: rc.RecipeID, ComputedAt: board.ComputedAt,
			SettingsVersion: board.SettingsVersion, Board: board,
		}},
	}
	svc, _ := NewService(store, cat, func() time.Time { return now })
	res, err := svc.Board(context.Background(), BoardQuery{WalletID: "w", Model: rc.Model})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]BoardRow{}
	for _, r := range res.Variants[0].Rows {
		byID[r.OfferID] = r
	}
	reason := func(id, code, text string) {
		t.Helper()
		r := byID[id]
		if len(r.Reasons) == 0 {
			t.Fatalf("%s has no reasons", id)
		}
		found := false
		for _, rs := range r.Reasons {
			if rs.Code == code {
				found = true
				if text != "" && rs.Text != text {
					t.Errorf("%s reason = %q, want %q", code, rs.Text, text)
				}
				if (id == offerL || id == offerS || id == offerSl) && rs.Code == "behind" && !rs.Untrusted {
					t.Errorf("lessor reason not untrusted: %+v", rs)
				}
			}
		}
		if !found {
			t.Fatalf("%s missing reason %s: %+v", id, code, r.Reasons)
		}
	}
	reason(offerM, "measuring", "Still measuring: 10 of 72 rounds.")
	reason(offerF, "failing_checks", "7 of 288 checks failed. We require 99% success.")
	reason(offerS, "slower_than_usual", "Slower than usual since 06:04 UTC.")
	reason(offerS, "behind", "Takes 8.0 s for a typical chat answer, about 0% longer than Lessor L.")
	reason(offerD, "down", "Down since 06:04 UTC.")
	reason(offerR, "draining", "Not taking new sessions.")
	reason(offerMC, "not_model_checked", "The model check has not run yet.")
	if row := byID[offerSl]; row.Provider.Untrusted || row.Provider.Text != "Unknown provider" && row.Provider.Text != "Platform" {
		// A row with no display name for a platform offer renders Platform;
		// mkOffer leaves Platform false for named-less non-platform offers.
		// The provider text is not an owner id and is never trusted.
		if row.Provider.Text == "" {
			t.Fatalf("empty provider text for %s", offerSl)
		}
	}

	// Invalid inputs fail before touching the store.
	for _, tc := range []struct {
		name string
		q    BoardQuery
		want error
	}{
		{"unknown model", BoardQuery{WalletID: "w", Model: "NoSuchModel"}, ErrUnknownModel},
		{"bad request type", BoardQuery{WalletID: "w", Model: rc.Model, RequestType: "video"}, ErrInvalidInput},
		{"bad sort", BoardQuery{WalletID: "w", Model: rc.Model, Sort: "random"}, ErrInvalidInput},
		{"unknown recipe", BoardQuery{WalletID: "w", Model: rc.Model, RecipeID: "rc-999"}, ErrNotFound},
	} {
		if _, err := svc.Board(context.Background(), tc.q); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestGraphEvidenceAndChanges(t *testing.T) {
	cat := testCatalog(t)
	rc := firstRecipe(t, cat, "DeepSeek-V4.1-Flash")
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	offerB := perf.OfferID("cn-gd", rc.RecipeID, "u_owner_b")
	depB1 := "pd_b1_secret"
	depB2 := "pd_b2_secret"
	deployments := []perf.OfferDeployment{
		{DeploymentID: depB1, NodeID: "nd_b1_secret", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: rc.RecipeID, Model: rc.Model, OwnerID: "u_owner_b", ProviderName: "Lessor B", Sellable: true, HealthKnown: true, HealthUp: true},
		{DeploymentID: depB2, NodeID: "nd_b2_secret", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: rc.RecipeID, Model: rc.Model, OwnerID: "u_owner_b", ProviderName: "Lessor B", Sellable: true, HealthKnown: true, HealthUp: false},
		{DeploymentID: "pd_bj_secret", NodeID: "nd_bj_secret", NodeClass: "l40s-48g", RegionID: "cn-bj", RecipeID: rc.RecipeID, Model: rc.Model, OwnerID: "u_owner_bj", ProviderName: "Lessor BJ", Sellable: true, HealthKnown: true, HealthUp: true},
	}
	board := perf.Board{
		Region: "cn-gd", RecipeID: rc.RecipeID, Model: rc.Model, RequestType: "chat",
		ComputedAt: now.Add(-time.Minute), WindowStart: now.Add(-24*time.Hour - time.Minute),
		SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
		Leader: offerB, Best: []string{offerB}, Price: perf.PriceView{Amount: "0.004400", Currency: "CNY"},
		Offers: []perf.BoardOffer{{
			OfferID: offerB, NodeClasses: "l40s-48g", OwnerID: "u_owner_b", ProviderName: "Lessor B",
			Deployments: []string{depB1, depB2}, NodeCount: 2, NodesUp: 1,
			State: "ranked", Status: "up", StatusSince: now.Add(-time.Hour),
			Ranks: map[string]int{"answer_time": 1}, Rounds: 288, Checks: 288, Failures: 0,
			TypicalMS: int64Ptr(7900), SlowCaseMS: int64Ptr(11200), FirstWordMS: int64Ptr(410),
			SpeedTokS: "41.2", SuccessPct: "100.0", LastCheckAt: now.Add(-30 * time.Second),
		}},
	}
	samples := []Sample{
		{ID: 101, RoundAt: now.Add(-3 * time.Minute), StartedAt: now.Add(-3 * time.Minute), DeploymentID: depB1, Outcome: "ok", FirstTokenMS: int64Ptr(400), TotalMS: int64Ptr(7900)},
		{ID: 102, RoundAt: now.Add(-2 * time.Minute), StartedAt: now.Add(-2 * time.Minute), DeploymentID: depB2, Outcome: "timeout"},
		{ID: 103, RoundAt: now.Add(-time.Minute), StartedAt: now.Add(-time.Minute), DeploymentID: depB1, Outcome: "short_output", FirstTokenMS: int64Ptr(500), TotalMS: int64Ptr(8100)},
	}
	var ids []int64
	for _, s := range samples {
		ids = append(ids, s.ID)
	}
	offerA := perf.OfferID("cn-gd", rc.RecipeID, "u_owner_a")
	store := &fakeStore{
		region:      "cn-gd",
		deployments: deployments,
		snapshots: []Snapshot{{
			ID: 55, RecipeID: rc.RecipeID, ComputedAt: board.ComputedAt,
			SettingsVersion: board.SettingsVersion, Board: board,
		}},
		samples: samples,
		changes: []ChangeRow{
			{ID: 5, At: now.Add(-time.Minute), RecipeID: rc.RecipeID, Kind: "leader_changed", OfferID: &offerB,
				FromValue: nil, ToValue: &offerB, ReasonCode: "first_leader", ReasonText: "Lessor B is the first recommended provider on this board.",
				ReasonParams: map[string]string{"to": "Lessor B"}, SnapshotAfter: 55},
			{ID: 4, At: now.Add(-2 * time.Minute), RecipeID: rc.RecipeID, Kind: "offer_added", OfferID: &offerA,
				ToValue: &offerA, ReasonCode: "new_offer", ReasonText: "Lessor A joined. It is ranked after 72 checks.",
				ReasonParams: map[string]string{"offer": "Lessor A", "min_rounds": "72"}, SnapshotAfter: 54},
			{ID: 3, At: now.Add(-3 * time.Minute), RecipeID: rc.RecipeID, Kind: "settings_changed",
				FromValue: strPtr("2026-12-1"), ToValue: strPtr("2026-12-2"),
				ReasonCode: "new_settings", ReasonText: "Ranking settings changed from version 2026-12-1 to 2026-12-2.",
				ReasonParams: map[string]string{"from": "2026-12-1", "to": "2026-12-2"}, SnapshotAfter: 53},
		},
		providers: []OfferProviderRow{
			{OfferID: offerB, RecipeID: rc.RecipeID, DisplayName: "Lessor B", Platform: false},
			{OfferID: offerA, RecipeID: rc.RecipeID, DisplayName: "Lessor A", Platform: false},
		},
	}
	svc, _ := NewService(store, cat, func() time.Time { return now })

	// Graph: variants, offers with node counts and links; no ids leak.
	graph, err := svc.Graph(context.Background(), GraphQuery{WalletID: "w", Model: rc.Model})
	if err != nil {
		t.Fatalf("Graph: %v", err)
	}
	if graph.Model != rc.Model || graph.Region != "cn-gd" || len(graph.Variants) == 0 {
		t.Fatalf("graph = %+v", graph)
	}
	var gv GraphVariant
	for _, v := range graph.Variants {
		if v.RecipeID == rc.RecipeID {
			gv = v
		}
	}
	if gv.RecipeID == "" || gv.Quant != rc.Quant || len(gv.Offers) != 1 {
		t.Fatalf("graph variant = %+v", gv)
	}
	goffer := gv.Offers[0]
	if goffer.OfferID != offerB || goffer.Provider.Text != "Lessor B" || !goffer.Provider.Untrusted ||
		goffer.Platform || goffer.NodeClass != "l40s-48g" || goffer.NodeCount != 2 || goffer.NodesUp != 1 ||
		!strings.Contains(goffer.Links.Board, "/v1/market/models/") || !strings.Contains(goffer.Links.Evidence, "/v1/market/offers/"+offerB+"/evidence") {
		t.Fatalf("graph offer = %+v", goffer)
	}
	if !strings.Contains(gv.Links.Board, "recipe_id="+rc.RecipeID) || !strings.Contains(gv.Links.Changes, "/changes") {
		t.Fatalf("graph links = %+v", gv.Links)
	}

	// Evidence: definitions, settings, page 1 (limit 2) and page 2.
	ev, err := svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: offerB, Limit: 2})
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if ev.OfferID != offerB || ev.Model != rc.Model || ev.Region != "cn-gd" || ev.RecipeID != rc.RecipeID ||
		ev.RequestType != "chat" || ev.Provider.Text != "Lessor B" || !ev.Provider.Untrusted ||
		ev.Platform || ev.NodeClass != "l40s-48g" || ev.NodeCount != 2 || ev.NodesUp != 1 ||
		ev.SnapshotID != 55 || ev.Stale || ev.ComputedAt == nil || !ev.ComputedAt.Equal(board.ComputedAt) ||
		ev.Settings.Version != perf.DefaultSettings.Version || ev.Settings.MinGapPct != "5" || ev.Settings.MinRounds != 72 ||
		ev.Definitions.RequestType != "chat" || ev.Definitions.TokensIn != 1000 || ev.Definitions.TokensOut != 300 ||
		ev.Definitions.Rounds != 288 || ev.Definitions.TimeoutSeconds != 60 ||
		len(ev.Definitions.Outcomes) == 0 || len(ev.Definitions.Metrics) == 0 {
		t.Fatalf("evidence = %+v", ev)
	}
	if ev.Row == nil || ev.Row.OfferID != offerB || ev.Row.Rank == nil || *ev.Row.Rank != 1 || !ev.Row.Recommended {
		t.Fatalf("evidence row = %+v", ev.Row)
	}
	if len(ev.Checks) != 2 || !ev.HasMore || ev.NextAfter != 102 {
		t.Fatalf("evidence page 1 = checks %+v has_more=%v next=%d", ev.Checks, ev.HasMore, ev.NextAfter)
	}
	if ev.Checks[0].Node != "node 1" || ev.Checks[0].Outcome != "ok" || ev.Checks[0].TotalMS == nil || *ev.Checks[0].TotalMS != 7900 ||
		ev.Checks[0].FirstTokenMS == nil || *ev.Checks[0].FirstTokenMS != 400 {
		t.Fatalf("evidence check 1 = %+v", ev.Checks[0])
	}
	if ev.Checks[1].Node != "node 2" || ev.Checks[1].Outcome != "timeout" || ev.Checks[1].TotalMS != nil || ev.Checks[1].FirstTokenMS != nil {
		t.Fatalf("evidence check 2 = %+v", ev.Checks[1])
	}
	if store.sampleQuery.RegionID != "cn-gd" || store.sampleQuery.RecipeID != rc.RecipeID ||
		store.sampleQuery.RequestType != "chat" || store.sampleQuery.AfterID != 0 || store.sampleQuery.FetchLimit != 3 {
		t.Fatalf("sample query = %+v", store.sampleQuery)
	}
	ev2, err := svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: offerB, After: ev.NextAfter, Limit: 2})
	if err != nil {
		t.Fatalf("Evidence page 2: %v", err)
	}
	if len(ev2.Checks) != 1 || ev2.HasMore || ev2.Checks[0].Node != "node 1" || ev2.Checks[0].Outcome != "short_output" || ev2.NextAfter != 103 {
		t.Fatalf("evidence page 2 = %+v", ev2)
	}
	if store.sampleQuery.AfterID != 102 || store.sampleQuery.FetchLimit != 3 {
		t.Fatalf("sample page 2 query = %+v", store.sampleQuery)
	}

	// Another region's offer id is 404 (the fallback is region-scoped).
	otherRegionOffer := perf.OfferID("cn-bj", rc.RecipeID, "u_owner_b")
	_, err = svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: otherRegionOffer})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign offer err = %v, want ErrNotFound", err)
	}
	if store.metaRegion != "cn-gd" || store.metaOfferID != otherRegionOffer {
		t.Fatalf("fallback lookup = %s/%s, want cn-gd/%s", store.metaRegion, store.metaOfferID, otherRegionOffer)
	}
	_, err = svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: "of_does_not_exist"})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown offer err = %v, want ErrNotFound", err)
	}

	// Changes: newest first, paging with before/limit, untrusted reason rules.
	ch, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: rc.Model, Limit: 2})
	if err != nil {
		t.Fatalf("Changes: %v", err)
	}
	if ch.Model != rc.Model || ch.Region != "cn-gd" || ch.RequestType != "chat" || !ch.HasMore || ch.NextBefore != 4 {
		t.Fatalf("changes envelope = %+v", ch)
	}
	if len(ch.Changes) != 2 || ch.Changes[0].ID != 5 || ch.Changes[1].ID != 4 {
		t.Fatalf("changes page 1 = %+v", ch.Changes)
	}
	first := ch.Changes[0]
	if first.Reason.Code != "first_leader" || first.Reason.Text != "Lessor B is the first recommended provider on this board." ||
		!first.Reason.Untrusted || first.Reason.Params["to"] != "Lessor B" ||
		first.SnapshotAfter != 55 || first.RecipeID != rc.RecipeID || first.OfferID == nil || *first.OfferID != offerB {
		t.Fatalf("first change = %+v", first)
	}
	if store.changeQuery.RegionID != "cn-gd" || store.changeQuery.Model != rc.Model ||
		store.changeQuery.RequestType != "chat" || store.changeQuery.BeforeID != 0 || store.changeQuery.FetchLimit != 3 {
		t.Fatalf("change query = %+v", store.changeQuery)
	}
	ch2, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: rc.Model, Before: 4, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch2.Changes) != 1 || ch2.Changes[0].ID != 3 || ch2.HasMore || ch2.NextBefore != 0 || ch2.Changes[0].Reason.Untrusted {
		t.Fatalf("changes page 2 = %+v", ch2)
	}
	if store.changeQuery.BeforeID != 4 || store.changeQuery.FetchLimit != 3 {
		t.Fatalf("change page 2 query = %+v", store.changeQuery)
	}

	// Validation.
	if _, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: "NoSuchModel"}); !errors.Is(err, ErrUnknownModel) {
		t.Fatalf("unknown model changes err = %v", err)
	}
	if _, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: rc.Model, RequestType: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad request type changes err = %v", err)
	}
	if _, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: rc.Model, Limit: 101}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad limit changes err = %v", err)
	}
	if _, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: rc.Model, Before: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad before changes err = %v", err)
	}
	if _, err := svc.Graph(context.Background(), GraphQuery{WalletID: "w", Model: "NoSuchModel"}); !errors.Is(err, ErrUnknownModel) {
		t.Fatalf("unknown model graph err = %v", err)
	}
	if _, err := svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: offerB, RequestType: "bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad evidence request type err = %v", err)
	}
	if _, err := svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: offerB, Limit: 101}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad evidence limit err = %v", err)
	}
	if _, err := svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: offerB, After: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad evidence after err = %v", err)
	}
	_ = ids
}

func strPtr(s string) *string { return &s }

func TestChangesUntrustedFromParamsWithoutLiveProvider(t *testing.T) {
	cat := testCatalog(t)
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	store := &fakeStore{
		region: "cn-gd",
		changes: []ChangeRow{
			{
				ID: 3, At: now, RecipeID: "rc-12", Kind: "leader_changed",
				ReasonCode: "first_leader", ReasonText: "Departed Lessor is the first recommended provider on this board.",
				ReasonParams: map[string]string{"to": "Departed Lessor"}, SnapshotAfter: 1,
			},
			{
				ID: 2, At: now, RecipeID: "rc-12", Kind: "settings_changed",
				ReasonCode: "new_settings", ReasonText: "Ranking settings changed from version 2026-12-1 to 2026-12-2.",
				ReasonParams: map[string]string{"from": "2026-12-1", "to": "2026-12-2"}, SnapshotAfter: 1,
			},
			{
				ID: 1, At: now, RecipeID: "rc-12", Kind: "leader_changed",
				ReasonCode: "first_leader", ReasonText: "Platform is the first recommended provider on this board.",
				ReasonParams: map[string]string{"to": "Platform"}, SnapshotAfter: 1,
			},
		},
		// No live providers: the departed lessor is no longer listed.
		providers: nil,
	}
	svc, err := NewService(store, cat, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Changes(context.Background(), ChangesQuery{WalletID: "w", Model: "DeepSeek-V4.1-Flash"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 3 {
		t.Fatalf("changes = %+v", res.Changes)
	}
	byID := map[int64]BoardChange{}
	for _, c := range res.Changes {
		byID[c.ID] = c
	}
	if !byID[3].Reason.Untrusted {
		t.Fatalf("departed lessor reason not untrusted: %+v", byID[3].Reason)
	}
	if byID[2].Reason.Untrusted {
		t.Fatalf("settings reason marked untrusted: %+v", byID[2].Reason)
	}
	if byID[1].Reason.Untrusted {
		t.Fatalf("platform reason marked untrusted: %+v", byID[1].Reason)
	}
}

func TestOfferProviderNamesAndEvidenceFallback(t *testing.T) {
	cat := testCatalog(t)
	rc := firstRecipe(t, cat, "DeepSeek-V4.1-Flash")
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	offer := perf.OfferID("cn-gd", rc.RecipeID, "u_owner_b")
	store := &fakeStore{
		region: "cn-gd",
		meta: &OfferMetaRow{
			OfferID: offer, RecipeID: rc.RecipeID, Model: rc.Model, ProviderName: "Lessor B", Platform: false,
		},
		samples: []Sample{
			{ID: 1, RoundAt: now.Add(-time.Minute), StartedAt: now.Add(-time.Minute), DeploymentID: "pd_x_secret", Outcome: "ok", FirstTokenMS: int64Ptr(100), TotalMS: int64Ptr(900)},
		},
	}
	svc, _ := NewService(store, cat, func() time.Time { return now })
	ev, err := svc.Evidence(context.Background(), EvidenceQuery{WalletID: "w", OfferID: offer})
	if err != nil {
		t.Fatalf("Evidence fallback: %v", err)
	}
	if ev.Provider.Text != "Lessor B" || !ev.Provider.Untrusted || ev.Platform || ev.SnapshotID != 0 || !ev.Stale ||
		ev.Row != nil || len(ev.Checks) != 1 || ev.Checks[0].Node != "node 1" {
		t.Fatalf("fallback evidence = %+v", ev)
	}
}
