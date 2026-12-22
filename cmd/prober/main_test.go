package main

import (
	"math"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/prober"
)

func TestClampInt32(t *testing.T) {
	cases := []struct {
		in   int64
		want int32
	}{
		{0, 0},
		{42, 42},
		{math.MaxInt32, math.MaxInt32},
		{math.MaxInt32 + 1, math.MaxInt32},
		{math.MinInt32, math.MinInt32},
		{math.MinInt32 - 1, math.MinInt32},
	}
	for _, tc := range cases {
		if got := clampInt32(tc.in); got != tc.want {
			t.Errorf("clampInt32(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestTargetRecipesIntersectsIdentityPoolKeys(t *testing.T) {
	ids := []prober.Identity{
		{Name: "a", PoolKeys: map[string]string{"rc-12": "qlk_a12", "rc-13": "qlk_a13", " ": "qlk_blank"}},
		{Name: "b", PoolKeys: map[string]string{"rc-12": "qlk_b12", "rc-14": "qlk_b14"}},
		{Name: "c", PoolKeys: map[string]string{"rc-12": "qlk_c12", "rc-13": ""}},
	}
	got := targetRecipes(ids)
	if len(got) != 1 || !got["rc-12"] {
		t.Fatalf("targetRecipes = %v, want only rc-12 (every identity has a key)", got)
	}
	if len(targetRecipes(nil)) != 0 {
		t.Fatal("targetRecipes(nil) should be empty")
	}
}

func TestSelectTargetsFiltersRegionAndRecipes(t *testing.T) {
	rows := []db.ListOfferDeploymentsRow{
		{DeploymentID: "pd_1", NodeID: "nd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
		{DeploymentID: "pd_2", NodeID: "nd_2", RegionID: "cn-gd", RecipeID: "rc-13", Model: "DeepSeek-V4.1-Flash"},
		{DeploymentID: "pd_3", NodeID: "nd_3", RegionID: "us-east", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
		{DeploymentID: "pd_4", NodeID: "nd_4", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
			OwnerID: pgtype.Text{String: "u_1", Valid: true}},
	}
	got := selectTargets(rows, "cn-gd", map[string]bool{"rc-12": true})
	if len(got) != 2 {
		t.Fatalf("selectTargets = %+v, want pd_1 and pd_4", got)
	}
	if got[0].DeploymentID != "pd_1" || got[0].OfferID == "" || got[0].OwnerID != "" {
		t.Fatalf("platform target = %+v", got[0])
	}
	if got[1].DeploymentID != "pd_4" || got[1].OwnerID != "u_1" || got[1].OfferID == "" {
		t.Fatalf("owned target = %+v", got[1])
	}
	if got[0].OfferID == got[1].OfferID {
		t.Fatalf("platform and owned offers share id %q", got[0].OfferID)
	}
	if got := selectTargets(rows, "cn-gd", nil); len(got) != 0 {
		t.Fatalf("empty recipe allow-list returned %+v, want none", got)
	}
}
