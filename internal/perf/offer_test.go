package perf

import (
	"strings"
	"testing"
)

func TestOfferIDStableAndDistinct(t *testing.T) {
	base := OfferID("cn-gd", "rc-12", "u_lessor_1")
	if !strings.HasPrefix(base, "of_") || len(base) != 3+24 {
		t.Fatalf("OfferID = %q, want of_ + 24 hex characters", base)
	}
	for _, r := range base[3:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			t.Fatalf("OfferID = %q, want lowercase hex suffix", base)
		}
	}
	if got := OfferID("cn-gd", "rc-12", "u_lessor_1"); got != base {
		t.Fatalf("OfferID not stable: %q vs %q", got, base)
	}
	if got := OfferID("cn-bj", "rc-12", "u_lessor_1"); got == base {
		t.Fatal("OfferID does not differ by region")
	}
	if got := OfferID("cn-gd", "rc-99", "u_lessor_1"); got == base {
		t.Fatal("OfferID does not differ by recipe")
	}
	if got := OfferID("cn-gd", "rc-12", "u_lessor_2"); got == base {
		t.Fatal("OfferID does not differ by owner")
	}
	// Platform nodes (empty owner) all hash as "platform".
	if got, want := OfferID("cn-gd", "rc-12", ""), OfferID("cn-gd", "rc-12", "platform"); got != want {
		t.Fatalf("platform OfferID = %q, want %q", got, want)
	}
	if OfferID("cn-gd", "rc-12", "") == base {
		t.Fatal("platform and lessor offers share an offer id")
	}
}

func TestGroupOffers(t *testing.T) {
	rows := []OfferDeployment{
		{DeploymentID: "pd_l1a", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: "rc-12", Model: "Model-A", OwnerID: "u_l1", ProviderName: "Lessor One", Sellable: true},
		{DeploymentID: "pd_l1b", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: "rc-12", Model: "Model-A", OwnerID: "u_l1", ProviderName: "Lessor One", Sellable: true},
		{DeploymentID: "pd_p1", NodeClass: "dgx-spark-128g", RegionID: "cn-gd", RecipeID: "rc-12", Model: "Model-A", Sellable: true},
		{DeploymentID: "pd_p2", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: "rc-12", Model: "Model-A", Sellable: true},
		{DeploymentID: "pd_l2", NodeClass: "l40s-48g", RegionID: "cn-gd", RecipeID: "rc-12", Model: "Model-A", OwnerID: "u_l2", ProviderName: "Lessor Two", Sellable: false},
	}
	offers := GroupOffers(rows)
	if len(offers) != 3 {
		t.Fatalf("offers = %+v, want 3 (lessor one, platform, lessor two)", offers)
	}
	byID := map[string]Offer{}
	for _, o := range offers {
		byID[o.OfferID] = o
	}
	l1 := byID[OfferID("cn-gd", "rc-12", "u_l1")]
	if len(l1.Deployments) != 2 || l1.Platform || l1.ProviderName != "Lessor One" {
		t.Fatalf("lessor one offer = %+v, want 2 deployments on one non-platform offer", l1)
	}
	platform := byID[OfferID("cn-gd", "rc-12", "")]
	if len(platform.Deployments) != 2 || !platform.Platform || platform.OwnerID != "" {
		t.Fatalf("platform offer = %+v, want 2 deployments on one platform offer", platform)
	}
	l2 := byID[OfferID("cn-gd", "rc-12", "u_l2")]
	if len(l2.Deployments) != 1 || l2.Deployments[0].Sellable {
		t.Fatalf("lessor two offer = %+v", l2)
	}
	// Deployments within an offer are deterministically ordered.
	if l1.Deployments[0].DeploymentID != "pd_l1a" || l1.Deployments[1].DeploymentID != "pd_l1b" {
		t.Fatalf("deployment order = %q, %q", l1.Deployments[0].DeploymentID, l1.Deployments[1].DeploymentID)
	}
}
