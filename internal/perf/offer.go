package perf

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"
)

// OfferID returns the stable billboard offer id for one region, recipe and
// owner (docs/PERFORMANCE-BILLBOARD-BUILD.md §8.2). Platform nodes (empty or
// "platform" owner) share the "platform" owner namespace; lessor-owned nodes
// use the owner's user id.
func OfferID(region, recipe, owner string) string {
	if owner == "" {
		owner = "platform"
	}
	sum := sha256.Sum256([]byte("offer/1\x00" + region + "\x00" + recipe + "\x00" + owner))
	return "of_" + hex.EncodeToString(sum[:])[:24]
}

// OfferDeployment is one active pool deployment row with what the billboard
// needs to group it (the ListOfferDeployments projection, mapped by the
// database layer outside this package).
type OfferDeployment struct {
	DeploymentID    string
	NodeID          string
	NodeClass       string
	RegionID        string
	RecipeID        string
	Model           string
	OwnerID         string // "" = platform node
	ProviderName    string // lessor display name; empty for platform
	Sellable        bool
	HealthKnown     bool
	HealthUp        bool
	HealthChangedAt time.Time
	HealthCheckedAt time.Time
}

// Offer is one provider serving one variant in one region: the deployment
// group keyed by OfferID.
type Offer struct {
	OfferID      string
	RegionID     string
	RecipeID     string
	Model        string
	OwnerID      string // "" = platform
	ProviderName string
	Platform     bool
	Deployments  []OfferDeployment
}

// GroupOffers groups active deployments into offers by OfferID (region +
// recipe + owner): all deployments of one lessor on one variant in one region
// form one offer, and all platform nodes form one platform offer. Offers and
// their deployments are deterministically ordered.
func GroupOffers(rows []OfferDeployment) []Offer {
	byID := make(map[string]*Offer)
	for _, row := range rows {
		id := OfferID(row.RegionID, row.RecipeID, row.OwnerID)
		offer := byID[id]
		if offer == nil {
			offer = &Offer{
				OfferID:      id,
				RegionID:     row.RegionID,
				RecipeID:     row.RecipeID,
				Model:        row.Model,
				OwnerID:      row.OwnerID,
				ProviderName: row.ProviderName,
				Platform:     row.OwnerID == "",
			}
			byID[id] = offer
		}
		offer.Deployments = append(offer.Deployments, row)
	}
	offers := make([]Offer, 0, len(byID))
	for _, offer := range byID {
		sort.Slice(offer.Deployments, func(i, j int) bool {
			return offer.Deployments[i].DeploymentID < offer.Deployments[j].DeploymentID
		})
		offers = append(offers, *offer)
	}
	sort.Slice(offers, func(i, j int) bool {
		if offers[i].RegionID != offers[j].RegionID {
			return offers[i].RegionID < offers[j].RegionID
		}
		if offers[i].RecipeID != offers[j].RecipeID {
			return offers[i].RecipeID < offers[j].RecipeID
		}
		return offers[i].OfferID < offers[j].OfferID
	})
	return offers
}
