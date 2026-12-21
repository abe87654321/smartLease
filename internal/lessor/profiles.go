package lessor

import (
	"context"
	"sort"
)

// GetMyProfile returns the acting agent's own (wallet owner's) profile —
// the same derived public view the catalog read returns, so the owner sees
// exactly what renters see. The owner's OWN read is NOT visibility-gated:
// it returns the owner's real status (pending/suspended/rejected included)
// so an applicant can see why their application was denied. A non-lessor
// gets the no-oracle ErrProfileNotFound (404).
func (s *Service) GetMyProfile(ctx context.Context, agentID string) (PublicProfile, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return PublicProfile{}, err
	}
	return s.buildPublicProfile(ctx, actor.UserID)
}

// GetPublicProfile is the catalog-style public read (GET /v1/lessors/{id}).
// The public surface is a supply catalog: only ACTIVE profiles are exposed.
// A never-onboarded user, and a lessor whose profile is pending, suspended
// or rejected, all get the SAME no-oracle ErrProfileNotFound (404) —
// application state is visible to the owner (GetMyProfile) and to admins
// (the console), never to renters.
func (s *Service) GetPublicProfile(ctx context.Context, lessorID string) (PublicProfile, error) {
	if lessorID == "" {
		return PublicProfile{}, ErrProfileNotFound
	}
	profile, err := s.store.GetProfile(ctx, lessorID)
	if err != nil {
		return PublicProfile{}, err
	}
	if profile.Status != ProfileActive {
		return PublicProfile{}, ErrProfileNotFound
	}
	return s.toPublicProfile(ctx, profile)
}

// UpdateProfile sets the acting lessor's public fields (display name,
// hardware summary). The status column is server-owned and never settable
// here. Returns the updated profile (derived public view).
func (s *Service) UpdateProfile(ctx context.Context, agentID, displayName, hardwareSummary string) (PublicProfile, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return PublicProfile{}, err
	}
	name, summary, err := ValidateProfileFields(displayName, hardwareSummary)
	if err != nil {
		return PublicProfile{}, err
	}
	updated, err := s.store.UpdateProfile(ctx, UpdateProfileParams{
		UserID:          actor.UserID,
		WalletID:        actor.WalletID,
		AgentID:         actor.AgentID,
		DisplayName:     name,
		HardwareSummary: summary,
		UpdatedAt:       s.now().UTC(),
	})
	if err != nil {
		return PublicProfile{}, err
	}
	return s.toPublicProfile(ctx, updated)
}

// buildPublicProfile loads a profile by user id and derives the read-time
// fields. No profile row = no-oracle ErrProfileNotFound.
func (s *Service) buildPublicProfile(ctx context.Context, userID string) (PublicProfile, error) {
	profile, err := s.store.GetProfile(ctx, userID)
	if err != nil {
		return PublicProfile{}, err
	}
	return s.toPublicProfile(ctx, profile)
}

// toPublicProfile derives the read-time fields (recipes/price/TOU ref/tier,
// §6.15 — NEVER stored) for a stored profile by reading the owner's active,
// non-retiring node classes in the profile region. The derivation never
// fails on catalog gaps: node classes without a list rate in the profile
// region are skipped, and a region without an active TOU schedule simply
// omits the ref. An owner with no active, non-retiring nodes in the region
// gets recipes = [] and price = nil (the profile still exists).
func (s *Service) toPublicProfile(ctx context.Context, profile Profile) (PublicProfile, error) {
	classes, err := s.store.ListOwnerActiveNodeClasses(ctx, profile.UserID, profile.RegionID, s.now().UTC())
	if err != nil {
		return PublicProfile{}, err
	}
	return s.toPublicProfileWithClasses(profile, classes), nil
}

// toPublicProfileWithClasses is the pure derivation half of toPublicProfile
// for a profile whose active node classes are already supplied. The
// onboarding approval path uses it with the classes read INSIDE the
// approval transaction (fix F5), so the approve path performs no
// post-commit read.
func (s *Service) toPublicProfileWithClasses(profile Profile, classes []string) PublicProfile {
	out := PublicProfile{
		LessorID:        profile.UserID,
		UserID:          profile.UserID,
		DisplayName:     profile.DisplayName,
		HardwareSummary: profile.HardwareSummary,
		Region:          profile.RegionID,
		Status:          profile.Status,
		ReputationScore: profile.ReputationScore,
		UptimePct:       profile.UptimePct,
		ReputationTier:  ReputationTier(profile.ReputationScore),
		Recipes:         []RecipeRef{},
		Price:           nil,
		CreatedAt:       profile.CreatedAt,
		UpdatedAt:       profile.UpdatedAt,
	}
	now := s.now().UTC()
	if len(classes) > 0 {
		out.Recipes = s.deriveRecipes(profile.RegionID, classes)
		out.Price = s.derivePrice(profile.RegionID, classes)
		if ref, ok := s.catalog.TOUScheduleRef(profile.RegionID, now); ok {
			out.TOUScheduleRef = ref
		}
	}
	return out
}

// deriveRecipes returns the union of the catalog recipes runnable on any of
// the owner's node classes in the profile region (the owner's supply
// capability as of the read). Catalog errors return an empty slice: a
// profile read never fails on catalog state.
func (s *Service) deriveRecipes(regionID string, classes []string) []RecipeRef {
	recipes, err := s.catalog.RunnableRecipes(regionID, classes)
	if err != nil || len(recipes) == 0 {
		return []RecipeRef{}
	}
	return recipes
}

// derivePrice returns the platform list price (decision C) for each of the
// owner's node classes in the profile region that has a list rate. Nil when
// no class has a rate (the profile still exists; onboarding does not require
// a node). Deterministic order (node class).
func (s *Service) derivePrice(regionID string, classes []string) []PriceEntry {
	sorted := append([]string(nil), classes...)
	sort.Strings(sorted)
	out := make([]PriceEntry, 0, len(sorted))
	for _, class := range sorted {
		rate, validFrom, err := s.catalog.ListRate(regionID, class)
		if err != nil {
			// Catalog gap: the class is skipped, the read never fails.
			continue
		}
		out = append(out, PriceEntry{
			NodeClass:  class,
			RatePerDay: rate,
			ValidFrom:  validFrom,
		})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
