// Package lessor: owner console data + audited admin actions (B3-09,
// IMPLEMENTATION §6.16/§6.17, DESIGN §10.1 owner console line).
//
// Two entry families, both human-only (agent credentials never reach them
// — hard rule 3):
//
//   - Console* methods take the acting USER id directly (the passkey
//     session user of the owner console). They are the user-scoped
//     counterparts of the agent-gated service methods: same store
//     transactions, same no-oracle sentinels, but the actor is a human
//     session, never an agent signature.
//   - Admin* methods take the acting ADMIN user id. Every one of them
//     fails closed on the admin role check BEFORE any store call, and the
//     store transactions write an audit row whose principal is the ACTING
//     ADMIN (never the affected owner), with a distinct action name per
//     action — admin audit is separate from usage logs (DECISIONS B3-01
//     ruling 8).
package lessor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PendingOnboarding is one pending lessor_onboarding confirmation in the
// admin console listing. AgentDisplayName is agent-supplied: the console
// renders it HTML-escaped and labelled (hard rule 8).
type PendingOnboarding struct {
	ConfirmationID   string
	AgentID          string
	AgentDisplayName string
	AgentKeyFP       string
	UserID           string
	RegionID         string
	CreatedAt        time.Time
	Deadline         time.Time
}

// AdminLessor is one lessor_profiles row in the admin console listing.
// DisplayName is agent-supplied (rendered escaped + labelled, hard rule 8).
type AdminLessor struct {
	UserID          string
	DisplayName     string
	RegionID        string
	Status          string
	ReputationScore *float64
	UptimePct       *float64
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// AdminRetirement is one node_retirements row joined with its node in the
// admin console listing (all fields server-owned).
type AdminRetirement struct {
	NodeID      string
	OwnerID     string
	RegionID    string
	NodeClass   string
	NodeStatus  string
	Status      string
	AnnouncedAt time.Time
	EffectiveAt time.Time
}

// DenyParams is passed to Store.DenyOnboarding atomically.
type DenyParams struct {
	ConfirmationID string
	// AdminID is the acting admin (the audit row's principal).
	AdminID string
	Now     time.Time
}

// SuspendLessorParams is passed to Store.SuspendLessor atomically.
type SuspendLessorParams struct {
	// LessorUserID is the lessor to suspend.
	LessorUserID string
	// AdminID is the acting admin (the audit row's principal).
	AdminID string
	Now     time.Time
}

// ShortenRetirementParams is passed to Store.ShortenRetirement atomically.
type ShortenRetirementParams struct {
	NodeID string
	// AdminID is the acting admin (the audit row's principal).
	AdminID string
	// NewEffectiveAt is the admin-chosen earlier effective time
	// (server-computed from whole days — never a client timestamp).
	NewEffectiveAt time.Time
	Now            time.Time
}

// maxShortenDays bounds the admin shortening input (whole days, 0 =
// effective now — an emergency is a shortening, never an extension).
const maxShortenDays = 365

// --- Owner console (passkey session user, never an agent) -------------

// ConsoleProfile returns the acting user's own profile (the derived public
// view — what renters see, §6.15). A non-lessor gets the no-oracle
// ErrProfileNotFound.
func (s *Service) ConsoleProfile(ctx context.Context, userID string) (PublicProfile, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return PublicProfile{}, ErrProfileNotFound
	}
	return s.buildPublicProfile(ctx, userID)
}

// ConsoleNodes returns the acting user's own nodes. A non-lessor gets the
// no-oracle ErrProfileNotFound (404); another owner's nodes are simply not
// in the result (owner-scoped query — no oracle).
func (s *Service) ConsoleNodes(ctx context.Context, userID string) ([]OwnerNode, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, ErrProfileNotFound
	}
	if _, err := s.store.GetProfile(ctx, userID); err != nil {
		return nil, err
	}
	return s.store.ListOwnerNodes(ctx, userID, s.now().UTC())
}

// ConsoleCalendar returns the acting user's non-cancelled calendar windows.
// A non-lessor gets the no-oracle ErrProfileNotFound.
func (s *Service) ConsoleCalendar(ctx context.Context, userID string) ([]CalendarWindow, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, ErrProfileNotFound
	}
	if _, err := s.store.GetProfile(ctx, userID); err != nil {
		return nil, err
	}
	return s.store.ListCalendarWindows(ctx, userID)
}

// ConsoleRevenue returns the acting user's own revenue (per-account
// balances + monthly accrual/reversal, exact decimal strings). A non-lessor
// gets the no-oracle ErrProfileNotFound (hard rule 10: only own rows).
func (s *Service) ConsoleRevenue(ctx context.Context, userID string) (OwnerRevenue, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return OwnerRevenue{}, ErrProfileNotFound
	}
	if _, err := s.store.GetProfile(ctx, userID); err != nil {
		return OwnerRevenue{}, err
	}
	accounts, err := s.store.ListOwnerAccounts(ctx, userID)
	if err != nil {
		return OwnerRevenue{}, err
	}
	months, err := s.store.ListOwnerRevenueByMonth(ctx, userID)
	if err != nil {
		return OwnerRevenue{}, err
	}
	return OwnerRevenue{LessorID: userID, Accounts: accounts, Months: months}, nil
}

// ConsoleDeclareWindow declares one calendar window on the acting user's
// own node. The owner is the session user (never an agent): the event is
// scoped to the owner's own region wallet (AgentID empty) and the audit
// principal is the owner. The store transaction re-checks the node
// owner/region predicates and the authoritative overlap/lead checks under
// the node row lock (SI-36) — a cross-owner or region-mismatched node is
// the same no-oracle 404 as the agent path.
func (s *Service) ConsoleDeclareWindow(ctx context.Context, userID string, in DeclareParams) (CalendarWindow, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return CalendarWindow{}, ErrNodeNotFound
	}
	profile, err := s.store.GetProfile(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrProfileNotFound) {
			return CalendarWindow{}, ErrNodeNotFound
		}
		return CalendarWindow{}, err
	}
	if strings.TrimSpace(in.NodeID) == "" {
		return CalendarWindow{}, fmt.Errorf("%w: node_id is required", ErrCalendarInvalid)
	}
	walletID, err := s.store.GetOwnerWalletByRegion(ctx, userID, profile.RegionID)
	if err != nil {
		return CalendarWindow{}, err
	}
	now := s.now().UTC()
	w, err := ValidateCalendarDeclare(in, now)
	if err != nil {
		return CalendarWindow{}, err
	}
	id, err := s.newID("na")
	if err != nil {
		return CalendarWindow{}, err
	}
	w.ID = id
	w.NodeID = strings.TrimSpace(in.NodeID)
	w.OwnerID = userID
	return s.store.DeclareCalendarWindow(ctx, CalendarWriteParams{
		Window:        w,
		OwnerID:       userID,
		ProfileRegion: profile.RegionID,
		WalletID:      walletID, // human session: the owner's own region wallet
		AgentID:       "",
		Now:           now,
	})
}

// ConsoleCancelWindow cancels one declared window of the acting user.
// Same store transaction and lead-boundary lock as the agent path (SI-36);
// unknown and cross-owner windows are the same no-oracle 404.
func (s *Service) ConsoleCancelWindow(ctx context.Context, userID, windowID string) (CalendarWindow, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return CalendarWindow{}, ErrCalendarWindowNotFound
	}
	profile, err := s.store.GetProfile(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrProfileNotFound) {
			return CalendarWindow{}, ErrCalendarWindowNotFound
		}
		return CalendarWindow{}, err
	}
	if strings.TrimSpace(windowID) == "" {
		return CalendarWindow{}, ErrCalendarWindowNotFound
	}
	walletID, err := s.store.GetOwnerWalletByRegion(ctx, userID, profile.RegionID)
	if err != nil {
		return CalendarWindow{}, err
	}
	return s.store.CancelCalendarWindow(ctx, CalendarCancelParams{
		WindowID: strings.TrimSpace(windowID),
		OwnerID:  userID,
		WalletID: walletID, // human session: the owner's own region wallet
		AgentID:  "",
		Now:      s.now().UTC(),
	})
}

// ConsoleRetireNode starts the retirement notice for the acting user's own
// node (effective_at server-computed — the owner never sets it, §6.17).
// Same no-oracle gates as the agent path (unknown node, cross-owner,
// platform node, region mismatch, already retiring -> the same 404/409
// family); the event is scoped to the owner's own region wallet (AgentID
// empty) and the audit principal is the owner.
func (s *Service) ConsoleRetireNode(ctx context.Context, userID, nodeID string) (Retirement, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return Retirement{}, ErrRetirementNotFound
	}
	profile, err := s.store.GetProfile(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrProfileNotFound) {
			return Retirement{}, ErrRetirementNotFound
		}
		return Retirement{}, err
	}
	if strings.TrimSpace(nodeID) == "" {
		return Retirement{}, ErrRetirementNotFound
	}
	walletID, err := s.store.GetOwnerWalletByRegion(ctx, userID, profile.RegionID)
	if err != nil {
		return Retirement{}, err
	}
	now := s.now().UTC()
	return s.store.RequestRetirement(ctx, RetireParams{
		NodeID:         strings.TrimSpace(nodeID),
		OwnerID:        userID,
		WalletID:       walletID, // human session: the owner's own region wallet
		AgentID:        "",
		ExpectedRegion: profile.RegionID,
		Now:            now,
		EffectiveAt:    now.Add(s.retirementNotice),
	})
}

// ConsoleRequestPayout records one owner payout stub request (B3-08 rail,
// §6.16: a 'pending' payouts row + event + audit — NO money movement).
// Only an ACTIVE lessor may request (a suspended/pending profile is the
// no-oracle ErrProfileNotFound). in.OwnerID is overwritten with the
// session user (the owner is never client-supplied); the event is scoped
// platform-side (human session) and the audit principal is the owner.
func (s *Service) ConsoleRequestPayout(ctx context.Context, userID string, in PayoutRequest) (PayoutRecord, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return PayoutRecord{}, ErrProfileNotFound
	}
	profile, err := s.store.GetProfile(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrProfileNotFound) {
			return PayoutRecord{}, ErrProfileNotFound
		}
		return PayoutRecord{}, err
	}
	if profile.Status != ProfileActive {
		return PayoutRecord{}, ErrProfileNotFound
	}
	// The payout currency is the PROFILE REGION's currency (hard rule 10,
	// B3-09 fix round 1): server-derived, never client-chosen. An absent
	// form value is derived; a disagreeing one is rejected (no row, no
	// rail call); an unresolvable region fails closed the same way.
	// Service.RequestPayout re-binds the currency as the authoritative
	// layer for every rail caller.
	regionCurrency, err := s.store.GetRegionCurrency(ctx, profile.RegionID)
	if err != nil || regionCurrency == "" {
		return PayoutRecord{}, ErrPayoutRegionMismatch
	}
	if in.Currency == "" {
		in.Currency = regionCurrency
	} else if in.Currency != regionCurrency {
		return PayoutRecord{}, ErrPayoutRegionMismatch
	}
	in.OwnerID = userID
	in.RegionID = profile.RegionID // hard rule 10: the account is per region
	in.AgentID = ""
	// The event is scoped to the owner's own region wallet (a human session
	// has no agent wallet; events are wallet-scoped, wallet_id NOT NULL).
	walletID, err := s.store.GetOwnerWalletByRegion(ctx, userID, profile.RegionID)
	if err != nil {
		return PayoutRecord{}, err
	}
	in.WalletID = walletID
	return s.RequestPayout(ctx, in)
}

// --- Admin actions (human passkey step-up; never agent credentials) ----

// AdminHasRole reports whether the user holds the admin role (the console
// gate — the handler uses it before rendering the admin pages and before
// every step-up).
func (s *Service) AdminHasRole(ctx context.Context, adminID string) (bool, error) {
	if strings.TrimSpace(adminID) == "" {
		return false, nil
	}
	return s.store.HasAdminRole(ctx, adminID)
}

// requireAdminRole is the fail-closed admin gate shared by every Admin*
// write: the role check runs BEFORE any store call, so a non-admin never
// reaches a mutation (SI-40).
func (s *Service) requireAdminRole(ctx context.Context, adminID string) error {
	if strings.TrimSpace(adminID) == "" {
		return ErrNotAdmin
	}
	ok, err := s.store.HasAdminRole(ctx, adminID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotAdmin
	}
	return nil
}

// AdminDenyOnboarding denies one pending lessor_onboarding confirmation
// (the B3-09 admin action — the passkey counterpart of the human_token
// approve path; agent credentials can never deny, hard rule 3). One
// transaction: confirmation 'denied' + profile 'rejected' + event + the
// admin audit row.
func (s *Service) AdminDenyOnboarding(ctx context.Context, adminID, confirmationID string) error {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return err
	}
	if strings.TrimSpace(confirmationID) == "" {
		return ErrOnboardingNotFound
	}
	return s.store.DenyOnboarding(ctx, DenyParams{
		ConfirmationID: strings.TrimSpace(confirmationID),
		AdminID:        strings.TrimSpace(adminID),
		Now:            s.now().UTC(),
	})
}

// AdminSuspendLessor suspends one active lessor (admin action). One
// transaction: guarded active -> suspended + event + the admin audit row.
func (s *Service) AdminSuspendLessor(ctx context.Context, adminID, lessorUserID string) error {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return err
	}
	if strings.TrimSpace(lessorUserID) == "" {
		return ErrProfileNotFound
	}
	return s.store.SuspendLessor(ctx, SuspendLessorParams{
		LessorUserID: strings.TrimSpace(lessorUserID),
		AdminID:      strings.TrimSpace(adminID),
		Now:          s.now().UTC(),
	})
}

// AdminShortenRetirement emergency-shortens one node retirement (admin
// action, §6.17: "an emergency admin shortening is a separate,
// individually audited admin action"). days is whole days from now (0 =
// effective now); the guarded store UPDATE pins new < old and new >= now
// under the row lock, and the event + the admin audit row commit in the
// same transaction.
func (s *Service) AdminShortenRetirement(ctx context.Context, adminID, nodeID string, days int) (Retirement, error) {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return Retirement{}, err
	}
	if strings.TrimSpace(nodeID) == "" {
		return Retirement{}, ErrRetirementNotFound
	}
	if days < 0 || days > maxShortenDays {
		return Retirement{}, fmt.Errorf("%w: days must be in 0..%d", ErrRetirementNotShortenable, maxShortenDays)
	}
	now := s.now().UTC()
	return s.store.ShortenRetirement(ctx, ShortenRetirementParams{
		NodeID:         strings.TrimSpace(nodeID),
		AdminID:        strings.TrimSpace(adminID),
		NewEffectiveAt: now.Add(time.Duration(days) * 24 * time.Hour),
		Now:            now,
	})
}

// AdminRecordDispute records one admin dispute (B3-06) with the acting
// admin bound: the audit row's principal is the ADMIN (the B3-06 low fix —
// previously it recorded the disputed owner), and the dispute itself is
// deduped by ref (one penalty per ref, idempotent rerun).
func (s *Service) AdminRecordDispute(ctx context.Context, adminID string, params DisputeParams) (bool, error) {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return false, err
	}
	params.AdminID = strings.TrimSpace(adminID)
	return s.RecordDispute(ctx, params)
}

// AdminListOnboardings lists every pending lessor_onboarding confirmation
// (admin read; non-admins get ErrNotAdmin before any query).
func (s *Service) AdminListOnboardings(ctx context.Context, adminID string) ([]PendingOnboarding, error) {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return nil, err
	}
	return s.store.ListPendingOnboardings(ctx)
}

// AdminListLessors lists every lessor profile (admin read).
func (s *Service) AdminListLessors(ctx context.Context, adminID string) ([]AdminLessor, error) {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return nil, err
	}
	return s.store.ListAdminLessorProfiles(ctx)
}

// AdminListRetirements lists every node retirement row (admin read).
func (s *Service) AdminListRetirements(ctx context.Context, adminID string) ([]AdminRetirement, error) {
	if err := s.requireAdminRole(ctx, adminID); err != nil {
		return nil, err
	}
	return s.store.ListAdminRetirements(ctx)
}
