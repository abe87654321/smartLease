// Package lessor implements lessor identity, human-approved onboarding,
// profiles and node ownership (v1.2 Tier 3, B3-03 — DESIGN §9.3/§10.1,
// IMPLEMENTATION §6.15).
//
// Decision L: the lessor is the acting agent's wallet owner (an existing
// users row), not a new principal; the lessor id IS the user id.
//
// Hard rules in force here:
//   - 3: agent credentials can never approve onboarding — only a human_token
//     bound to the exact onboarding confirmation can (SI-35).
//   - 7: display_name/hardware_summary are third-party text — public output
//     carries them in Note objects with untrusted: true.
//   - 8: the approval page renders only server-built confirmation fields
//     (the onboarding subject is server-built and hash-pinned).
//   - 10: region isolation — profiles and claims are region-pinned to the
//     acting wallet's region; only same-region nodes count.
package lessor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/money"
)

// Profile statuses stored in lessor_profiles.status.
const (
	ProfilePending   = "pending"
	ProfileActive    = "active"
	ProfileSuspended = "suspended"
	// ProfileRejected is the B3-09 deny target: a denied onboarding
	// application (the admin action) closes the profile so the owner can
	// re-apply — a re-Apply resets rejected -> pending (guarded) and
	// supersedes the denied confirmation (migration 0027 widens the CHECK).
	ProfileRejected = "rejected"
)

// OnboardingConfirmationKind is the confirmations.kind value for lessor
// onboarding (migration 0025).
const OnboardingConfirmationKind = "lessor_onboarding"

// DefaultOnboardingTTL is how long a pending onboarding application waits for
// human approval before expiring.
const DefaultOnboardingTTL = 24 * time.Hour

// Display/hardware text bounds (public profile fields, hard rule 7).
const (
	MaxDisplayNameLength  = 120
	MaxHardwareSummaryLen = 512
)

var (
	// ErrAgentNotFound is returned when the acting agent/wallet context is
	// missing.
	ErrAgentNotFound = errors.New("lessor: agent not found")
	// ErrAgentNotActive is returned when the acting agent is not active.
	ErrAgentNotActive = errors.New("lessor: agent is not active")
	// ErrInvalidProfile is returned for malformed profile fields.
	ErrInvalidProfile = errors.New("lessor: invalid profile fields")
	// ErrAlreadyLessor is returned when the user already has a lessor
	// profile (an application was already created).
	ErrAlreadyLessor = errors.New("lessor: user is already a lessor")
	// ErrOnboardingNotFound is the no-oracle sentinel for onboarding reads:
	// unknown application/confirmation, wrong acting agent, wrong kind, or a
	// corrupted row. Every case maps to the same 404.
	ErrOnboardingNotFound = errors.New("lessor: onboarding application not found")
	// ErrOnboardingNotPending is returned when the confirmation or profile is
	// no longer in a state that can be approved.
	ErrOnboardingNotPending = errors.New("lessor: onboarding application is not pending")
	// ErrOnboardingExpired is returned after the confirmation deadline passed.
	ErrOnboardingExpired = errors.New("lessor: onboarding application expired")
	// ErrHumanApprovalRequired is returned when a human_token is missing.
	ErrHumanApprovalRequired = errors.New("lessor: human approval required")
	// ErrHumanTokenInvalid is returned when a human_token is unknown or bound
	// to a different confirmation/user.
	ErrHumanTokenInvalid = errors.New("lessor: human token invalid")
	// ErrHumanTokenUsed is returned when a human_token was already consumed.
	ErrHumanTokenUsed = errors.New("lessor: human token already used")
	// ErrHumanTokenExpired is returned when a human_token has expired.
	ErrHumanTokenExpired = errors.New("lessor: human token expired")
	// ErrProfileNotFound is the no-oracle sentinel for profile reads: the
	// user is not a lessor (no profile row). Maps to 404.
	ErrProfileNotFound = errors.New("lessor: profile not found")
	// ErrProfileNotUpdatable is returned when the profile state does not
	// allow field updates.
	ErrProfileNotUpdatable = errors.New("lessor: profile is not updatable")
	// ErrNodeNotFound is the no-oracle sentinel for node claims: unknown node,
	// cross-owner node, a node that is not in 'available' status (disabled,
	// offline, or under an active lease/pool deployment), a retiring node, or
	// a region mismatch. Maps to 404.
	ErrNodeNotFound = errors.New("lessor: node not found")
	// ErrNodeNotCommunityEligible is returned when the node's class is not
	// offered for the node's region, so it cannot be a community node (§9.3).
	ErrNodeNotCommunityEligible = errors.New("lessor: node is not community-eligible in its region")
	// ErrPayoutInvalid is returned for a malformed payout request (missing
	// owner/region/wallet, missing idempotency key, invalid or negative
	// amount).
	ErrPayoutInvalid = errors.New("lessor: payout request invalid")
	// ErrNotAdmin is returned when the acting user does not hold the
	// 'admin' role (B3-09: every admin console action requires the role —
	// checked at the service boundary, fail closed, before any store call).
	ErrNotAdmin = errors.New("lessor: admin role required")
	// ErrLessorNotSuspendable is returned when a suspend is refused because
	// the profile is not in the 'active' state (a non-active profile or a
	// re-suspend; maps to 409 INVALID_STATE_TRANSITION). A missing profile
	// stays the no-oracle ErrProfileNotFound.
	ErrLessorNotSuspendable = errors.New("lessor: lessor cannot be suspended in its current state")
	// ErrRetirementNotShortenable is returned when an emergency retirement
	// shortening is refused: no shortenable row (unknown node, already
	// retired, effective time already reached) or an invalid new time
	// (not strictly earlier, or in the past). Maps to 409.
	ErrRetirementNotShortenable = errors.New("lessor: node retirement cannot be shortened")
	// ErrOwnerWalletNotFound is returned when a console (human session)
	// write cannot scope its event: the owner has no wallet in the profile
	// region (events are wallet-scoped and wallet_id is NOT NULL). A
	// lessor always has one in practice (onboarding came from an agent
	// wallet in the region); a missing one is a precondition failure.
	ErrOwnerWalletNotFound = errors.New("lessor: owner has no wallet in the region")
)

// ActorContext is the acting agent's owner (user) + wallet context.
type ActorContext struct {
	AgentID     string
	WalletID    string
	UserID      string
	RegionID    string
	Currency    string
	AgentStatus string
}

// Profile is a lessor_profiles row.
type Profile struct {
	UserID          string
	DisplayName     string
	RegionID        string
	Status          string
	HardwareSummary string // empty = not set
	ReputationScore *float64
	UptimePct       *float64
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// OnboardingSubject is the server-built confirmation subject shown on the
// approval page and hashed into confirmations.subject_hash (hard rule 8:
// only server-built fields — agent-supplied profile text is NOT part of it).
type OnboardingSubject struct {
	Action           string `json:"action"`
	ApplicationID    string `json:"application_id"`
	AgentID          string `json:"agent_id"`
	UserID           string `json:"user_id"`
	Region           string `json:"region"`
	VerificationPath string `json:"verification_path"`
}

// ApplyParams is passed to Store.ApplyOnboarding atomically.
type ApplyParams struct {
	ApplicationID   string
	ConfirmationID  string
	AgentID         string
	WalletID        string
	UserID          string
	RegionID        string
	DisplayName     string
	HardwareSummary string
	Subject         []byte
	SubjectHash     [32]byte
	CreatedAt       time.Time
	Deadline        time.Time
}

// ApproveParams is passed to Store.ApproveOnboarding atomically.
type ApproveParams struct {
	ConfirmationID string
	AgentID        string
	TokenHash      []byte
	Now            time.Time
}

// ApproveResult is the committed result of the onboarding approval
// transaction: the activated profile plus the owner's active, non-retiring
// node classes in the profile region, read INSIDE the same transaction. The
// service derives the public view from this alone — the approve path
// performs no post-commit database read, so a transient read failure can
// never surface as an error after the approval has committed (fix F5).
type ApproveResult struct {
	Profile           Profile
	ActiveNodeClasses []string
}

// UpdateProfileParams is passed to Store.UpdateProfile atomically. The acting
// wallet + agent scope the lessor.profile.updated event (events are
// wallet-scoped).
type UpdateProfileParams struct {
	UserID          string
	WalletID        string
	AgentID         string
	DisplayName     string
	HardwareSummary string
	UpdatedAt       time.Time
}

// AssignNodeParams is passed to Store.AssignNode atomically. The acting
// wallet + agent scope the lessor.node_assigned event and audit row.
type AssignNodeParams struct {
	NodeID         string
	OwnerID        string
	WalletID       string
	AgentID        string
	ExpectedRegion string
	// ClaimCodeHash is HashClaimCode of the code the caller presented.
	ClaimCodeHash []byte
	// ClassOffered is whether the catalog offers the node's class in its
	// region. The store reports the gap only after the claim code matched, so
	// that a caller without a code learns nothing about the node.
	ClassOffered bool
	Now          time.Time
}

// OwnerNode is one node owned by the acting lessor (no secrets: cert
// fingerprints and heartbeats never leave the registry).
type OwnerNode struct {
	ID            string
	OwnerID       string
	RegionID      string
	NodeClass     string
	LocationClass string
	Trust         string
	Status        string
	Retiring      bool
}

// OwnerAccount is one per-(region, currency) owner revenue account. Balance
// is an exact decimal string and may be negative (tracked owner liability,
// §6.16 — the account is a balance-sheet line, never a wallet).
type OwnerAccount struct {
	OwnerID   string
	RegionID  string
	Currency  string
	Balance   string
	UpdatedAt time.Time
}

// OwnerRevenueMonth is one region/month revenue bucket (exact decimal
// strings, accrued and reversed separately).
type OwnerRevenueMonth struct {
	RegionID string
	Currency string
	Month    string // YYYY-MM in the region timezone
	Accrued  string
	Reversed string
}

// RecipeRef is the public-profile view of a catalog recipe (same fields as
// the api.Recipe wire schema). Declared locally: the lessor package must not
// import pricing (pricing -> nodes -> db, and db implements lessor.Store).
type RecipeRef struct {
	RecipeID      string
	Model         string
	Quant         string
	Engine        string
	EngineImage   string
	EngineVersion string
	CtxIn         int
	CtxOut        int
	// MemRequiredGB is a display size, not money (SI-1 covers amounts).
	MemRequiredGB float64
}

// PriceEntry is the platform list price for one of the owner's node classes
// in the profile region (decision C: platform-set, read-time from the
// pricing catalog).
type PriceEntry struct {
	NodeClass  string
	RatePerDay money.Amount
	ValidFrom  time.Time
}

// Catalog supplies the read-time derived public-profile fields (§6.15). The
// composition root adapts *pricing.Catalog to it: internal/lessor must not
// import internal/pricing (pricing imports nodes, nodes imports db, and db
// implements lessor.Store — importing pricing here would cycle).
type Catalog interface {
	// RunnableRecipes returns the region's catalog recipes benchmarked on at
	// least one of the given node classes, sorted by recipe id.
	RunnableRecipes(regionID string, nodeClasses []string) ([]RecipeRef, error)
	// ListRate returns the platform list rate for the node class in the
	// region. Any error is a catalog gap: the caller skips the class and the
	// read never fails.
	ListRate(regionID, nodeClass string) (money.Amount, time.Time, error)
	// TOUScheduleRef returns the active schedule id for the region at `at`;
	// ok=false when the region has no schedule valid at that time.
	TOUScheduleRef(regionID string, at time.Time) (string, bool)
	// OffersClass reports whether the region has a machine offering for the
	// node class (the §9.3 community-node eligibility rule).
	OffersClass(regionID, nodeClass string) bool
}

// PublicProfile is the derived public view returned by GetPublicProfile.
// DisplayName/HardwareSummary are agent-supplied — callers MUST return them
// with untrusted: true (hard rule 7). ReputationTier is derived read-time
// (A >= 90, B >= 70, C >= 50, D >= 30, E < 30; nil when the score is nil).
type PublicProfile struct {
	LessorID        string
	UserID          string
	DisplayName     string
	HardwareSummary string
	Region          string
	Status          string
	ReputationScore *float64
	UptimePct       *float64
	ReputationTier  *string
	Recipes         []RecipeRef // empty when the owner has no active non-retiring nodes in the region
	Price           []PriceEntry
	TOUScheduleRef  string // empty when the region has no active schedule
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// ApplicationResult is returned when an onboarding application is created.
type ApplicationResult struct {
	ApplicationID   string
	ConfirmationID  string
	VerificationURI string
	ExpiresAt       time.Time
}

// Store is the persistence contract for lessor reads and transactions.
type Store interface {
	GetLessorActorContext(ctx context.Context, agentID string) (ActorContext, error)
	ApplyOnboarding(ctx context.Context, params ApplyParams) error
	// ApproveOnboarding commits the human-approved onboarding (role grant +
	// profile activation in one tx) and returns the activated profile plus
	// the owner's active node classes read inside the same tx (fix F5).
	ApproveOnboarding(ctx context.Context, params ApproveParams) (ApproveResult, error)
	GetProfile(ctx context.Context, userID string) (Profile, error)
	HasLessorRole(ctx context.Context, userID string) (bool, error)
	UpdateProfile(ctx context.Context, params UpdateProfileParams) (Profile, error)
	GetNode(ctx context.Context, nodeID string, now time.Time) (OwnerNode, error)
	// AssignNode claims the node for the owner in ONE transaction: it locks
	// the node row, re-checks every claim predicate (unowned, status
	// 'available', no active lease, no active pool deployment, region match,
	// not retiring, unexpired claim code matches), consumes the claim code,
	// runs the guarded claim UPDATE (one winner), writes the
	// lessor.node_assigned event + audit, and returns the claimed node view.
	AssignNode(ctx context.Context, params AssignNodeParams) (OwnerNode, error)
	ListOwnerNodes(ctx context.Context, ownerID string, now time.Time) ([]OwnerNode, error)
	ListOwnerAccounts(ctx context.Context, ownerID string) ([]OwnerAccount, error)
	ListOwnerRevenueByMonth(ctx context.Context, ownerID string) ([]OwnerRevenueMonth, error)
	ListOwnerActiveNodeClasses(ctx context.Context, ownerID, regionID string, now time.Time) ([]string, error)
	// DeclareCalendarWindow inserts one calendar window atomically: it locks
	// the node row, re-checks the owner/region predicates (no-oracle 404),
	// re-runs the authoritative ad-hoc overlap and minimum-lead checks (409),
	// writes the window (status 'declared'), the lessor.calendar.declared
	// event and the audit row, and returns the stored window.
	DeclareCalendarWindow(ctx context.Context, params CalendarWriteParams) (CalendarWindow, error)
	// CancelCalendarWindow cancels one window atomically: it locks the
	// window row, re-checks the owner predicate (no-oracle 404) and the
	// lead-boundary lock (409), runs the guarded declared -> cancelled
	// UPDATE (one winner), writes the lessor.calendar.cancelled event and
	// the audit row, and returns the cancelled window.
	CancelCalendarWindow(ctx context.Context, params CalendarCancelParams) (CalendarWindow, error)
	// ListCalendarWindows is the owner-only calendar read (non-cancelled
	// windows of every owned node, deterministic order).
	ListCalendarWindows(ctx context.Context, ownerID string) ([]CalendarWindow, error)
	// AdmissionContext loads the §6.15 admission state for one node
	// (existence, disabled, retiring, owner, region IANA timezone,
	// non-cancelled windows) outside any transaction. A missing node is not
	// an error: it returns AdmissionInput{NodeExists: false}.
	AdmissionContext(ctx context.Context, nodeID string, now time.Time) (AdmissionInput, error)
	// ListDueDrainWindows lists the 'declared' self_use windows whose drain
	// deadline (starts_at - drainLead) has arrived (calendar.drain tick 1).
	ListDueDrainWindows(ctx context.Context, now time.Time, drainLead time.Duration) ([]CalendarWindow, error)
	// MarkWindowDraining runs the guarded declared -> draining transition
	// (calendar.drain tick 1) with its event/audit in one transaction.
	// ok=false when a concurrent tick already moved the window.
	MarkWindowDraining(ctx context.Context, windowID string, now time.Time) (bool, error)
	// ListSelfUseStarting lists self_use windows whose starts_at has arrived
	// (calendar.drain tick 2).
	ListSelfUseStarting(ctx context.Context, now time.Time) ([]CalendarWindow, error)
	// MarkSelfUseActive runs the guarded -> active transition at starts_at
	// (calendar.drain tick 2) with its event/audit in one transaction.
	MarkSelfUseActive(ctx context.Context, windowID string, now time.Time) (bool, error)
	// ListSelfUseEnding lists self_use windows whose ends_at has arrived
	// (calendar.drain tick 3).
	ListSelfUseEnding(ctx context.Context, now time.Time) ([]CalendarWindow, error)
	// MarkSelfUseCancelled runs the guarded -> cancelled transition at
	// ends_at (calendar.drain tick 3) with its event/audit in one
	// transaction (the node returns to sale).
	MarkSelfUseCancelled(ctx context.Context, windowID string, now time.Time) (bool, error)
	// ReportDrainComplete runs the guarded declared/draining -> drained
	// transition for the node's active drain window (control channel
	// drain_complete) with its event/audit in one transaction. ok=false when
	// the window already moved past 'drained' (idempotent ack).
	ReportDrainComplete(ctx context.Context, nodeID string, now time.Time) (bool, error)
	// ListLessorProfileOwners lists every lessor profile (deterministic
	// order) — the lessor.reputation worker's tick scan (B3-06).
	ListLessorProfileOwners(ctx context.Context) ([]string, error)
	// RecomputeLessorReputation recomputes ONE owner's reputation FROM
	// SCRATCH over the trailing 30-day window on the tick clock (B3-06):
	// raw = Σ delta of the in-window events, reputation_score =
	// clamp(raw, 0..100), uptime_pct per the DECISIONS B3-06 formula (NULL
	// when no declared sellable seconds). The write is guarded: a no-change
	// rerun commits without touching the row (Updated=false).
	RecomputeLessorReputation(ctx context.Context, ownerID string, now time.Time) (ReputationState, error)
	// RecordDispute records one admin dispute: a deduped 'violation' (−10)
	// reputation event + the audit row in one transaction (the B3-09 owner
	// console route calls it; agent credentials never reach it — hard rule
	// 3). ok=false when the ref was already recorded (idempotent rerun).
	RecordDispute(ctx context.Context, params DisputeParams) (bool, error)
	// RequestRetirement starts the 30-day retirement notice atomically: it
	// locks the node row, re-checks the owner/region predicates (no-oracle
	// 404 — unknown node, cross-owner, platform node, region mismatch and
	// already-retired are all the same error), refuses when a
	// notice/retiring row already exists (409), inserts the 'notice' row
	// with the server-computed effective_at, writes the node.retiring event
	// + audit row, and returns the stored row with the node attributes.
	RequestRetirement(ctx context.Context, params RetireParams) (Retirement, error)
	// ListDueRetirements lists retirement rows whose effective_at has
	// arrived (status notice/retiring, effective_at <= now, deterministic
	// order) — the node.retire worker tick scan (IMPLEMENTATION §6.17).
	ListDueRetirements(ctx context.Context, now time.Time) ([]Retirement, error)
	// --- B3-09: owner console reads/writes and audited admin actions.
	// Console reads are owner-scoped (userID first — hard rule 10); admin
	// writes carry the ACTING ADMIN in their params (the audit rows'
	// principal is the actor, never the affected owner — DECISIONS B3-01
	// ruling 8: admin audit is separate from usage logs).
	//
	// HasAdminRole reports whether the user holds the 'admin' role row
	// (0024 user_roles; the admin console gate).
	HasAdminRole(ctx context.Context, userID string) (bool, error)
	// GetOwnerWalletByRegion returns the owner's wallet id in the region
	// (one wallet per (user, region); the region determines the currency).
	// Console (human session) writes scope their event to this wallet —
	// events are wallet-scoped and wallet_id is NOT NULL. A missing wallet
	// is the no-oracle ErrOwnerWalletNotFound.
	GetOwnerWalletByRegion(ctx context.Context, ownerID, regionID string) (string, error)
	// GetRegionCurrency returns the region's settlement currency
	// (regions.currency — hard rule 10: one region, one currency). Payout
	// requests bind their currency to it (B3-09 fix round 1); an
	// unresolvable region is the fail-closed ErrPayoutRegionMismatch.
	GetRegionCurrency(ctx context.Context, regionID string) (string, error)
	// DenyOnboarding denies one pending lessor_onboarding confirmation in
	// ONE transaction: it locks the confirmation, re-verifies the
	// server-built subject (kind + agent + user, constant-time hash),
	// marks it 'denied' (guarded, one winner), moves the pending profile
	// to 'rejected' (guarded, one winner), and writes the
	// lessor.onboarding_denied event + the admin audit row. Unknown,
	// wrong-kind and tampered confirmations are the no-oracle
	// ErrOnboardingNotFound; a non-pending confirmation is
	// ErrOnboardingNotPending.
	DenyOnboarding(ctx context.Context, params DenyParams) error
	// SuspendLessor suspends one ACTIVE lessor in ONE transaction (guarded
	// active -> suspended, one winner): the lessor.suspended event (scoped
	// to the lessor's region wallet when it exists) + the admin audit row.
	// A missing profile is the no-oracle ErrProfileNotFound; a non-active
	// profile is ErrLessorNotSuspendable.
	SuspendLessor(ctx context.Context, params SuspendLessorParams) error
	// ShortenRetirement emergency-shortens one node retirement (admin
	// action, IMPLEMENTATION §6.17): under the node_retirements row lock it
	// requires a notice/retiring row with effective_at > now, and the
	// guarded UPDATE additionally pins new < old and new >= now (one
	// winner). It returns the shortened row and commits the
	// node.retirement_shortened event + the admin audit row in the same
	// transaction. No shortenable row (unknown node, retired, already in
	// effect) or an invalid new time is ErrRetirementNotShortenable.
	ShortenRetirement(ctx context.Context, params ShortenRetirementParams) (Retirement, error)
	// ListPendingOnboardings lists every pending lessor_onboarding
	// confirmation (deterministic order) — the admin console read. The
	// agent display name is agent-supplied (the console renders it
	// escaped + labelled — hard rule 8).
	ListPendingOnboardings(ctx context.Context) ([]PendingOnboarding, error)
	// ListAdminLessorProfiles lists every lessor profile (deterministic
	// order) — the admin console read.
	ListAdminLessorProfiles(ctx context.Context) ([]AdminLessor, error)
	// ListAdminRetirements lists every node_retirements row joined with
	// its node (deterministic order) — the admin console read.
	ListAdminRetirements(ctx context.Context) ([]AdminRetirement, error)
	// RetireNode runs the effective-time fan-out for ONE due node in ONE
	// idempotent transaction: it claims the row notice -> retiring (one
	// winner; a row already 'retiring' is a crashed attempt and re-enters),
	// offers same-region migration for the node's active leases (once per
	// lease/node/effective_at — lease.migration_offered with ledger, event
	// and audit), disables the node, disables its pool deployment,
	// cascade-revokes its leases' endpoint keys and the deployment's live
	// token sessions, closes the row retiring -> retired and writes the
	// node.retired event + audit rows. ok=false when the node is already
	// retired or the row vanished (idempotent rerun).
	RetireNode(ctx context.Context, nodeID string, now time.Time) (RetiredNodeResult, bool, error)
}

// Config configures a Service.
type Config struct {
	Now func() time.Time
	// AppBaseURL is the public app base used to build /confirm verification
	// URIs.
	AppBaseURL string
	// Catalog supplies the read-time derived public-profile fields
	// (recipes/price/TOU ref). Required.
	Catalog Catalog
	// OnboardingTTL bounds a pending application. Defaults to
	// DefaultOnboardingTTL.
	OnboardingTTL time.Duration
	// DrainLead is the self-use drain lead: a declared self_use window
	// starts draining at starts_at - DrainLead (DECISIONS B3-01: 15 min,
	// configurable server-side via CALENDAR_DRAIN_LEAD). Defaults to
	// DefaultDrainLead.
	DrainLead time.Duration
	// RetirementNotice is the retirement notice period: effective_at =
	// now + RetirementNotice (DESIGN §9.3: 30 days default, configurable
	// server-side via NODE_RETIREMENT_NOTICE_DAYS — the owner never sets
	// the effective time). Defaults to DefaultRetirementNotice.
	RetirementNotice time.Duration
	// PayoutRail records payout requests (B3-08: the Stub — a recorded
	// 'pending' request + event + audit, no money movement). Nil leaves
	// Service.RequestPayout failing closed with ErrPayoutUnavailable.
	PayoutRail PayoutRail
}

// Service implements lessor onboarding, profiles, node ownership and the
// sale calendar (B3-04).
type Service struct {
	store            Store
	catalog          Catalog
	now              func() time.Time
	appBase          string
	ttl              time.Duration
	drainLead        time.Duration
	retirementNotice time.Duration
	payout           PayoutRail
}

// NewService builds a lessor service.
func NewService(store Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("lessor: store is required")
	}
	if cfg.Catalog == nil {
		return nil, errors.New("lessor: pricing catalog is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ttl := cfg.OnboardingTTL
	if ttl <= 0 {
		ttl = DefaultOnboardingTTL
	}
	drainLead := cfg.DrainLead
	if drainLead <= 0 {
		drainLead = DefaultDrainLead
	}
	retirementNotice := cfg.RetirementNotice
	if retirementNotice <= 0 {
		retirementNotice = DefaultRetirementNotice
	}
	return &Service{
		store:            store,
		catalog:          cfg.Catalog,
		now:              cfg.Now,
		appBase:          strings.TrimRight(cfg.AppBaseURL, "/"),
		ttl:              ttl,
		drainLead:        drainLead,
		retirementNotice: retirementNotice,
		payout:           cfg.PayoutRail,
	}, nil
}

// RegionCurrency returns the region's settlement currency (regions.currency,
// hard rule 10). It is platform catalog data — public — but the payout
// binding (RequestPayout / ConsoleRequestPayout) is the authoritative use:
// a payout's currency is the region's currency, never client-chosen. A
// blank or unresolvable region fails closed with ErrPayoutRegionMismatch.
func (s *Service) RegionCurrency(ctx context.Context, regionID string) (string, error) {
	if strings.TrimSpace(regionID) == "" {
		return "", ErrPayoutRegionMismatch
	}
	return s.store.GetRegionCurrency(ctx, regionID)
}

// RequestPayout validates one owner payout request and hands it to the
// configured PayoutRail. B3-08 ships the Stub only: a recorded 'pending'
// request + payout.requested event + audit row, NO money movement
// (§6.16). Without a configured rail it fails closed — a payout request
// is a write and must never silently no-op.
func (s *Service) RequestPayout(ctx context.Context, in PayoutRequest) (PayoutRecord, error) {
	if s.payout == nil {
		return PayoutRecord{}, ErrPayoutUnavailable
	}
	if strings.TrimSpace(in.OwnerID) == "" || strings.TrimSpace(in.RegionID) == "" {
		return PayoutRecord{}, fmt.Errorf("%w: owner_id and region_id are required", ErrPayoutInvalid)
	}
	// An agent-initiated request scopes its event to the agent's wallet;
	// a human-only session (the B3-09 owner console) carries no agent and
	// scopes the event platform-side (empty wallet id).
	if in.AgentID != "" && strings.TrimSpace(in.WalletID) == "" {
		return PayoutRecord{}, fmt.Errorf("%w: wallet_id is required for agent-initiated requests", ErrPayoutInvalid)
	}
	if strings.TrimSpace(in.IdempotencyKey) == "" {
		return PayoutRecord{}, fmt.Errorf("%w: idempotency_key is required", ErrPayoutInvalid)
	}
	if !in.Amount.Valid() || in.Amount.IsNegative() {
		return PayoutRecord{}, fmt.Errorf("%w: amount must be a valid non-negative amount", ErrPayoutInvalid)
	}
	if err := in.Amount.CheckCurrency(money.Currency(in.Currency)); err != nil {
		return PayoutRecord{}, fmt.Errorf("%w: %v", ErrPayoutInvalid, err)
	}
	// The payout is denominated in the region's currency (hard rule 10,
	// B3-09 fix round 1): the region lookup is authoritative, and a
	// disagreement — or an unresolvable region — fails closed (no rail
	// call, no row). This binds EVERY PayoutRail caller, not just the
	// owner console (the amount is never converted).
	regionCurrency, err := s.store.GetRegionCurrency(ctx, in.RegionID)
	if err != nil || regionCurrency == "" || regionCurrency != in.Currency {
		return PayoutRecord{}, ErrPayoutRegionMismatch
	}
	if in.Now.IsZero() {
		in.Now = s.now()
	}
	return s.payout.RequestPayout(ctx, in)
}

// BuildOnboardingSubject builds the server-built confirmation subject and
// its JCS SHA-256 hash. Only server-computed fields are included — the
// agent-supplied display name and hardware summary are deliberately absent
// (hard rule 8: the approval page renders only server-built data).
func BuildOnboardingSubject(applicationID, agentID, userID, regionID string) ([]byte, [32]byte, error) {
	subject := OnboardingSubject{
		Action:           "lessor_onboarding",
		ApplicationID:    applicationID,
		AgentID:          agentID,
		UserID:           userID,
		Region:           regionID,
		VerificationPath: "/confirm/" + applicationID,
	}
	raw, err := json.Marshal(subject)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("%w: subject marshal: %v", ErrInvalidProfile, err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("%w: subject canonicalize: %v", ErrInvalidProfile, err)
	}
	return canonical, sha256.Sum256(canonical), nil
}

// ValidateProfileFields trims and bounds the agent-supplied public profile
// fields. displayName is required; hardwareSummary may be empty (clears the
// field). Both are stored untrusted and never rendered on approval pages.
func ValidateProfileFields(displayName, hardwareSummary string) (string, string, error) {
	name := strings.TrimSpace(displayName)
	if name == "" {
		return "", "", fmt.Errorf("%w: display_name is required", ErrInvalidProfile)
	}
	if len(name) > MaxDisplayNameLength {
		return "", "", fmt.Errorf("%w: display_name exceeds %d characters", ErrInvalidProfile, MaxDisplayNameLength)
	}
	summary := strings.TrimSpace(hardwareSummary)
	if len(summary) > MaxHardwareSummaryLen {
		return "", "", fmt.Errorf("%w: hardware_summary exceeds %d characters", ErrInvalidProfile, MaxHardwareSummaryLen)
	}
	return name, summary, nil
}

// actor resolves and validates the acting agent's owner context.
func (s *Service) actor(ctx context.Context, agentID string) (ActorContext, error) {
	if strings.TrimSpace(agentID) == "" {
		return ActorContext{}, ErrAgentNotFound
	}
	actor, err := s.store.GetLessorActorContext(ctx, agentID)
	if err != nil {
		return ActorContext{}, err
	}
	if actor.AgentID != agentID {
		return ActorContext{}, ErrAgentNotFound
	}
	if actor.AgentStatus != "active" {
		return ActorContext{}, ErrAgentNotActive
	}
	return actor, nil
}

// Apply starts human-approved lessor onboarding for the acting agent's
// wallet owner: a pending lessor profile + a lessor_onboarding confirmation
// in one transaction. The lessor role is NOT granted here — only a
// human_token bound to the confirmation can activate it (hard rule 3).
func (s *Service) Apply(ctx context.Context, agentID, displayName, hardwareSummary string) (ApplicationResult, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return ApplicationResult{}, err
	}
	name, summary, err := ValidateProfileFields(displayName, hardwareSummary)
	if err != nil {
		return ApplicationResult{}, err
	}
	// Fast path: an existing profile means an application is already in
	// flight (or the user was already onboarded) — EXCEPT a REJECTED
	// profile (the B3-09 admin deny closed the application): the owner may
	// re-apply, and the Apply tx re-opens it (guarded rejected -> pending).
	// The Apply tx re-checks everything under its locks and fails closed.
	if p, err := s.store.GetProfile(ctx, actor.UserID); err == nil {
		if p.Status != ProfileRejected {
			return ApplicationResult{}, ErrAlreadyLessor
		}
	} else if !errors.Is(err, ErrProfileNotFound) {
		return ApplicationResult{}, err
	}
	applicationID, err := s.newID("lo")
	if err != nil {
		return ApplicationResult{}, err
	}
	subject, subjectHash, err := BuildOnboardingSubject(applicationID, actor.AgentID, actor.UserID, actor.RegionID)
	if err != nil {
		return ApplicationResult{}, err
	}
	now := s.now().UTC()
	deadline := now.Add(s.ttl)
	if err := s.store.ApplyOnboarding(ctx, ApplyParams{
		ApplicationID:   applicationID,
		ConfirmationID:  applicationID,
		AgentID:         actor.AgentID,
		WalletID:        actor.WalletID,
		UserID:          actor.UserID,
		RegionID:        actor.RegionID,
		DisplayName:     name,
		HardwareSummary: summary,
		Subject:         subject,
		SubjectHash:     subjectHash,
		CreatedAt:       now,
		Deadline:        deadline,
	}); err != nil {
		return ApplicationResult{}, err
	}
	uri := ""
	if s.appBase != "" {
		uri = s.appBase + "/confirm/" + applicationID
	}
	return ApplicationResult{
		ApplicationID:   applicationID,
		ConfirmationID:  applicationID,
		VerificationURI: uri,
		ExpiresAt:       deadline,
	}, nil
}

// ApproveOnboarding activates a pending onboarding application. Agent
// credentials alone can NEVER approve (hard rule 3): a single-use
// human_token bound to this exact confirmation (minted on the /confirm page
// by the wallet owner's passkey ceremony) is mandatory. The role grant and
// the pending -> active profile transition happen in one transaction. The
// returned PublicProfile is derived from the committed transaction result
// (fix F5): no post-commit read is performed, so a transient read failure
// can never turn an approved onboarding into an error.
func (s *Service) ApproveOnboarding(ctx context.Context, applicationID, agentID, humanToken string) (PublicProfile, error) {
	if strings.TrimSpace(applicationID) == "" || strings.TrimSpace(agentID) == "" {
		return PublicProfile{}, ErrOnboardingNotFound
	}
	if strings.TrimSpace(humanToken) == "" {
		return PublicProfile{}, ErrHumanApprovalRequired
	}
	tokenHash := sha256.Sum256([]byte(humanToken))
	res, err := s.store.ApproveOnboarding(ctx, ApproveParams{
		ConfirmationID: applicationID,
		AgentID:        agentID,
		TokenHash:      tokenHash[:],
		Now:            s.now().UTC(),
	})
	if err != nil {
		return PublicProfile{}, err
	}
	return s.toPublicProfileWithClasses(res.Profile, res.ActiveNodeClasses), nil
}

// newID builds a timestamp-prefixed base32 id, e.g. lo_....
func (s *Service) newID(prefix string) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(s.now().UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("lessor: generate id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}

// ReputationTier derives the read-time tier from a 0..100 score
// (A >= 90, B >= 70, C >= 50, D >= 30, E < 30). nil when the score is nil.
func ReputationTier(score *float64) *string {
	if score == nil {
		return nil
	}
	tier := "E"
	switch {
	case *score >= 90:
		tier = "A"
	case *score >= 70:
		tier = "B"
	case *score >= 50:
		tier = "C"
	case *score >= 30:
		tier = "D"
	}
	return &tier
}
