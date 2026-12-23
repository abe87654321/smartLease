// Package market implements the read-only provider performance billboard
// API (B5-09, docs/PERFORMANCE-BILLBOARD-BUILD.md): per-model boards, the
// model graph, evidence checks and the board change trail. Reads are scoped
// to the caller wallet's region; ids that must never appear on the billboard
// (deployment ids, node ids, owner ids, prober names) never leave this
// package's view types.
package market

import (
	"context"
	"errors"
	"time"

	"github.com/ql/compute-lease/internal/perf"
)

var (
	// ErrUnknownModel is returned when the model is not in the catalog.
	ErrUnknownModel = errors.New("market: unknown model")
	// ErrNotFound is returned for unknown variants, offers outside the
	// caller's region and other no-oracle misses.
	ErrNotFound = errors.New("market: not found")
	// ErrInvalidInput is returned for malformed request type, sort, paging
	// or limit values.
	ErrInvalidInput = errors.New("market: invalid input")
)

const (
	// StaleAfter is the age after which a board snapshot is treated as stale
	// (docs/PERFORMANCE-BILLBOARD-BUILD.md §5/§B5-07: older than 10 minutes).
	StaleAfter = 10 * time.Minute

	defaultLimit = 50
	maxLimit     = 100

	SortAnswerTime   = "answer_time"
	SortFirstWord    = "first_word"
	SortWritingSpeed = "writing_speed"
	SortSlowCase     = "slow_case"
	SortPrice        = "price"
)

// Provider is a display label with its trust marker.
type Provider struct {
	Text      string
	Untrusted bool
}

// Price is the board-level request price (exact decimal strings).
type Price struct {
	Amount   string
	Currency string
}

// SwitchView says whether the row can be switched to under a caller's own
// contract (same variant) without creating a new contract.
type SwitchView struct {
	SameContract bool
}

// Reason is one server-rendered row reason.
type Reason struct {
	Code      string
	Text      string
	Untrusted bool
}

// BoardRow is one offer row on a board.
type BoardRow struct {
	OfferID          string
	Provider         Provider
	Platform         bool
	NodeClass        string
	NodeCount        int
	NodesUp          int
	Rank             *int
	Tied             bool
	Recommended      bool
	Current          bool
	State            string
	Status           string
	StatusSince      time.Time
	TypicalMS        *int64
	SlowCaseMS       *int64
	FirstWordMS      *int64
	WritingSpeedTokS string
	SuccessPct       string
	Checks           int
	Failures         int
	Rounds           int
	Price            Price
	Switch           SwitchView
	Reasons          []Reason
	LastCheckAt      time.Time
}

// BoardVariant is one variant (recipe) column of a board response.
type BoardVariant struct {
	RecipeID        string
	Quant           string
	ComputedAt      *time.Time
	Stale           bool
	SnapshotID      int64
	SettingsVersion string
	Rows            []BoardRow
}

// BoardResult is the GET /v1/market/models/{model}/board response.
type BoardResult struct {
	Model       string
	Region      string
	RequestType string
	Sort        string
	Variants    []BoardVariant
}

// BoardQuery is the board read input.
type BoardQuery struct {
	WalletID    string
	Model       string
	RequestType string
	Sort        string
	RecipeID    string
}

// OfferLinks are the API-relative links for one graph offer.
type OfferLinks struct {
	Board    string
	Evidence string
}

// VariantLinks are the API-relative links for one graph variant.
type VariantLinks struct {
	Board   string
	Changes string
}

// GraphOffer is one offer in the model graph.
type GraphOffer struct {
	OfferID   string
	Provider  Provider
	Platform  bool
	NodeClass string
	NodeCount int
	NodesUp   int
	Links     OfferLinks
}

// GraphVariant is one variant in the model graph.
type GraphVariant struct {
	RecipeID string
	Quant    string
	Offers   []GraphOffer
	Links    VariantLinks
}

// GraphResult is the GET /v1/market/models/{model}/graph response.
type GraphResult struct {
	Model    string
	Region   string
	Variants []GraphVariant
}

// GraphQuery is the graph read input.
type GraphQuery struct {
	WalletID string
	Model    string
}

// OutcomeDefinition documents one probe outcome (section 5.3).
type OutcomeDefinition struct {
	Code        string
	Counted     bool
	Failure     bool
	Description string
}

// Definitions documents the standard request, metrics and outcomes behind a
// board row.
type Definitions struct {
	RequestType     string
	TokensIn        int
	TokensOut       int
	IntervalSeconds int64
	WindowSeconds   int64
	Rounds          int
	TimeoutSeconds  int64
	Metrics         map[string]string
	Outcomes        []OutcomeDefinition
}

// EvidenceCheck is one sanitized probe check behind a row.
type EvidenceCheck struct {
	Time         time.Time
	Node         string
	Outcome      string
	FirstTokenMS *int64
	TotalMS      *int64
}

// EvidenceResult is the GET /v1/market/offers/{offer_id}/evidence response.
type EvidenceResult struct {
	OfferID     string
	Model       string
	Region      string
	RecipeID    string
	RequestType string
	Provider    Provider
	Platform    bool
	NodeClass   string
	NodeCount   int
	NodesUp     int
	Row         *BoardRow
	Definitions Definitions
	Settings    perf.SettingsView
	ComputedAt  *time.Time
	SnapshotID  int64
	Stale       bool
	Checks      []EvidenceCheck
	NextAfter   int64
	HasMore     bool
}

// EvidenceQuery is the evidence read input.
type EvidenceQuery struct {
	WalletID    string
	OfferID     string
	RequestType string
	After       int64
	Limit       int
}

// ChangeReason is the server-built reason of one board change row.
type ChangeReason struct {
	Code      string
	Text      string
	Params    map[string]string
	Untrusted bool
}

// BoardChange is one board_changes row in the read API.
type BoardChange struct {
	ID             int64
	At             time.Time
	RecipeID       string
	Kind           string
	OfferID        *string
	FromValue      *string
	ToValue        *string
	Reason         ChangeReason
	SnapshotBefore *int64
	SnapshotAfter  int64
}

// ChangesResult is the GET /v1/market/models/{model}/changes response.
type ChangesResult struct {
	Model       string
	Region      string
	RequestType string
	Changes     []BoardChange
	NextBefore  int64
	HasMore     bool
}

// ChangesQuery is the changes read input.
type ChangesQuery struct {
	WalletID    string
	Model       string
	RequestType string
	Before      int64
	Limit       int
}

// Snapshot is one stored board snapshot decoded for view building.
type Snapshot struct {
	ID              int64
	RecipeID        string
	ComputedAt      time.Time
	SettingsVersion string
	Board           perf.Board
}

// SnapshotQuery selects latest snapshots per recipe for one board family.
type SnapshotQuery struct {
	RegionID    string
	Model       string
	RequestType string
	RecipeID    string
}

// WalletContract is one signed token contract of the caller for the model,
// reduced to the fields needed for current/recommended/switch.
type WalletContract struct {
	RecipeID            string
	PreferenceOfferID   string
	PreferenceUpdatedAt *time.Time
	SessionOfferID      string
	SessionCreatedAt    *time.Time
}

// WalletContractsQuery selects the caller's own contracts for one model.
type WalletContractsQuery struct {
	WalletID string
	RegionID string
	Model    string
}

// Sample is one sanitized probe sample row (prober identity is never read).
type Sample struct {
	ID           int64
	RoundAt      time.Time
	StartedAt    time.Time
	DeploymentID string
	Outcome      string
	FirstTokenMS *int64
	TotalMS      *int64
}

// OfferSamplesQuery selects checks behind one offer inside a board window.
type OfferSamplesQuery struct {
	OfferID     string
	RegionID    string
	RecipeID    string
	RequestType string
	Since       time.Time
	Until       time.Time
	AfterID     int64
	FetchLimit  int
}

// ChangeRow is one raw board_changes row from the store.
type ChangeRow struct {
	ID             int64
	At             time.Time
	RecipeID       string
	Kind           string
	OfferID        *string
	FromValue      *string
	ToValue        *string
	ReasonCode     string
	ReasonText     string
	ReasonParams   map[string]string
	SnapshotBefore *int64
	SnapshotAfter  int64
}

// BoardChangesQuery selects newest-first board trail rows.
type BoardChangesQuery struct {
	RegionID    string
	Model       string
	RequestType string
	BeforeID    int64
	FetchLimit  int
}

// OfferProviderRow is one known offer/provider label of a variant. The owner
// id is deliberately not carried out of the store.
type OfferProviderRow struct {
	OfferID     string
	RecipeID    string
	DisplayName string
	Platform    bool
}

// OfferProvidersQuery selects all known offers of one model in a region.
type OfferProvidersQuery struct {
	RegionID string
	Model    string
}

// OfferMetaRow is the minimal offer metadata from the evidence fallback.
type OfferMetaRow struct {
	OfferID      string
	RecipeID     string
	Model        string
	ProviderName string
	Platform     bool
}

// Store is the read seam over PostgreSQL (satisfied by PostgresStore).
type Store interface {
	WalletRegion(ctx context.Context, walletID string) (string, error)
	LatestSnapshots(ctx context.Context, q SnapshotQuery) ([]Snapshot, error)
	ActiveDeployments(ctx context.Context, now time.Time) ([]perf.OfferDeployment, error)
	WalletContracts(ctx context.Context, q WalletContractsQuery) ([]WalletContract, error)
	OfferSamples(ctx context.Context, q OfferSamplesQuery) ([]Sample, error)
	BoardChanges(ctx context.Context, q BoardChangesQuery) ([]ChangeRow, error)
	OfferProviders(ctx context.Context, q OfferProvidersQuery) ([]OfferProviderRow, error)
	ResolveOfferFromSamples(ctx context.Context, regionID, offerID string) (*OfferMetaRow, error)
}
