// Package benchmarks implements the C-6 user-run benchmarks (B4-04,
// DESIGN.md §0.4, IMPLEMENTATION.md §6.20): a signed + idempotent
// submission of a measured result for an EXISTING catalog node class +
// recipe + measurement method, validated against the platform's own
// catalog, processed through the BenchmarkRunner interface (the B4 stub
// records WITHOUT executing anything) and written as an immutable
// benchmark record.
//
// Immutability: the benchmark RECORD is append-only — there is no UPDATE or
// DELETE query for the benchmarks table anywhere in the repository (SI-42
// static pin); a correction is a NEW record with a newer measured_at (the
// router reads the freshest admitted record, §6.18). The SUBMISSION row is
// mutable by design: its status walks submitted -> validated -> recorded |
// rejected through one-way guarded updates (one winner; a crashed attempt
// never re-opens a terminal row).
//
// The package imports only the standard library, shopspring/decimal and
// internal/money-free pure types — no database, no catalog (the catalog is
// a Store-free interface seam the composition root adapts from
// internal/pricing, which must not be imported here: pricing -> nodes ->
// db would cycle through this package's db.Store implementation).
package benchmarks

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/shopspring/decimal"
)

var (
	// ErrInvalidInput is returned for a malformed submission (missing
	// fields, non-positive exact-decimal figures, out-of-bounds context).
	ErrInvalidInput = errors.New("benchmarks: invalid input")
	// ErrNodeNotFound is the no-oracle 404 sentinel: an unknown node, a
	// node in another region than the acting principal's wallet, and a
	// node the acting principal does not own are ALL indistinguishable
	// (no oracle about node existence, region or ownership — §6.20).
	ErrNodeNotFound = errors.New("benchmarks: node not found")
	// ErrWalletNotFound is returned when the acting principal's wallet row
	// is missing (a corrupted principal — 404 no oracle at the handler).
	ErrWalletNotFound = errors.New("benchmarks: wallet not found")
	// ErrSubmissionNotPending is returned when a guarded status transition
	// matches zero rows (the submission already moved on).
	ErrSubmissionNotPending = errors.New("benchmarks: submission is not pending")
)

// RejectReason is a server-built allow-listed reason for a rejected
// submission. The benchmark_submissions.reject_reason column holds one of
// these and NEVER free text (hard rule 7; SI-42 pins the allow-list — a
// reason outside it is normalised to RejectRunnerFailed).
type RejectReason string

const (
	// RejectRunnerFailed: the BenchmarkRunner could not validate the
	// submission (any runner error lands here unless it carries a
	// specific allow-listed reason).
	RejectRunnerFailed RejectReason = "RUNNER_FAILED"
	// RejectInvalidMeasurement: the submitted measurement figures are not
	// positive exact decimals (the runner re-validates before recording;
	// the platform does NOT trust a client-asserted measurement).
	RejectInvalidMeasurement RejectReason = "INVALID_MEASUREMENT"
)

var rejectReasonAllowlist = map[RejectReason]struct{}{
	RejectRunnerFailed:       {},
	RejectInvalidMeasurement: {},
}

// ValidRejectReason reports whether reason is allow-listed.
func ValidRejectReason(reason RejectReason) bool {
	_, ok := rejectReasonAllowlist[reason]
	return ok
}

// NormaliseRejectReason maps any reason onto the allow-list (free text can
// never reach the database column).
func NormaliseRejectReason(reason RejectReason) RejectReason {
	if ValidRejectReason(reason) {
		return reason
	}
	return RejectRunnerFailed
}

// NodeRef is the target node row for the consent gate (owner-submission =
// the node is the acting owner's; platform node = ownerID empty).
type NodeRef struct {
	ID        string
	RegionID  string
	OwnerID   string // "" = platform node
	NodeClass string
	Status    string
}

// Record is the immutable benchmark record (the 0028 extension of the 0020
// benchmarks table). DecodeTokS/TtftMs are exact decimals (hard rule 1).
type Record struct {
	ID            string
	NodeClass     string
	RecipeID      string
	EngineImage   string
	EngineVersion string
	Method        string
	CtxIn         int
	DecodeTokS    decimal.Decimal
	TtftMs        decimal.Decimal
	MeasuredAt    time.Time
	NodeID        string // "" = platform seed (no node row)
	Source        string // "platform" | "owner"
}

// SourcePlatform and SourceOwner are the benchmarks.source vocabulary
// (0028 CHECK). SourcePlatform marks platform seed / operator-measured
// records (trusted ranking inputs); SourceOwner marks user/agent-submitted
// records (submitter-asserted, unverified — excluded from routing since
// B5-02, and the only source the agent C-6 route ever writes).
const (
	SourcePlatform = "platform"
	SourceOwner    = "owner"
)

// Submission is one benchmark_submissions row.
type Submission struct {
	ID           string
	OwnerID      string // "" = platform-run
	NodeID       string
	NodeClass    string
	RecipeID     string
	Method       string
	CtxIn        int
	DecodeTokS   decimal.Decimal
	TtftMs       decimal.Decimal
	Status       string // submitted | validated | recorded | rejected
	RejectReason string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Submission statuses (0028 CHECK vocabulary).
const (
	StatusSubmitted = "submitted"
	StatusValidated = "validated"
	StatusRecorded  = "recorded"
	StatusRejected  = "rejected"
)

// Catalog is the read-only platform catalog the service validates against
// (the composition root adapts *pricing.Catalog). The platform does NOT
// trust a client-asserted measurement: every field of the RECORD is
// server-derived from this catalog (engine image/version pinned per C-4)
// plus the runner-validated figures.
type Catalog interface {
	// Recipe returns the catalog recipe (ErrInvalidInput-wrapped miss).
	Recipe(RecipeID string) (Recipe, error)
	// NodeClassKnown reports whether the node class is a known catalog
	// machine class (the catalog-valid node_class precondition).
	NodeClassKnown(nodeClass string) bool
	// CatalogMethods returns the measurement methods the platform's own
	// benchmarks use (the catalog-valid method allow-list — the platform
	// only recognises methodologies it measures with itself).
	CatalogMethods() map[string]struct{}
}

// Recipe is the catalog recipe view the service needs (the engine image +
// version are PINNED on the record — a benchmark is always "on exactly
// this engine", C-4).
type Recipe struct {
	RecipeID      string
	Model         string
	Quant         string
	Engine        string
	EngineImage   string
	EngineVersion string
	CtxIn         int // the recipe's rated (max) input context
	MemRequiredGB decimal.Decimal
}

// SubmitParams is one validated submission for the store (the service has
// already resolved the node consent/region gate and the catalog
// preconditions — the store only writes).
type SubmitParams struct {
	SubmissionID string
	AgentID      string // acting agent (audit principal; "" only for platform ops)
	WalletID     string // acting wallet (event scope)
	OwnerID      string // "" = platform-run
	NodeID       string
	NodeClass    string
	RecipeID     string
	Method       string
	CtxIn        int
	DecodeTokS   decimal.Decimal
	TtftMs       decimal.Decimal
	Source       string // platform | owner (server-derived, §6.20)
	// RecipeCatalog is the catalog-valid recipe row: the submission's
	// recipe_id is a foreign key to the platform recipes registry, which
	// the store keeps in sync from the catalog (upsert, DO NOTHING).
	RecipeCatalog Recipe
	Now           time.Time
}

// RecordParams is the immutable record write (the store's single
// record transaction: insert + guarded transition + event + audit).
type RecordParams struct {
	SubmissionID string
	AgentID      string
	OwnerID      string // "" = platform-run (audit principal)
	WalletID     string
	Record       Record
	Now          time.Time
}

// Result is the outcome of one submission (the API response shape): the
// submission plus the recorded record (nil when rejected).
type Result struct {
	Submission Submission
	Record     *Record
	Rejected   bool
}

// Store is the persistence contract (implemented by internal/db).
//
// Method names avoid collision with the existing *db.Store surface (which
// already has a lessor.GetNode) — the adapter methods are the same names.
type Store interface {
	// GetBenchmarkNode returns the node row for the consent gate
	// (ErrNodeNotFound when absent).
	GetBenchmarkNode(ctx context.Context, nodeID string) (NodeRef, error)
	// GetWalletRegion returns the acting wallet's region (hard rule 10
	// scope; ErrWalletNotFound when absent).
	GetWalletRegion(ctx context.Context, walletID string) (string, error)
	// GetWalletOwner returns the acting wallet's owner (the users row —
	// the consent identity; ErrWalletNotFound when absent).
	GetWalletOwner(ctx context.Context, walletID string) (string, error)
	// SubmitBenchmark writes the submission row (status 'submitted') + the
	// benchmark.submitted event + the audit row in ONE transaction.
	SubmitBenchmark(ctx context.Context, p SubmitParams) (Submission, error)
	// MarkValidated is the guarded one-way submitted -> validated
	// transition (ErrSubmissionNotPending when the row already moved on).
	MarkValidated(ctx context.Context, submissionID string, at time.Time) error
	// RecordBenchmark writes the immutable benchmark record, the guarded
	// -> recorded transition and the benchmark.recorded event in ONE
	// transaction.
	RecordBenchmark(ctx context.Context, p RecordParams) (Record, error)
	// MarkRejected is the guarded -> rejected transition with an
	// allow-listed reason (the service validates the reason; the store
	// normalises as a second line of defence).
	MarkRejected(ctx context.Context, submissionID string, reason RejectReason, at time.Time) error
	// ListBenchmarkRecords returns every recorded benchmark (owner-submitted
	// and platform-run records) in deterministic order (the platform seed
	// rows live in the in-memory catalog — the composition root merges).
	ListBenchmarkRecords(ctx context.Context) ([]Record, error)
}

// NewService builds a benchmarks service. The runner is the BenchmarkRunner
// implementation for the deployment (the B4 stub); now is the service clock
// (measured_at / event / audit timestamps).
func NewService(store Store, runner BenchmarkRunner, now func() time.Time) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if runner == nil {
		return nil, fmt.Errorf("%w: runner is required", ErrInvalidInput)
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, runner: runner, now: now}, nil
}

// Service is a configured C-6 benchmark service.
type Service struct {
	store  Store
	runner BenchmarkRunner
	now    func() time.Time
}

// SubmitInput is the handler's validated request.
type SubmitInput struct {
	AgentID   string
	WalletID  string
	NodeID    string
	NodeClass string
	RecipeID  string
	Method    string
	CtxIn     int
	// DecodeTokS/TtftMs are the submitted measurement figures, EXACT
	// decimal strings (the client asserts them; the runner re-validates
	// before recording — the platform does not trust them for the record
	// beyond that gate).
	DecodeTokS string
	TtftMs     string
}

// Submit runs the full C-6 flow: consent/region gate (no-oracle 404),
// catalog preconditions (400 family), submission write (benchmark.submitted
// + audit), runner validation, then the immutable record (benchmark.recorded
// + audit) or the allow-listed rejection (audit only — the rejection is the
// terminal state of the submission row).
func (s *Service) Submit(ctx context.Context, cat Catalog, in SubmitInput) (Result, error) {
	now := s.now().UTC()

	// The consent reads fail closed as returned: ErrNodeNotFound /
	// ErrWalletNotFound are the no-oracle 404 sentinels, any other store
	// error is the generic 500 at the handler — never an oracle.
	node, err := s.store.GetBenchmarkNode(ctx, in.NodeID)
	if err != nil {
		return Result{}, err
	}
	walletRegion, err := s.store.GetWalletRegion(ctx, in.WalletID)
	if err != nil {
		return Result{}, err
	}
	// The consent gate, fail closed, all no-oracle (the SAME sentinel):
	//   * region-scoped — the node must be in the acting principal's
	//     wallet region (hard rule 10);
	//   * owned node: the acting principal's wallet owner must be the
	//     node owner (consent = signed by the owner AND the node is
	//     theirs);
	//   * platform node: any agent in the region may submit (the owner
	//     "may use" it; platform agent context).
	if node.RegionID != walletRegion {
		return Result{}, ErrNodeNotFound
	}
	// Security ruling (B4 review fix): EVERY C-6 API submission is made by
	// an agent credential and its figures are submitter-asserted/unverified
	// (the B4 runner is a stub), so the recorded source is ALWAYS owner —
	// regardless of whether the node is owned or a platform node.
	// SourcePlatform is reserved for platform seed / operator-measured
	// records; the router's B5-02 filter skips source=owner records, so an
	// agent-submitted benchmark can never steer strongest/best_value
	// ranking, and the public catalog never endorses it as platform data.
	ownerID := ""
	if node.OwnerID != "" {
		owner, err := s.store.GetWalletOwner(ctx, in.WalletID)
		if err != nil {
			if errors.Is(err, ErrWalletNotFound) {
				return Result{}, ErrNodeNotFound // keep the no-oracle shape
			}
			return Result{}, err
		}
		if owner != node.OwnerID {
			return Result{}, ErrNodeNotFound
		}
		ownerID = owner
	}
	source := SourceOwner

	recipe, err := cat.Recipe(in.RecipeID)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	if !cat.NodeClassKnown(in.NodeClass) {
		return Result{}, ErrInvalidInput
	}
	// The node's class is the ground truth for the record: a submission
	// for a different class than the node actually is a malformed request.
	if in.NodeClass != node.NodeClass {
		return Result{}, ErrInvalidInput
	}
	if _, ok := cat.CatalogMethods()[in.Method]; !ok {
		return Result{}, ErrInvalidInput
	}
	// Context bounds (IMPLEMENTATION §6.20): > 0 and <= the recipe's
	// rated (max) input context.
	if in.CtxIn <= 0 || in.CtxIn > recipe.CtxIn {
		return Result{}, ErrInvalidInput
	}
	decode, err := positiveDecimal(in.DecodeTokS)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	ttft, err := positiveDecimal(in.TtftMs)
	if err != nil {
		return Result{}, ErrInvalidInput
	}

	subID, err := newID("bsm")
	if err != nil {
		return Result{}, err
	}
	sub, err := s.store.SubmitBenchmark(ctx, SubmitParams{
		SubmissionID:  subID,
		AgentID:       in.AgentID,
		WalletID:      in.WalletID,
		OwnerID:       ownerID,
		NodeID:        node.ID,
		NodeClass:     node.NodeClass,
		RecipeID:      recipe.RecipeID,
		Method:        in.Method,
		CtxIn:         in.CtxIn,
		DecodeTokS:    decode,
		TtftMs:        ttft,
		Source:        source,
		RecipeCatalog: recipe,
		Now:           now,
	})
	if err != nil {
		return Result{}, err
	}

	// The runner validates (B4 stub: records without executing) and
	// returns the figures to record. A runner failure rejects the
	// submission with an allow-listed reason — the terminal state is
	// written, the record never is.
	runRes, runErr := s.runner.Run(ctx, RunInput{
		SubmissionID:  subID,
		NodeID:        node.ID,
		NodeClass:     node.NodeClass,
		RecipeID:      recipe.RecipeID,
		EngineImage:   recipe.EngineImage,
		EngineVersion: recipe.EngineVersion,
		Method:        in.Method,
		CtxIn:         in.CtxIn,
		DecodeTokS:    in.DecodeTokS,
		TtftMs:        in.TtftMs,
		Now:           now,
	})
	if runErr != nil {
		reason := NormaliseRejectReason(rejectReasonOf(runErr))
		if err := s.store.MarkRejected(ctx, subID, reason, now); err != nil {
			return Result{}, err
		}
		sub.Status = StatusRejected
		sub.RejectReason = string(reason)
		sub.UpdatedAt = now
		return Result{Submission: sub, Rejected: true}, nil
	}

	if err := s.store.MarkValidated(ctx, subID, now); err != nil {
		return Result{}, err
	}
	rec, err := s.store.RecordBenchmark(ctx, RecordParams{
		SubmissionID: subID,
		AgentID:      in.AgentID,
		OwnerID:      ownerID,
		WalletID:     in.WalletID,
		Record: Record{
			ID:            runRes.RecordID,
			NodeClass:     node.NodeClass,
			RecipeID:      recipe.RecipeID,
			EngineImage:   recipe.EngineImage,
			EngineVersion: recipe.EngineVersion,
			Method:        in.Method,
			CtxIn:         in.CtxIn,
			DecodeTokS:    runRes.DecodeTokS,
			TtftMs:        runRes.TtftMs,
			MeasuredAt:    runRes.MeasuredAt,
			NodeID:        node.ID,
			Source:        source,
		},
		Now: now,
	})
	if err != nil {
		return Result{}, err
	}
	sub.Status = StatusRecorded
	sub.UpdatedAt = now
	return Result{Submission: sub, Record: &rec}, nil
}

// ListRecords returns the recorded benchmarks (the catalog listing and the
// router's ranking input share this read).
func (s *Service) ListRecords(ctx context.Context) ([]Record, error) {
	return s.store.ListBenchmarkRecords(ctx)
}

// positiveDecimal parses an exact decimal string and requires it to be
// strictly positive (the measured figures: tok/s and ms — zero/negative is
// not a measurement).
func positiveDecimal(raw string) (decimal.Decimal, error) {
	d, err := decimal.NewFromString(raw)
	if err != nil || !d.IsPositive() {
		return decimal.Decimal{}, fmt.Errorf("%w: measurement figures must be positive exact decimals", ErrInvalidInput)
	}
	return d, nil
}

// rejectReasonOf extracts the allow-listed reason a runner error carries
// (RunnerRejection), defaulting to RejectRunnerFailed.
func rejectReasonOf(err error) RejectReason {
	var rej RunnerRejection
	if errors.As(err, &rej) {
		return rej.Reason
	}
	return RejectRunnerFailed
}
