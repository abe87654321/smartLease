package benchmarks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/shopspring/decimal"
)

// BenchmarkRunner processes an accepted benchmark submission. A real
// implementation re-measures the workload on the target node before
// recording; the B4 deployment is StubRunner (records without executing).
// The platform NEVER trusts a client-asserted measurement for the record
// without the runner's validation gate (IMPLEMENTATION §6.20).
//
// Contract:
//   - Run returns the figures to record (exact decimals) and the record
//     identity/measurement clock;
//   - a submission that cannot be validated is rejected: the error MUST
//     carry a RunnerRejection whose Reason is allow-listed (anything else
//     is normalised to RejectRunnerFailed — no free text reaches the
//     database, hard rule 7);
//   - Run is called OUTSIDE any database transaction (a future real runner
//     may take a long time; the submission row is already durably
//     'submitted' and the guarded transitions are the crash recovery).
type BenchmarkRunner interface {
	Run(ctx context.Context, in RunInput) (RunResult, error)
}

// RunInput is one accepted submission for the runner. The engine image +
// version are the recipe's PINNED values (C-4) — the runner measures "on
// exactly this engine" or rejects.
type RunInput struct {
	SubmissionID  string
	NodeID        string
	NodeClass     string
	RecipeID      string
	EngineImage   string
	EngineVersion string
	Method        string
	CtxIn         int
	// DecodeTokS/TtftMs are the client-asserted figures (exact decimal
	// strings); the runner validates/re-measures before they are
	// recorded.
	DecodeTokS string
	TtftMs     string
	Now        time.Time
}

// RunResult is the runner's validated output (the record contents).
type RunResult struct {
	// RecordID is the record's identity (the runner mints it — 'bm-…').
	RecordID   string
	DecodeTokS decimal.Decimal
	TtftMs     decimal.Decimal
	// MeasuredAt is the runner's measurement clock (UTC).
	MeasuredAt time.Time
}

// RunnerRejection is a runner failure with an allow-listed reason. A
// runner that rejects a submission MUST return (or wrap) this; any other
// error is normalised to RejectRunnerFailed by the service.
type RunnerRejection struct {
	Reason RejectReason
}

// Error implements error.
func (r RunnerRejection) Error() string { return string(r.Reason) }

// Is allows errors.Is(err, RunnerRejection{Reason}) matches.
func (r RunnerRejection) Is(target error) bool {
	t, ok := target.(RunnerRejection)
	return ok && t.Reason == r.Reason
}

// StubRunner is the B4 BenchmarkRunner (IMPLEMENTATION §6.20, DECISIONS
// B4-01): it validates the submitted figures and returns them for
// recording WITHOUT executing anything — no model download, no container,
// no execution of untrusted input, no network, no arbitrary code. A real
// runner is a later task behind this same interface.
//
// SI-42 static pin: this file imports no execution/network packages.
type StubRunner struct{}

// NewStubRunner builds the B4 no-execution runner.
func NewStubRunner() StubRunner { return StubRunner{} }

// Run validates the submission's figures (positive exact decimals — the
// client assertion is re-checked at the trust boundary) and records them
// as-is (measured_at = the service clock passed in Now). It executes
// NOTHING: the method/node/recipe identity is validated by the service
// against the catalog before Run is reached, and this body touches no
// process, container, network or filesystem.
func (StubRunner) Run(_ context.Context, in RunInput) (RunResult, error) {
	decode, err := decimal.NewFromString(in.DecodeTokS)
	if err != nil || !decode.IsPositive() {
		return RunResult{}, RunnerRejection{Reason: RejectInvalidMeasurement}
	}
	ttft, err := decimal.NewFromString(in.TtftMs)
	if err != nil || !ttft.IsPositive() {
		return RunResult{}, RunnerRejection{Reason: RejectInvalidMeasurement}
	}
	id, err := newID("bm")
	if err != nil {
		return RunResult{}, fmt.Errorf("%w: mint record id: %v", ErrInvalidInput, err)
	}
	measuredAt := in.Now
	if measuredAt.IsZero() {
		return RunResult{}, fmt.Errorf("%w: runner clock is required", ErrInvalidInput)
	}
	return RunResult{
		RecordID:   id,
		DecodeTokS: decode,
		TtftMs:     ttft,
		MeasuredAt: measuredAt.UTC(),
	}, nil
}

// newID mints a prefixed random id ('bsm_…' submissions, 'bm-…' records —
// the hex suffix is 8 random bytes; the prefix charset matches the
// catalog's id pattern for records).
func newID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("mint id: %w", err)
	}
	suffix := hex.EncodeToString(buf)
	if prefix == "bsm" {
		return "bsm_" + suffix, nil
	}
	return "bm-" + suffix, nil
}
