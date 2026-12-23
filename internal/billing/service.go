package billing

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrLeaseNotFound is returned when the lease does not exist.
	ErrLeaseNotFound = errors.New("billing: lease not found")
	// ErrAgentNotFound is returned when a billing path cannot load the
	// agent row (flow usage ingest needs the stored agent public key to
	// verify the lessee signature).
	ErrAgentNotFound = errors.New("billing: agent not found")
	// ErrNoPlatformSigner is returned when a flow usage batch needs lessor
	// signature verification but the service has no platform signing key
	// configured; the batch is not charged and stays pending (fail closed,
	// DECISIONS B1-08(2)).
	ErrNoPlatformSigner = errors.New("billing: platform signer not configured")
	// ErrContractNotFound is returned when the lease has no linked contract.
	ErrContractNotFound = errors.New("billing: contract not found")
	// ErrContractInvalid is returned when the stored contract body/hash is
	// corrupt or tampered with.
	ErrContractInvalid = errors.New("billing: contract invalid")
	// ErrNoOpenHold is returned when the lease has no open hold to settle.
	ErrNoOpenHold = errors.New("billing: no open hold")
	// ErrHoldState is returned when the hold or wallet held balance is
	// inconsistent with the charge being captured or released.
	ErrHoldState = errors.New("billing: hold state invalid")
	// ErrLeaseNotActive is returned when a non-cancel settlement targets a
	// lease that is no longer active.
	ErrLeaseNotActive = errors.New("billing: lease is not active")
)

// DB is the database handle required by the billing service.
type DB interface {
	db.DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Config configures the billing service clock and platform signing key.
type Config struct {
	Now func() time.Time
	// PlatformSigner is the platform signing key. The flow usage ingest
	// branch (B1-08, IMPLEMENTATION.md §6.12) verifies the stored
	// token contract's lessor signature against its public key, so it is
	// required for contract batches. When nil the flow branch fails closed:
	// contract batches are never charged and stay pending. The lease path
	// (hourly billing, period close, cancel, lease usage) does not need it.
	PlatformSigner contract.Signer
	// OwnerRevenueShareBPS is the server-configured owner share of the
	// revenue on the owner's node, in basis points (B3-08, DESIGN §0.3
	// decision C, default 7000 via OWNER_REVENUE_SHARE_BPS). 0 keeps
	// today's behaviour (the platform keeps 100 %); every process entry
	// point passes it explicitly — zero means 0 %, never "use the default".
	OwnerRevenueShareBPS int
	// UsageDeadLetterMaxAttempts is how many permanent (poison) failures a
	// usage batch may accumulate before it is dead-lettered so it stops
	// retrying every tick (transient DB/context errors never increment the
	// attempt count). <= 0 uses DefaultUsageDeadLetterMaxAttempts.
	UsageDeadLetterMaxAttempts int
}

// DefaultUsageDeadLetterMaxAttempts is the default permanent-failure budget
// before a poison usage batch is dead-lettered.
const DefaultUsageDeadLetterMaxAttempts = 5

// Service runs hourly billing, period close and cancel settlement.
type Service struct {
	db                 DB
	catalog            *pricing.Catalog
	signer             contract.Signer
	now                func() time.Time
	ownerShareBPS      int
	usageDeadLetterMax int
}

// NewService validates dependencies and builds the billing service.
func NewService(database DB, catalog *pricing.Catalog, cfg Config) (*Service, error) {
	if database == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidInput)
	}
	if catalog == nil {
		return nil, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := ValidateOwnerRevenueShareBPS(cfg.OwnerRevenueShareBPS); err != nil {
		return nil, err
	}
	if cfg.UsageDeadLetterMaxAttempts <= 0 {
		cfg.UsageDeadLetterMaxAttempts = DefaultUsageDeadLetterMaxAttempts
	}
	return &Service{
		db: database, catalog: catalog, signer: cfg.PlatformSigner, now: cfg.Now,
		ownerShareBPS: cfg.OwnerRevenueShareBPS, usageDeadLetterMax: cfg.UsageDeadLetterMaxAttempts,
	}, nil
}

// Settlement reports the charges captured and hold amount released for one
// lease during an hourly tick, period close or cancel settlement.
type Settlement struct {
	LeaseID      string
	HoldID       string
	ChargedHours int
	// SkippedDownHours counts completed hours in the lease's unsettled span
	// that are not billed because the signed 1.2 downtime term and a
	// platform probe sample marked them down (DESIGN.md §4.3, C-5). 1.1
	// contracts never skip (charge-then-SLA-credit). Skipped hours leave no
	// charge row, so a skipped hour is re-reported on every settlement
	// until the period closes — including skip-only hourly ticks that
	// charge nothing; do not sum across ticks. On cancel or period close
	// the count is exact for the whole span.
	SkippedDownHours int
	// Charged is the money captured by charges written during THIS
	// settlement (delta). On a skip-only rerun it is zero.
	Charged money.Amount
	// Captured is the sum of each touched hold's cumulative captured amount
	// as re-read from the DB. A still-open hold therefore re-reports its full
	// capture on every tick, so do not sum Captured across ticks; only
	// Charged is the per-tick delta.
	Captured money.Amount
	// Released is the hold remainder returned to the wallet during THIS
	// settlement (period close or cancel only; zero on an open-period tick).
	Released     money.Amount
	PeriodClosed bool
	LedgerSeqs   []int64
}

func billingTimeFrom(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func billingNullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

// hasPlatformDownSample reports whether at least one platform down sample
// timestamp falls in [start, end). It implements the C-5 downtime-billing
// window match (DESIGN.md §4.3): only source='platform' samples with
// up=false suppress a charge window; client samples and up samples never do.
// downAt is the lease's platform down sample times (see
// ListPlatformDownSlaWindowsForLease), sorted ascending.
func hasPlatformDownSample(downAt []time.Time, start, end time.Time) bool {
	for _, at := range downAt {
		if !at.Before(start) && at.Before(end) {
			return true
		}
	}
	return false
}

func newBillingID(prefix string, now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("billing: generate id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}

// RunHourly charges every completed hour not yet charged for active leases and
// closes leases whose period has ended. It is idempotent: the
// ListRentalChargeWindows pre-check, the partial unique index on rental_hour
// charges (lease_id, window_start), and the lease/hold row locks ensure reruns
// never double-charge or double-release. Other charge kinds (usage/credit/
// refund) do not share that window uniqueness and need their own guards (usage
// uses usage_batches.ingested_at/charge_id).
func (s *Service) RunHourly(ctx context.Context) ([]Settlement, error) {
	now := s.now().UTC()
	q := db.New(s.db)
	leases, err := q.ListActiveLeasesForBilling(ctx, ts(now))
	if err != nil {
		return nil, fmt.Errorf("billing: list active leases: %w", err)
	}
	results := make([]Settlement, 0, len(leases))
	var skipped []error
	for _, lease := range leases {
		res, err := s.settleLease(ctx, lease.ID, now, false)
		if err != nil {
			if errors.Is(err, ErrLeaseNotActive) {
				continue
			}
			if errors.Is(err, ErrContractInvalid) && lease.State == "suspended" {
				// v1.2 C-1 fail-closed: a suspended lease whose stored
				// contract has no usable pricing.retention term cannot be
				// billed. It stays suspended (money untouched) for the
				// release worker and the error is reported without blocking
				// healthy leases in the same tick.
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			if errors.Is(err, ErrNoOpenHold) {
				if !now.Before(billingTimeFrom(lease.PeriodEnd)) {
					// Already settled by an earlier tick.
					continue
				}
				return results, fmt.Errorf("billing: active lease %s has no open hold: %w", lease.ID, err)
			}
			return results, err
		}
		// Skip-only ticks (a platform-down hour completed, nothing charged,
		// period still open) are returned too: SkippedDownHours re-reports
		// the unsettled down span for operator visibility (worker logging).
		if res.ChargedHours > 0 || res.PeriodClosed || res.SkippedDownHours > 0 {
			results = append(results, res)
		}
	}
	return results, errors.Join(skipped...)
}

// SettleCancel charges completed hours (enforcing the contract's minimum
// billable hours) and releases the unused hold back to the wallet immediately.
// A second call finds no open hold and returns ErrNoOpenHold without moving
// money again.
func (s *Service) SettleCancel(ctx context.Context, leaseID string) (Settlement, error) {
	if strings.TrimSpace(leaseID) == "" {
		return Settlement{}, fmt.Errorf("%w: lease_id is required", ErrInvalidInput)
	}
	return s.settleLease(ctx, leaseID, s.now().UTC(), true)
}

// settleMode selects how settleLeaseInTx settles and closes the lease's
// holds.
type settleMode int

const (
	// settleNormal settles elapsed hours and closes a hold only once its
	// period has ended (hourly ticks, grace termination).
	settleNormal settleMode = iota
	// settleCancel settles elapsed hours (enforcing the contract's minimum
	// billable hours) and closes every open hold immediately (cancel).
	settleCancel
	// settleRelease settles elapsed hours at the signed retention rate and
	// closes every open hold immediately, releasing the unused remainder to
	// the wallet balance (auto-release of a suspended lease).
	settleRelease
	// settleSchedulingFail closes every open hold of a SIGNED lease with NO
	// charge, releasing the full hold to the wallet balance (B3-05 fix round
	// 1: a signed short slot whose window elapsed before pickup can never be
	// scheduled — the lease never activated, so no time is billable — and
	// the lease timer fails it instead of leaving the hold open forever).
	settleSchedulingFail
	// settleProvisioningFail closes every open hold of a PROVISIONING lease
	// with NO charge, releasing the full hold to the wallet balance: a lease
	// that never became active has no billable time, so a provisioning timeout
	// or healthcheck failure releases the prepay hold instead of leaving it
	// open forever.
	settleProvisioningFail
)

// isFailReleaseMode reports whether mode closes holds with zero capture and
// releases the full hold (scheduling/provisioning failures: the lease never
// activated, so no time is billable).
func isFailReleaseMode(mode settleMode) bool {
	return mode == settleSchedulingFail || mode == settleProvisioningFail
}

func (s *Service) settleLease(ctx context.Context, leaseID string, now time.Time, cancel bool) (Settlement, error) {
	mode := settleNormal
	if cancel {
		mode = settleCancel
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Settlement{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	res, err := settleLeaseInTx(ctx, tx, s.catalog, leaseID, now, s.ownerShareBPS, mode)
	if err != nil {
		return Settlement{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Settlement{}, err
	}
	return res, nil
}

// SettleLeaseInTx settles open holds for leaseID inside the caller's
// transaction using normal period-end semantics (no cancel minimum). It
// returns ErrNoOpenHold if the lease has no open hold. lease.timers uses this
// to settle a delayed hold before grace termination. ownerShareBPS is the
// server-configured owner revenue share (B3-08) applied to every charge on a
// node with an owner, in the same transaction as the charge.
func SettleLeaseInTx(ctx context.Context, tx pgx.Tx, catalog *pricing.Catalog, leaseID string, now time.Time, ownerShareBPS int) (Settlement, error) {
	if tx == nil {
		return Settlement{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if catalog == nil {
		return Settlement{}, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if strings.TrimSpace(leaseID) == "" || now.IsZero() {
		return Settlement{}, fmt.Errorf("%w: lease_id and now are required", ErrInvalidInput)
	}
	if err := ValidateOwnerRevenueShareBPS(ownerShareBPS); err != nil {
		return Settlement{}, err
	}
	return settleLeaseInTx(ctx, tx, catalog, leaseID, now, ownerShareBPS, settleNormal)
}

// SettleCancelInTx charges completed hours (enforcing the contract minimum
// billable hours) and releases the unused hold inside the caller's transaction.
// lease.Cancel uses it together with the active->terminating->terminated state
// transitions so cancellation and money settlement commit atomically.
// ownerShareBPS is the server-configured owner revenue share (B3-08) applied
// to every charge on a node with an owner, in the same transaction as the
// charge.
func SettleCancelInTx(ctx context.Context, tx pgx.Tx, catalog *pricing.Catalog, leaseID string, now time.Time, ownerShareBPS int) (Settlement, error) {
	if tx == nil {
		return Settlement{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if catalog == nil {
		return Settlement{}, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if strings.TrimSpace(leaseID) == "" || now.IsZero() {
		return Settlement{}, fmt.Errorf("%w: lease_id and now are required", ErrInvalidInput)
	}
	if err := ValidateOwnerRevenueShareBPS(ownerShareBPS); err != nil {
		return Settlement{}, err
	}
	return settleLeaseInTx(ctx, tx, catalog, leaseID, now, ownerShareBPS, settleCancel)
}

// SettleReleaseInTx settles open holds for leaseID inside the caller's
// transaction and closes them, releasing the unused remainder back to the
// wallet balance. Only a SUSPENDED lease may use it: the elapsed hours bill
// the signed retention rate (state-based, no TOU) and the holds close in the
// same transaction as the charges, so an auto-released lease never leaves a
// frozen hold behind (v1.2 B0-07). A second call finds no open hold and
// returns ErrNoOpenHold without moving money again. lease.timers uses it to
// settle and terminate a suspended lease whose suspend_release_at has passed,
// before or after the lease period ended. ownerShareBPS is the
// server-configured owner revenue share (B3-08) applied to every charge on a
// node with an owner, in the same transaction as the charge.
func SettleReleaseInTx(ctx context.Context, tx pgx.Tx, catalog *pricing.Catalog, leaseID string, now time.Time, ownerShareBPS int) (Settlement, error) {
	if tx == nil {
		return Settlement{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if catalog == nil {
		return Settlement{}, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if strings.TrimSpace(leaseID) == "" || now.IsZero() {
		return Settlement{}, fmt.Errorf("%w: lease_id and now are required", ErrInvalidInput)
	}
	if err := ValidateOwnerRevenueShareBPS(ownerShareBPS); err != nil {
		return Settlement{}, err
	}
	return settleLeaseInTx(ctx, tx, catalog, leaseID, now, ownerShareBPS, settleRelease)
}

// SettleSchedulingFailInTx settles open holds for leaseID inside the
// caller's transaction and closes them, releasing the FULL hold back to the
// wallet balance — with NO charge: a signed lease never activated, so no
// time is billable (B3-05 fix round 1). Only a SIGNED lease may use it. A
// second call finds no open hold and returns ErrNoOpenHold without moving
// money again. lease.timers uses it to resolve a signed short slot whose
// window elapsed before pickup (signed -> failed, reason
// SCHEDULING_FAILED) in the same transaction as the transition.
// ownerShareBPS keeps the four Settle*InTx signatures uniform (B3-08); this
// mode never charges, so no owner accrual is possible here.
func SettleSchedulingFailInTx(ctx context.Context, tx pgx.Tx, catalog *pricing.Catalog, leaseID string, now time.Time, ownerShareBPS int) (Settlement, error) {
	if tx == nil {
		return Settlement{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if catalog == nil {
		return Settlement{}, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if strings.TrimSpace(leaseID) == "" || now.IsZero() {
		return Settlement{}, fmt.Errorf("%w: lease_id and now are required", ErrInvalidInput)
	}
	if err := ValidateOwnerRevenueShareBPS(ownerShareBPS); err != nil {
		return Settlement{}, err
	}
	return settleLeaseInTx(ctx, tx, catalog, leaseID, now, ownerShareBPS, settleSchedulingFail)
}

// SettleProvisioningFailInTx settles open holds for leaseID inside the
// caller's transaction and closes them, releasing the FULL hold back to the
// wallet balance — with NO charge: a lease that never left provisioning has
// no billable time (provisioning timeout / healthcheck failure). Only a
// PROVISIONING lease may use it. A second call finds no open hold and returns
// ErrNoOpenHold without moving money again. ownerShareBPS keeps the four
// Settle*InTx signatures uniform; this mode never charges, so no owner
// accrual is possible here.
func SettleProvisioningFailInTx(ctx context.Context, tx pgx.Tx, catalog *pricing.Catalog, leaseID string, now time.Time, ownerShareBPS int) (Settlement, error) {
	if tx == nil {
		return Settlement{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if catalog == nil {
		return Settlement{}, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if strings.TrimSpace(leaseID) == "" || now.IsZero() {
		return Settlement{}, fmt.Errorf("%w: lease_id and now are required", ErrInvalidInput)
	}
	if err := ValidateOwnerRevenueShareBPS(ownerShareBPS); err != nil {
		return Settlement{}, err
	}
	return settleLeaseInTx(ctx, tx, catalog, leaseID, now, ownerShareBPS, settleProvisioningFail)
}

func settleLeaseInTx(ctx context.Context, tx pgx.Tx, catalog *pricing.Catalog, leaseID string, now time.Time, shareBPS int, mode settleMode) (Settlement, error) {
	q := db.New(tx)

	// Lock order: wallet -> lease -> contract -> holds, then ledger. This
	// matches caps.Check and lease.Sign so concurrent billing/signing cannot
	// deadlock.
	leasePre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Settlement{}, ErrLeaseNotFound
		}
		return Settlement{}, err
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, leasePre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Settlement{}, ErrWalletNotFound
		}
		return Settlement{}, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Settlement{}, ErrLeaseNotFound
		}
		return Settlement{}, err
	}
	if leaseRow.WalletID != walletRow.ID {
		return Settlement{}, ErrHoldState
	}
	switch mode {
	case settleCancel:
		// v1.2 C-1: a suspended lease cancels like an active one.
		switch leaseRow.State {
		case "active", "suspended", "terminating":
		default:
			return Settlement{}, ErrLeaseNotActive
		}
	case settleRelease:
		// v1.2 B0-07: release settlement runs only on a suspended lease —
		// the release worker settles before the suspended->terminated
		// transition commits, so no other state may reach this path.
		if leaseRow.State != "suspended" {
			return Settlement{}, ErrLeaseNotActive
		}
	case settleSchedulingFail:
		// B3-05 fix round 1: scheduling-fail settlement runs only on a
		// SIGNED lease — the lease timer resolves it in the same
		// transaction as the signed->failed transition, so no other state
		// may reach this path.
		if leaseRow.State != "signed" {
			return Settlement{}, ErrLeaseNotActive
		}
	case settleProvisioningFail:
		// A provisioning failure/timeout release runs only on a lease that is
		// still provisioning (the transition to failed happens in the same
		// transaction).
		if leaseRow.State != "provisioning" {
			return Settlement{}, ErrLeaseNotActive
		}
	default: // settleNormal
		// v1.2 C-1: suspended leases keep billing (at the retention rate).
		switch leaseRow.State {
		case "active", "expiring", "suspended":
		default:
			return Settlement{}, ErrLeaseNotActive
		}
	}
	if leaseRow.RegionID != walletRow.RegionID {
		return Settlement{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: leaseRow.RegionID}
	}
	if !leaseRow.ContractID.Valid || strings.TrimSpace(leaseRow.ContractID.String) == "" {
		return Settlement{}, ErrContractNotFound
	}
	contractRow, err := q.GetContractByLeaseIDForUpdate(ctx, billingNullableText(leaseRow.ID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Settlement{}, ErrContractNotFound
		}
		return Settlement{}, err
	}
	if contractRow.ID != leaseRow.ContractID.String {
		return Settlement{}, ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return Settlement{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return Settlement{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != contractRow.ID {
		return Settlement{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputedHash, err := contract.Hash(c)
	if err != nil {
		return Settlement{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(contractRow.BodyHash) != 32 ||
		subtle.ConstantTimeCompare(recomputedHash[:], contractRow.BodyHash) != 1 {
		return Settlement{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	if c.Region != leaseRow.RegionID {
		return Settlement{}, &region.RegionMismatchError{Expected: leaseRow.RegionID, Got: c.Region}
	}
	if c.Parties.Lessee.Wallet != walletRow.ID {
		return Settlement{}, fmt.Errorf("%w: contract wallet mismatch", ErrContractInvalid)
	}
	if c.Currency != walletRow.Currency {
		return Settlement{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletRow.Currency),
			Got:      money.Currency(c.Currency),
		}
	}
	listRate, err := money.FromDecimal(c.Pricing.Rental.RatePerDayList.Decimal(), money.Currency(c.Currency))
	if err != nil || !listRate.IsPositive() {
		return Settlement{}, fmt.Errorf("%w: invalid list rate", ErrContractInvalid)
	}

	var schedule *pricing.TOUSchedule
	scheduleRef := ""
	if c.Pricing.Rental.TimeOfUse.Enabled {
		scheduleRef = strings.TrimSpace(c.Pricing.Rental.TimeOfUse.ScheduleRef)
		if scheduleRef == "" {
			return Settlement{}, fmt.Errorf("%w: TOU schedule_ref is required", ErrContractInvalid)
		}
		sched, err := catalog.TOUScheduleByID(scheduleRef)
		if err != nil {
			return Settlement{}, fmt.Errorf("%w: TOU schedule %q: %v", ErrContractInvalid, scheduleRef, err)
		}
		if sched.Region != leaseRow.RegionID {
			return Settlement{}, &region.RegionMismatchError{Expected: leaseRow.RegionID, Got: sched.Region}
		}
		schedule = &sched
	}

	// v1.2 C-1 (DESIGN.md §4.3): a suspended lease bills the signed
	// pricing.retention rate per day with no TOU multiplier. The retention
	// term is a required lease-contract/1.2 term; a suspended lease whose
	// stored contract lacks it (or carries an unusable rate) cannot be
	// billed and fails closed before any hold, charge or ledger write.
	if leaseRow.State == "suspended" {
		if c.Pricing.Retention == nil || c.Pricing.Retention.RatePerDay.Decimal().IsZero() {
			return Settlement{}, fmt.Errorf("%w: suspended lease has no pricing.retention term", ErrContractInvalid)
		}
		retention, err := money.FromDecimal(c.Pricing.Retention.RatePerDay.Decimal(), money.Currency(c.Currency))
		if err != nil || !retention.IsPositive() {
			return Settlement{}, fmt.Errorf("%w: invalid retention rate", ErrContractInvalid)
		}
		listRate = retention
		schedule = nil
		scheduleRef = ""
	}

	tz, err := q.GetRegionTimezone(ctx, leaseRow.RegionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Settlement{}, fmt.Errorf("%w: region %q not found", ErrContractInvalid, leaseRow.RegionID)
		}
		return Settlement{}, err
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Settlement{}, fmt.Errorf("%w: region timezone %q: %v", ErrContractInvalid, tz, err)
	}
	periodStart := billingTimeFrom(leaseRow.PeriodStart)
	periodEnd := billingTimeFrom(leaseRow.PeriodEnd)
	if periodStart.IsZero() || periodEnd.IsZero() || !periodEnd.After(periodStart) {
		return Settlement{}, fmt.Errorf("%w: invalid lease period", ErrContractInvalid)
	}

	holdRows, err := q.ListOpenHoldsByLeaseIDForUpdate(ctx, leaseRow.ID)
	if err != nil {
		return Settlement{}, err
	}
	if len(holdRows) == 0 {
		return Settlement{}, ErrNoOpenHold
	}
	zero, err := money.Zero(money.Currency(walletRow.Currency))
	if err != nil {
		return Settlement{}, fmt.Errorf("%w: %v", ErrHoldState, err)
	}
	existingRows, err := q.ListRentalChargeWindows(ctx, billingNullableText(leaseRow.ID))
	if err != nil {
		return Settlement{}, err
	}
	existing := make(map[int64]bool, len(existingRows))
	for _, ws := range existingRows {
		if ws.Valid {
			existing[ws.Time.UTC().UnixMicro()] = true
		}
	}
	minHours := 0
	if mode == settleCancel {
		minHours = c.Pricing.Billing.MinBillableHours
		if minHours < 1 {
			minHours = 1
		}
	}

	// C-5 (DESIGN.md §4.3): the downtime billing rule is a signed contract
	// term, not a platform default. Only lease-contract/1.2 bodies carrying
	// pricing.billing.downtime == "not_billed" skip platform-down hours; a
	// stored lease-contract/1.1 contract keeps its signed meaning (charge,
	// then compensate via SLA credit on the charged rental), so its down
	// hours bill normally. Holds are ordered by period_start, so the first
	// hold's start bounds the candidate windows, and no charged window ends
	// after now. The filter (hasPlatformDownSample) is reused by
	// suspended-retention billing (v1.2 C-1) so down hours stay unbilled in
	// both modes.
	downtimeNotBilled := c.Pricing.Billing.Downtime == contract.DowntimeNotBilled
	var downAt []time.Time
	if downtimeNotBilled && !isFailReleaseMode(mode) {
		downRows, err := q.ListPlatformDownSlaWindowsForLease(ctx, db.ListPlatformDownSlaWindowsForLeaseParams{
			LeaseID:     leaseRow.ID,
			WindowStart: ts(billingTimeFrom(holdRows[0].PeriodStart)),
			WindowEnd:   ts(now),
		})
		if err != nil {
			return Settlement{}, fmt.Errorf("billing: list platform down samples: %w", err)
		}
		downAt = make([]time.Time, 0, len(downRows))
		for _, row := range downRows {
			if row.Valid {
				downAt = append(downAt, row.Time.UTC())
			}
		}
	}
	skippedDown := map[int64]bool{}

	type openHoldState struct {
		row       db.ListOpenHoldsByLeaseIDForUpdateRow
		amount    money.Amount
		captured  money.Amount
		start     time.Time
		end       time.Time
		periodDay int
	}
	states := make([]openHoldState, 0, len(holdRows))
	result := Settlement{
		LeaseID:  leaseRow.ID,
		HoldID:   holdRows[0].ID,
		Charged:  zero,
		Captured: zero,
		Released: zero,
	}
	chargedTotal := zero
	capturedAggregate := zero
	releasedTotal := zero
	newlyChargedHours := 0

	// skipDownWindow records a charge window as skipped (C-5) and reports
	// whether the caller must not bill it. It only fires for the signed 1.2
	// downtime term (see the downtimeNotBilled gate above); a window is
	// counted at most once, so the normal pass and the cancel
	// minimum-billable-hour pass never double-count the same down hour.
	skipDownWindow := func(line ChargeLine) bool {
		if !downtimeNotBilled || !hasPlatformDownSample(downAt, line.WindowStart, line.WindowEnd) {
			return false
		}
		key := line.WindowStart.UTC().UnixMicro()
		if !skippedDown[key] {
			skippedDown[key] = true
			result.SkippedDownHours++
		}
		return true
	}

	chargeLine := func(holdRow db.ListOpenHoldsByLeaseIDForUpdateRow, holdAmount *money.Amount, holdCaptured *money.Amount, line ChargeLine) error {
		if existing[line.WindowStart.UTC().UnixMicro()] {
			return nil
		}
		if skipDownWindow(line) {
			// C-5 (DESIGN.md §4.3): a platform-down hour is not billed — no
			// charge row, no ledger entry, no hold capture.
			return nil
		}
		remaining, err := holdAmount.Sub(*holdCaptured)
		if err != nil {
			return err
		}
		if remaining.IsNegative() {
			return ErrHoldState
		}
		charge := line.Amount
		if cmp, err := charge.Cmp(remaining); err != nil {
			return err
		} else if cmp > 0 {
			// The prepay hold is the upper bound; never capture more than the
			// remaining hold even if per-hour rounding would exceed it.
			charge = remaining
		}
		if charge.IsZero() {
			// Hold already exhausted; do not write zero-amount charge/ledger
			// rows for subsequent windows.
			return nil
		}
		chargeID, err := newBillingID("ch", now)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(struct {
			LeaseID       string       `json:"lease_id"`
			ChargeID      string       `json:"charge_id"`
			Kind          string       `json:"kind"`
			Amount        money.Amount `json:"amount"`
			Currency      string       `json:"currency"`
			WindowStart   time.Time    `json:"window_start"`
			WindowEnd     time.Time    `json:"window_end"`
			LocalHour     int          `json:"local_hour"`
			TOUMultiplier string       `json:"tou_multiplier"`
			ListRate      money.Amount `json:"list_rate_per_day"`
			ScheduleRef   string       `json:"tou_schedule_ref,omitempty"`
		}{
			LeaseID:       leaseRow.ID,
			ChargeID:      chargeID,
			Kind:          "rental_hour",
			Amount:        charge,
			Currency:      walletRow.Currency,
			WindowStart:   line.WindowStart.UTC(),
			WindowEnd:     line.WindowEnd.UTC(),
			LocalHour:     line.LocalHour,
			TOUMultiplier: line.Multiplier.String(),
			ListRate:      listRate,
			ScheduleRef:   scheduleRef,
		})
		if err != nil {
			return err
		}
		entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
			RegionID:  leaseRow.RegionID,
			Kind:      "billing.rental_hour",
			RefID:     leaseRow.ID,
			Body:      payload,
			CreatedAt: now,
		})
		if err != nil {
			return err
		}
		if err := q.InsertCharge(ctx, db.InsertChargeParams{
			ID:          chargeID,
			LeaseID:     billingNullableText(leaseRow.ID),
			Kind:        "rental_hour",
			Currency:    walletRow.Currency,
			WindowStart: ts(line.WindowStart),
			WindowEnd:   ts(line.WindowEnd),
			LedgerSeq:   entry.Seq,
			Amount:      charge.ValueString(),
		}); err != nil {
			return err
		}
		// B3-08 (§6.16): attribute the charged amount to the owning
		// lessor in the SAME transaction. This runs after the renter-side
		// ledger append, so the per-region advisory lock is already held
		// (lock order: row locks -> ledger -> lessor_accounts, the last
		// step inside AppendOwnerRevenue). A lease whose node is
		// unassigned has no owner and accrues nothing; a missing node row
		// fails closed (data drift). The owner entry's seq is deliberately
		// NOT added to result.LedgerSeqs: that slice tracks the renter's
		// money movement only (existing settlement tests pin exact seqs).
		if leaseRow.NodeID.Valid {
			if _, _, err := AppendOwnerRevenue(ctx, tx, OwnerRevenueWrite{
				NodeID:     leaseRow.NodeID.String,
				RegionID:   leaseRow.RegionID,
				Currency:   walletRow.Currency,
				Amount:     charge,
				Kind:       LedgerOwnerRevenueAccrual,
				RefID:      chargeID,
				SourceKind: "rental_hour",
				ShareBPS:   shareBPS,
				CreatedAt:  now,
			}); err != nil {
				return err
			}
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:      billingNullableText(leaseRow.AgentID),
			UserID:       billingNullableText(walletRow.UserID),
			Action:       "billing.rental_hour",
			ParamsDigest: entry.Hash[:],
			Result:       billingNullableText(chargeID),
			LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
			CreatedAt:    ts(now),
		}); err != nil {
			return err
		}
		rows, err := q.AddHoldCaptured(ctx, db.AddHoldCapturedParams{
			ID:     holdRow.ID,
			Amount: charge.ValueString(),
		})
		if err != nil {
			return err
		}
		if rows != 1 {
			return ErrHoldState
		}
		if _, err := q.CaptureWalletHeld(ctx, db.CaptureWalletHeldParams{
			ID:     walletRow.ID,
			Amount: charge.ValueString(),
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrHoldState
			}
			return err
		}
		*holdCaptured, err = holdCaptured.Add(charge)
		if err != nil {
			return err
		}
		chargedTotal, err = chargedTotal.Add(charge)
		if err != nil {
			return err
		}
		existing[line.WindowStart.UTC().UnixMicro()] = true
		result.ChargedHours++
		newlyChargedHours++
		result.LedgerSeqs = append(result.LedgerSeqs, entry.Seq)
		return nil
	}

	closeHold := func(holdRow db.ListOpenHoldsByLeaseIDForUpdateRow, holdAmount, holdCaptured money.Amount, holdStart, holdEnd time.Time) error {
		remaining, err := holdAmount.Sub(holdCaptured)
		if err != nil {
			return err
		}
		if remaining.IsNegative() {
			return ErrHoldState
		}
		if remaining.IsPositive() {
			if _, err := q.ReleaseWalletHeld(ctx, db.ReleaseWalletHeldParams{
				ID:     walletRow.ID,
				Amount: remaining.ValueString(),
			}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrHoldState
				}
				return err
			}
		}
		rows, err := q.CloseHold(ctx, holdRow.ID)
		if err != nil {
			return err
		}
		if rows != 1 {
			return ErrHoldState
		}
		kind := "billing.period_closed"
		reason := "period_end"
		switch mode {
		case settleCancel:
			kind = "billing.cancelled"
			reason = "cancel"
		case settleRelease:
			// v1.2 B0-07: the release worker settled the retention period and
			// is closing the hold as the suspended lease terminates.
			kind = "billing.released"
			reason = "suspend_release"
		case settleSchedulingFail:
			// B3-05 fix round 1: the lease timer resolved a signed short slot
			// whose window elapsed before pickup — nothing was billed and the
			// full hold goes back to the wallet balance.
			kind = "billing.released"
			reason = "scheduling_failed"
		case settleProvisioningFail:
			// A provisioning failure/timeout never activated the lease --
			// nothing was billed and the full hold goes back to the wallet.
			kind = "billing.released"
			reason = "provisioning_failed"
		}
		payload, err := json.Marshal(struct {
			LeaseID     string       `json:"lease_id"`
			HoldID      string       `json:"hold_id"`
			Captured    money.Amount `json:"captured"`
			Released    money.Amount `json:"released"`
			Currency    string       `json:"currency"`
			PeriodStart time.Time    `json:"period_start"`
			PeriodEnd   time.Time    `json:"period_end"`
			ClosedAt    time.Time    `json:"closed_at"`
			Reason      string       `json:"reason"`
		}{
			LeaseID:     leaseRow.ID,
			HoldID:      holdRow.ID,
			Captured:    holdCaptured,
			Released:    remaining,
			Currency:    walletRow.Currency,
			PeriodStart: holdStart.UTC(),
			PeriodEnd:   holdEnd.UTC(),
			ClosedAt:    now.UTC(),
			Reason:      reason,
		})
		if err != nil {
			return err
		}
		entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
			RegionID:  leaseRow.RegionID,
			Kind:      kind,
			RefID:     leaseRow.ID,
			Body:      payload,
			CreatedAt: now,
		})
		if err != nil {
			return err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID:  walletRow.ID,
			AgentID:   billingNullableText(leaseRow.AgentID),
			Type:      "invoice.issued",
			Payload:   payload,
			CreatedAt: ts(now),
		}); err != nil {
			return err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:      billingNullableText(leaseRow.AgentID),
			UserID:       billingNullableText(walletRow.UserID),
			Action:       kind,
			ParamsDigest: entry.Hash[:],
			Result:       billingNullableText(reason),
			LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
			CreatedAt:    ts(now),
		}); err != nil {
			return err
		}
		result.PeriodClosed = true
		nextReleased, err := releasedTotal.Add(remaining)
		if err != nil {
			return err
		}
		releasedTotal = nextReleased
		result.Released = releasedTotal
		capturedAggregate, err = capturedAggregate.Add(holdCaptured)
		if err != nil {
			return err
		}
		result.LedgerSeqs = append(result.LedgerSeqs, entry.Seq)
		return nil
	}

	for _, holdRow := range holdRows {
		if holdRow.LeaseID != leaseRow.ID || holdRow.WalletID != walletRow.ID || holdRow.Currency != walletRow.Currency {
			return Settlement{}, fmt.Errorf("%w: hold does not match lease/wallet/currency", ErrHoldState)
		}
		holdAmount, err := money.Parse(holdRow.Amount, holdRow.Currency)
		if err != nil || !holdAmount.IsPositive() {
			return Settlement{}, fmt.Errorf("%w: invalid hold amount", ErrHoldState)
		}
		holdCaptured, err := money.Parse(holdRow.Captured, holdRow.Currency)
		if err != nil || holdCaptured.IsNegative() {
			return Settlement{}, fmt.Errorf("%w: invalid hold captured amount", ErrHoldState)
		}
		if cmp, err := holdCaptured.Cmp(holdAmount); err != nil || cmp > 0 {
			return Settlement{}, fmt.Errorf("%w: captured exceeds hold amount", ErrHoldState)
		}
		holdStart := billingTimeFrom(holdRow.PeriodStart)
		holdEnd := billingTimeFrom(holdRow.PeriodEnd)
		if holdStart.IsZero() || holdEnd.IsZero() || !holdEnd.After(holdStart) {
			return Settlement{}, fmt.Errorf("%w: invalid hold period", ErrHoldState)
		}
		// B3-05 fix round 1: a signed lease never activated, so no hourly
		// charge is computed for it — the hold is closed with zero capture
		// and the full amount released below.
		if !isFailReleaseMode(mode) {
			lines, err := ComputeHourlyCharges(ComputeInput{
				PeriodStart:      holdStart,
				PeriodEnd:        holdEnd,
				Now:              now,
				Location:         loc,
				ListRatePerDay:   listRate,
				Schedule:         schedule,
				MinBillableHours: 0,
			})
			if err != nil {
				return Settlement{}, err
			}
			for _, line := range lines {
				if err := chargeLine(holdRow, &holdAmount, &holdCaptured, line); err != nil {
					return Settlement{}, err
				}
			}
		}
		state := openHoldState{row: holdRow, amount: holdAmount, captured: holdCaptured, start: holdStart, end: holdEnd, periodDay: int(holdRow.PeriodDays)}
		if mode == settleCancel || mode == settleRelease || isFailReleaseMode(mode) {
			states = append(states, state)
			continue
		}
		if !now.Before(holdEnd) {
			if err := closeHold(holdRow, holdAmount, holdCaptured, holdStart, holdEnd); err != nil {
				return Settlement{}, err
			}
		} else {
			capturedAggregate, err = capturedAggregate.Add(holdCaptured)
			if err != nil {
				return Settlement{}, err
			}
		}
	}

	if mode == settleCancel {
		if len(existingRows) == 0 && newlyChargedHours == 0 && len(states) > 0 {
			first := &states[0]
			lines, err := ComputeHourlyCharges(ComputeInput{
				PeriodStart:      first.start,
				PeriodEnd:        first.end,
				Now:              first.start,
				Location:         loc,
				ListRatePerDay:   listRate,
				Schedule:         schedule,
				MinBillableHours: minHours,
			})
			if err != nil {
				return Settlement{}, err
			}
			for _, line := range lines {
				if err := chargeLine(first.row, &first.amount, &first.captured, line); err != nil {
					return Settlement{}, err
				}
			}
		}
	}
	if mode == settleCancel || mode == settleRelease || isFailReleaseMode(mode) {
		for _, state := range states {
			if err := closeHold(state.row, state.amount, state.captured, state.start, state.end); err != nil {
				return Settlement{}, err
			}
		}
	}

	result.Charged = chargedTotal
	result.Captured = capturedAggregate
	return result, nil
}
