package sla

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
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

const (
	sourcePlatform = "platform"
	sourceClient   = "client"
	maxSettleBatch = 500

	// ClientProbeEvalMinInterval bounds how often client probes can trigger a
	// full current-period SLA re-evaluation under the lease lock. Platform
	// probe ticks always evaluate.
	ClientProbeEvalMinInterval = 30 * time.Second
)

// DB is the database handle required by the SLA service.
type DB interface {
	db.DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Config configures the SLA service.
type Config struct {
	Now            func() time.Time
	EndpointDomain string
	Prober         Prober
	// OwnerRevenueShareBPS is the server-configured owner share (B3-08)
	// applied when an SLA credit reverses the owner accrual on the lease's
	// node, in the same transaction as the credit. 0 keeps today's behaviour
	// (no owner attribution at all).
	OwnerRevenueShareBPS int
}

// Service implements SLA probes, maintenance notices and period settlement.
type Service struct {
	db             DB
	now            func() time.Time
	endpointDomain string
	prober         Prober
	ownerShareBPS  int
}

// NewService validates dependencies and builds the SLA service.
func NewService(database DB, cfg Config) (*Service, error) {
	if database == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Prober == nil {
		cfg.Prober = &HTTPProber{}
	}
	domain := strings.TrimSpace(cfg.EndpointDomain)
	if domain == "" {
		domain = "ep.ql.example"
	}
	if _, err := endpointkeys.EndpointURL("ls_check", "cn-gd", domain); err != nil {
		return nil, fmt.Errorf("%w: endpoint domain: %v", ErrInvalidInput, err)
	}
	if err := billing.ValidateOwnerRevenueShareBPS(cfg.OwnerRevenueShareBPS); err != nil {
		return nil, err
	}
	return &Service{db: database, now: cfg.Now, endpointDomain: domain, prober: cfg.Prober, ownerShareBPS: cfg.OwnerRevenueShareBPS}, nil
}

// ClientProbeInput records a client-side probe for a lease.
type ClientProbeInput struct {
	AgentID  string
	WalletID string
	LeaseID  string
	At       time.Time
	Up       bool
	RTTMs    *decimal.Decimal
}

// ProbeRecord is the result of recording one probe.
type ProbeRecord struct {
	LeaseID       string
	At            time.Time
	Source        string
	Up            bool
	RTTMs         *decimal.Decimal
	Inserted      bool
	SLAStatus     string
	StatusChanged bool
}

// MaintenanceInput requests scheduling a maintenance window.
type MaintenanceInput struct {
	RegionID string
	StartsAt time.Time
	EndsAt   time.Time
	// AdminID is the acting admin when the window is scheduled through the
	// audited admin console (B3-09). It is recorded as the audit principal
	// (audit_log.user_id); empty for direct/service scheduling.
	AdminID string
}

// MaintenanceWindowResult is an announced maintenance window.
type MaintenanceWindowResult struct {
	ID          string
	RegionID    string
	StartsAt    time.Time
	EndsAt      time.Time
	AnnouncedAt time.Time
}

// SettlementResult summarizes one settled lease period.
type SettlementResult struct {
	LeaseID       string
	PeriodStart   time.Time
	PeriodEnd     time.Time
	Uptime        decimal.Decimal
	HasUptime     bool
	CreditPercent decimal.Decimal
	RentalAmount  money.Amount
	CreditAmount  money.Amount
	CreditApplied bool
	ChargeID      string
	LedgerSeq     int64
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func timeFrom(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func nullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

func newSLAID(prefix string, now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("sla: generate id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}

func verifyStoredContract(row db.GetContractByLeaseIDForUpdateRow, leaseID, contractID, walletID, walletRegion, walletCurrency string) (contract.Contract, error) {
	if row.ID != contractID || row.LeaseID.String != leaseID {
		return contract.Contract{}, ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(row.Body, &c); err != nil {
		return contract.Contract{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return contract.Contract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != row.ID {
		return contract.Contract{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputed, err := contract.Hash(c)
	if err != nil {
		return contract.Contract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(row.BodyHash) != 32 || subtle.ConstantTimeCompare(recomputed[:], row.BodyHash) != 1 {
		return contract.Contract{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	if c.Region != walletRegion {
		return contract.Contract{}, &region.RegionMismatchError{Expected: walletRegion, Got: c.Region}
	}
	if c.Parties.Lessee.Wallet != walletID {
		return contract.Contract{}, fmt.Errorf("%w: contract wallet mismatch", ErrContractInvalid)
	}
	if c.Currency != walletCurrency {
		return contract.Contract{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletCurrency), Got: money.Currency(c.Currency),
		}
	}
	return c, nil
}

func loadStoredContract(ctx context.Context, q *db.Queries, leaseRow db.Lease, walletID, walletRegion, walletCurrency string, forUpdate bool) (contract.Contract, error) {
	if !leaseRow.ContractID.Valid || strings.TrimSpace(leaseRow.ContractID.String) == "" {
		return contract.Contract{}, ErrContractNotFound
	}
	var (
		row db.GetContractByLeaseIDForUpdateRow
		err error
	)
	if forUpdate {
		row, err = q.GetContractByLeaseIDForUpdate(ctx, nullableText(leaseRow.ID))
	} else {
		var plain db.GetContractByLeaseIDRow
		plain, err = q.GetContractByLeaseID(ctx, nullableText(leaseRow.ID))
		if err == nil {
			row = db.GetContractByLeaseIDForUpdateRow(plain)
		}
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.Contract{}, ErrContractNotFound
		}
		return contract.Contract{}, err
	}
	return verifyStoredContract(row, leaseRow.ID, leaseRow.ContractID.String, walletID, walletRegion, walletCurrency)
}

func loadSamples(ctx context.Context, q *db.Queries, leaseID string, start, end time.Time) ([]Sample, error) {
	rows, err := q.ListSlaSamplesForLeaseRange(ctx, db.ListSlaSamplesForLeaseRangeParams{
		LeaseID: leaseID, At: ts(start), At_2: ts(end),
	})
	if err != nil {
		return nil, err
	}
	out := make([]Sample, 0, len(rows))
	for _, row := range rows {
		s := Sample{At: timeFrom(row.At), Source: row.Source, Up: row.Up, HasRTT: row.HasRtt}
		if row.HasRtt {
			rtt, err := decimal.NewFromString(strings.TrimSpace(row.RttMs))
			if err != nil {
				return nil, fmt.Errorf("%w: invalid sample rtt", ErrContractInvalid)
			}
			s.RTT = rtt
		}
		out = append(out, s)
	}
	return out, nil
}

func loadMaintenanceWindows(ctx context.Context, q *db.Queries, regionID string, start, end time.Time) ([]MaintenanceWindow, error) {
	rows, err := q.ListMaintenanceWindowsForRegionRange(ctx, db.ListMaintenanceWindowsForRegionRangeParams{
		RegionID: regionID,
		// SQL: region_id = $1 AND starts_at < $3 AND ends_at > $2.
		EndsAt:   ts(start),
		StartsAt: ts(end),
	})
	if err != nil {
		return nil, err
	}
	out := make([]MaintenanceWindow, 0, len(rows))
	for _, row := range rows {
		out = append(out, MaintenanceWindow{
			ID: row.ID, Start: timeFrom(row.StartsAt), End: timeFrom(row.EndsAt), AnnouncedAt: timeFrom(row.AnnouncedAt),
		})
	}
	return out, nil
}

func periodBounds(ctx context.Context, q *db.Queries, leaseRow db.Lease) (time.Time, time.Time, error) {
	if hold, err := q.GetLatestHoldPeriodForLease(ctx, leaseRow.ID); err == nil {
		start, end := timeFrom(hold.PeriodStart), timeFrom(hold.PeriodEnd)
		if end.After(start) {
			return start, end, nil
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, time.Time{}, err
	}
	start, end := timeFrom(leaseRow.PeriodStart), timeFrom(leaseRow.PeriodEnd)
	if !end.After(start) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: lease has no valid period", ErrLeaseNotProbeable)
	}
	return start, end, nil
}

type statusEventPayload struct {
	LeaseID         string    `json:"lease_id"`
	From            string    `json:"from"`
	To              string    `json:"to"`
	Status          string    `json:"status"`
	PeriodStart     time.Time `json:"period_start"`
	PeriodEnd       time.Time `json:"period_end"`
	Uptime          string    `json:"uptime,omitempty"`
	UptimeTarget    string    `json:"uptime_target"`
	LatencyP95Ms    string    `json:"latency_p95_ms,omitempty"`
	LatencyTargetMs string    `json:"latency_target_ms,omitempty"`
}

type statusChange struct {
	Changed     bool
	Old, New    string
	Result      StatusResult
	PeriodStart time.Time
	PeriodEnd   time.Time
}

// evaluateStatusTx recomputes the current-period SLA status for a locked lease
// row and, when the flag changes, updates leases.sla_status and emits
// sla_breach / sla_recovered + audit in the caller's transaction.
func (s *Service) evaluateStatusTx(ctx context.Context, q *db.Queries, leaseRow db.Lease, c contract.Contract, now time.Time) (statusChange, error) {
	start, end, err := periodBounds(ctx, q, leaseRow)
	if err != nil {
		return statusChange{}, err
	}
	samples, err := loadSamples(ctx, q, leaseRow.ID, start, end)
	if err != nil {
		return statusChange{}, err
	}
	windows, err := loadMaintenanceWindows(ctx, q, leaseRow.RegionID, start, end)
	if err != nil {
		return statusChange{}, err
	}
	stats := ComputePeriodStats(samples, windows, c.SLA.Maintenance.NoticeHours)
	var latencyTarget *decimal.Decimal
	if c.SLA.Latency.NetworkRTTP95Ms != nil {
		v := c.SLA.Latency.NetworkRTTP95Ms.Decimal()
		latencyTarget = &v
	}
	res := EvaluateStatus(StatusInput{
		PlatformUp: stats.PlatformUp, PlatformSamples: stats.PlatformSamples,
		ClientUp: stats.ClientUp, ClientSamples: stats.ClientSamples,
		PlatformRTTs: stats.PlatformRTTs, ClientRTTs: stats.ClientRTTs,
		UptimeTarget: c.SLA.UptimeTarget.Decimal(), LatencyTarget: latencyTarget,
	})
	old := leaseRow.SlaStatus
	if old == "" {
		old = "ok"
	}
	change := statusChange{
		Old: old, New: res.Status, Result: res, PeriodStart: start, PeriodEnd: end,
		Changed: old != res.Status,
	}
	if err := q.MarkLeaseSlaEvaluated(ctx, db.MarkLeaseSlaEvaluatedParams{
		LeaseID: leaseRow.ID, EvaluatedAt: ts(now),
	}); err != nil {
		return statusChange{}, err
	}
	if !change.Changed {
		return change, nil
	}
	if _, err := q.UpdateLeaseSLAStatus(ctx, db.UpdateLeaseSLAStatusParams{ID: leaseRow.ID, SlaStatus: res.Status}); err != nil {
		return statusChange{}, err
	}
	eventType := "sla_recovered"
	if StatusRank(res.Status) > StatusRank(old) {
		eventType = "sla_breach"
	}
	payload := statusEventPayload{
		LeaseID: leaseRow.ID, From: old, To: res.Status, Status: res.Status,
		PeriodStart: start, PeriodEnd: end,
		UptimeTarget: c.SLA.UptimeTarget.String(),
	}
	if res.HasUptime {
		payload.Uptime = res.Uptime.StringFixed(6)
	}
	if res.HasLatency {
		payload.LatencyP95Ms = res.LatencyP95.String()
	}
	if latencyTarget != nil {
		payload.LatencyTargetMs = latencyTarget.String()
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return statusChange{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID: leaseRow.WalletID, AgentID: nullableText(leaseRow.AgentID),
		Type: eventType, Payload: body, CreatedAt: ts(now),
	}); err != nil {
		return statusChange{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:   nullableText(leaseRow.AgentID),
		Action:    "sla.status_changed",
		Result:    nullableText(old + "->" + res.Status),
		CreatedAt: ts(now),
	}); err != nil {
		return statusChange{}, err
	}
	return change, nil
}

// RecordClientProbe stores a client-side probe sample for the agent's lease
// and re-evaluates sla_status. Duplicate (lease, at, source) samples are
// idempotent (Inserted=false).
func (s *Service) RecordClientProbe(ctx context.Context, in ClientProbeInput) (ProbeRecord, error) {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	if in.AgentID == "" || in.WalletID == "" || in.LeaseID == "" {
		return ProbeRecord{}, fmt.Errorf("%w: agent_id, wallet_id and lease_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	if err := ValidateProbe(in.At, now, in.Up, in.RTTMs); err != nil {
		return ProbeRecord{}, err
	}
	at := in.At
	if at.IsZero() {
		at = now
	}
	at = at.UTC().Truncate(time.Microsecond)

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ProbeRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseByID(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, ErrLeaseNotFound
		}
		return ProbeRecord{}, err
	}
	if pre.AgentID != in.AgentID || pre.WalletID != in.WalletID {
		return ProbeRecord{}, ErrLeaseNotFound
	}
	if pre.State != "active" && pre.State != "expiring" {
		return ProbeRecord{}, ErrLeaseNotProbeable
	}
	wallet, err := q.GetWalletByID(ctx, pre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, ErrWalletNotFound
		}
		return ProbeRecord{}, err
	}
	if pre.RegionID != wallet.RegionID {
		return ProbeRecord{}, &region.RegionMismatchError{Expected: wallet.RegionID, Got: pre.RegionID}
	}
	// Serialize with billing/renewal transactions on the lease row.
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, ErrLeaseNotFound
		}
		return ProbeRecord{}, err
	}
	if leaseRow.AgentID != in.AgentID || leaseRow.WalletID != in.WalletID {
		return ProbeRecord{}, ErrLeaseNotFound
	}
	if leaseRow.State != "active" && leaseRow.State != "expiring" {
		return ProbeRecord{}, ErrLeaseNotProbeable
	}
	c, err := loadStoredContract(ctx, q, leaseRow, wallet.ID, wallet.RegionID, wallet.Currency, false)
	if err != nil {
		return ProbeRecord{}, err
	}
	rttText := pgtype.Text{}
	if in.RTTMs != nil {
		rttText = pgtype.Text{String: in.RTTMs.String(), Valid: true}
	}
	inserted, err := q.InsertSlaSample(ctx, db.InsertSlaSampleParams{
		LeaseID: leaseRow.ID, At: ts(at), Source: sourceClient, Up: in.Up, RttMs: rttText,
	})
	if err != nil {
		return ProbeRecord{}, err
	}
	rec := ProbeRecord{
		LeaseID: leaseRow.ID, At: at, Source: sourceClient, Up: in.Up, RTTMs: in.RTTMs,
		Inserted: inserted > 0, SLAStatus: leaseRow.SlaStatus,
	}
	if rec.SLAStatus == "" {
		rec.SLAStatus = "ok"
	}
	if inserted > 0 {
		var lastEval time.Time
		lastEvalRaw, err := q.GetLeaseSlaEvaluatedAt(ctx, leaseRow.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, err
		}
		if err == nil {
			lastEval = timeFrom(lastEvalRaw)
		}
		// Debounce client-probe-triggered full-period scans; platform probe
		// ticks always evaluate. Clock rollback also forces an evaluation.
		if lastEval.IsZero() || now.Before(lastEval) || now.Sub(lastEval) >= ClientProbeEvalMinInterval {
			change, err := s.evaluateStatusTx(ctx, q, leaseRow, c, now)
			if err != nil {
				return ProbeRecord{}, err
			}
			rec.StatusChanged = change.Changed
			rec.SLAStatus = change.New
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ProbeRecord{}, err
	}
	return rec, nil
}

// RunPlatformProbes probes every active/expiring lease endpoint with the
// configured Prober, stores the sample and re-evaluates sla_status. Per-lease
// errors are collected so one corrupt lease does not block healthy ones.
func (s *Service) RunPlatformProbes(ctx context.Context) ([]ProbeRecord, error) {
	now := s.now().UTC().Truncate(time.Microsecond)
	q0 := db.New(s.db)
	leases, err := q0.ListLeasesForSlaProbe(ctx)
	if err != nil {
		return nil, fmt.Errorf("sla: list leases to probe: %w", err)
	}
	results := make([]ProbeRecord, 0, len(leases))
	var errs []error
	for _, row := range leases {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		url, err := endpointkeys.EndpointURL(row.ID, row.RegionID, s.endpointDomain)
		if err != nil {
			errs = append(errs, fmt.Errorf("lease %s endpoint url: %w", row.ID, err))
			continue
		}
		outcome := s.prober.Probe(ctx, ProbeTarget{LeaseID: row.ID, RegionID: row.RegionID, URL: url})
		rec, err := s.recordPlatformProbe(ctx, row.ID, outcome, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("lease %s probe: %w", row.ID, err))
			continue
		}
		results = append(results, rec)
	}
	return results, errors.Join(errs...)
}

func (s *Service) recordPlatformProbe(ctx context.Context, leaseID string, outcome ProbeOutcome, now time.Time) (ProbeRecord, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ProbeRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, ErrLeaseNotFound
		}
		return ProbeRecord{}, err
	}
	wallet, err := q.GetWalletByID(ctx, pre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, ErrWalletNotFound
		}
		return ProbeRecord{}, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProbeRecord{}, ErrLeaseNotFound
		}
		return ProbeRecord{}, err
	}
	if leaseRow.State != "active" && leaseRow.State != "expiring" {
		return ProbeRecord{LeaseID: leaseID, At: now, Source: sourcePlatform, Up: outcome.Up, Inserted: false, SLAStatus: leaseRow.SlaStatus}, nil
	}
	if leaseRow.RegionID != wallet.RegionID {
		return ProbeRecord{}, &region.RegionMismatchError{Expected: wallet.RegionID, Got: leaseRow.RegionID}
	}
	c, err := loadStoredContract(ctx, q, leaseRow, wallet.ID, wallet.RegionID, wallet.Currency, false)
	if err != nil {
		return ProbeRecord{}, err
	}
	var rtt *decimal.Decimal
	if outcome.Up && outcome.RTTMs != nil && !outcome.RTTMs.IsNegative() {
		v := *outcome.RTTMs
		rtt = &v
	}
	rttText := pgtype.Text{}
	if rtt != nil {
		rttText = pgtype.Text{String: rtt.String(), Valid: true}
	}
	inserted, err := q.InsertSlaSample(ctx, db.InsertSlaSampleParams{
		LeaseID: leaseRow.ID, At: ts(now), Source: sourcePlatform, Up: outcome.Up, RttMs: rttText,
	})
	if err != nil {
		return ProbeRecord{}, err
	}
	rec := ProbeRecord{
		LeaseID: leaseRow.ID, At: now, Source: sourcePlatform, Up: outcome.Up, RTTMs: rtt,
		Inserted: inserted > 0, SLAStatus: leaseRow.SlaStatus,
	}
	if rec.SLAStatus == "" {
		rec.SLAStatus = "ok"
	}
	if inserted > 0 {
		change, err := s.evaluateStatusTx(ctx, q, leaseRow, c, now)
		if err != nil {
			return ProbeRecord{}, err
		}
		rec.StatusChanged = change.Changed
		rec.SLAStatus = change.New
	}
	if err := tx.Commit(ctx); err != nil {
		return ProbeRecord{}, err
	}
	return rec, nil
}

type maintenanceEventPayload struct {
	MaintenanceID string    `json:"maintenance_id"`
	Region        string    `json:"region"`
	StartsAt      time.Time `json:"starts_at"`
	EndsAt        time.Time `json:"ends_at"`
	NoticeHours   int       `json:"notice_hours"`
	WindowLocal   string    `json:"window_local"`
	MaxHoursPerMo int       `json:"max_hours_per_month"`
}

// ScheduleMaintenance validates and announces a maintenance window, emitting a
// maintenance.scheduled outbox event to every wallet with leases in the region
// (DESIGN.md §4.4: >= 72h notice, local valley hours, monthly cap, holiday
// blackout). Windows announced too late or outside constraints are rejected.
func (s *Service) ScheduleMaintenance(ctx context.Context, in MaintenanceInput) (MaintenanceWindowResult, error) {
	regionID := strings.TrimSpace(in.RegionID)
	if regionID == "" {
		return MaintenanceWindowResult{}, fmt.Errorf("%w: region_id is required", ErrInvalidInput)
	}
	if in.StartsAt.IsZero() || in.EndsAt.IsZero() || !in.EndsAt.After(in.StartsAt) {
		return MaintenanceWindowResult{}, fmt.Errorf("%w: starts_at and ends_at are required with ends_at after starts_at", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return MaintenanceWindowResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Serialize maintenance scheduling per region so the monthly-hour budget
	// and blackout/valley checks cannot race.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sla:maintenance:"+regionID); err != nil {
		return MaintenanceWindowResult{}, fmt.Errorf("sla: lock maintenance region: %w", err)
	}
	q := db.New(tx)
	tz, err := q.GetRegionTimezone(ctx, regionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MaintenanceWindowResult{}, fmt.Errorf("%w: unknown region %q", ErrInvalidInput, regionID)
		}
		return MaintenanceWindowResult{}, err
	}
	existingRows, err := q.ListMaintenanceWindowsByRegion(ctx, regionID)
	if err != nil {
		return MaintenanceWindowResult{}, err
	}
	existing := make([]MaintenanceWindow, 0, len(existingRows))
	for _, row := range existingRows {
		existing = append(existing, MaintenanceWindow{
			ID: row.ID, Start: timeFrom(row.StartsAt), End: timeFrom(row.EndsAt), AnnouncedAt: timeFrom(row.AnnouncedAt),
		})
	}
	blackoutRows, err := q.ListRegionMaintenanceBlackouts(ctx, regionID)
	if err != nil {
		return MaintenanceWindowResult{}, err
	}
	blackouts := make(map[string]bool, len(blackoutRows))
	for _, date := range blackoutRows {
		blackouts[date] = true
	}
	reg := region.Region{ID: regionID, Timezone: tz}
	if err := ValidateMaintenanceWindow(reg, in.StartsAt, in.EndsAt, now, existing, blackouts,
		DefaultMaintenanceNoticeHours, DefaultMaxMaintenanceHoursPerMonth); err != nil {
		return MaintenanceWindowResult{}, err
	}
	id, err := newSLAID("mw", now)
	if err != nil {
		return MaintenanceWindowResult{}, err
	}
	if err := q.InsertMaintenanceWindow(ctx, db.InsertMaintenanceWindowParams{
		ID: id, RegionID: regionID,
		StartsAt: ts(in.StartsAt), EndsAt: ts(in.EndsAt),
		AnnouncedAt: ts(now), CreatedAt: ts(now),
	}); err != nil {
		return MaintenanceWindowResult{}, err
	}
	payload, err := json.Marshal(maintenanceEventPayload{
		MaintenanceID: id, Region: regionID,
		StartsAt: in.StartsAt.UTC(), EndsAt: in.EndsAt.UTC(),
		NoticeHours: DefaultMaintenanceNoticeHours,
		WindowLocal: "02:00-05:00", MaxHoursPerMo: DefaultMaxMaintenanceHoursPerMonth,
	})
	if err != nil {
		return MaintenanceWindowResult{}, err
	}
	wallets, err := q.ListWalletsWithLeasesInRegion(ctx, regionID)
	if err != nil {
		return MaintenanceWindowResult{}, err
	}
	for _, walletID := range wallets {
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID: walletID, Type: "maintenance.scheduled",
			Payload: payload, CreatedAt: ts(now),
		}); err != nil {
			return MaintenanceWindowResult{}, err
		}
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		UserID: nullableText(strings.TrimSpace(in.AdminID)),
		Action: "maintenance.scheduled", Result: nullableText(id), CreatedAt: ts(now),
	}); err != nil {
		return MaintenanceWindowResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MaintenanceWindowResult{}, err
	}
	return MaintenanceWindowResult{
		ID: id, RegionID: regionID,
		StartsAt: in.StartsAt.UTC(), EndsAt: in.EndsAt.UTC(), AnnouncedAt: now,
	}, nil
}

// RunSettlement settles every ended lease period that has not been settled yet:
// computes uptime (maintenance excluded), applies the contract credit tier to
// the period's rental charges, credits the wallet, appends a ledger entry and
// records an idempotent settlement row. Per-period errors are collected.
func (s *Service) RunSettlement(ctx context.Context) ([]SettlementResult, error) {
	now := s.now().UTC()
	q0 := db.New(s.db)
	periods, err := q0.ListEndedPeriodsForSettlement(ctx, db.ListEndedPeriodsForSettlementParams{
		Now: ts(now), LimitCount: maxSettleBatch,
	})
	if err != nil {
		return nil, fmt.Errorf("sla: list ended periods: %w", err)
	}
	results := make([]SettlementResult, 0, len(periods))
	var errs []error
	for _, row := range periods {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		start, end := timeFrom(row.PeriodStart), timeFrom(row.PeriodEnd)
		res, settled, err := s.settlePeriod(ctx, row.LeaseID, start, end, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("lease %s period %s: %w", row.LeaseID, start.Format(time.RFC3339), err))
			continue
		}
		if settled {
			results = append(results, res)
		}
	}
	return results, errors.Join(errs...)
}

func (s *Service) settlePeriod(ctx context.Context, leaseID string, periodStart, periodEnd, now time.Time) (SettlementResult, bool, error) {
	if !periodEnd.After(periodStart) {
		return SettlementResult{}, false, fmt.Errorf("%w: invalid period", ErrInvalidInput)
	}
	if periodEnd.After(now) {
		return SettlementResult{}, false, nil
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return SettlementResult{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Lock order matches billing/caps: wallet -> lease -> contract -> ledger.
	leasePre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettlementResult{}, false, ErrLeaseNotFound
		}
		return SettlementResult{}, false, err
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, leasePre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettlementResult{}, false, ErrWalletNotFound
		}
		return SettlementResult{}, false, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettlementResult{}, false, ErrLeaseNotFound
		}
		return SettlementResult{}, false, err
	}
	if leaseRow.WalletID != walletRow.ID {
		return SettlementResult{}, false, fmt.Errorf("%w: lease wallet mismatch", ErrContractInvalid)
	}
	if leaseRow.RegionID != walletRow.RegionID {
		return SettlementResult{}, false, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: leaseRow.RegionID}
	}
	c, err := loadStoredContract(ctx, q, leaseRow, walletRow.ID, walletRow.RegionID, walletRow.Currency, true)
	if err != nil {
		return SettlementResult{}, false, err
	}
	if _, err := q.GetSlaPeriodSettlement(ctx, db.GetSlaPeriodSettlementParams{
		LeaseID: leaseID, PeriodStart: ts(periodStart), PeriodEnd: ts(periodEnd),
	}); err == nil {
		return SettlementResult{}, false, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return SettlementResult{}, false, err
	}

	samples, err := loadSamples(ctx, q, leaseID, periodStart, periodEnd)
	if err != nil {
		return SettlementResult{}, false, err
	}
	windows, err := loadMaintenanceWindows(ctx, q, leaseRow.RegionID, periodStart, periodEnd)
	if err != nil {
		return SettlementResult{}, false, err
	}
	stats := ComputePeriodStats(samples, windows, c.SLA.Maintenance.NoticeHours)

	currency := money.Currency(walletRow.Currency)
	zero, err := money.Zero(currency)
	if err != nil {
		return SettlementResult{}, false, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	rentalRaw, err := q.GetLeaseRentalChargesInWindow(ctx, db.GetLeaseRentalChargesInWindowParams{
		LeaseID: nullableText(leaseID), Currency: walletRow.Currency,
		WindowStart: ts(periodStart), WindowStart_2: ts(periodEnd),
	})
	if err != nil {
		return SettlementResult{}, false, err
	}
	rental, err := money.Parse(strings.TrimSpace(rentalRaw), walletRow.Currency)
	if err != nil {
		return SettlementResult{}, false, fmt.Errorf("%w: invalid rental total: %v", ErrContractInvalid, err)
	}

	creditPercent := decimal.Zero
	matchedBelow := decimal.Zero
	creditAmount := zero
	creditMatched := false
	if stats.HasUptime {
		if pct, below, ok := CreditTier(stats.Uptime, c.SLA.Credits); ok {
			creditPercent = pct
			matchedBelow = below
			creditMatched = true
			creditAmount, err = CreditAmount(rental, creditPercent)
			if err != nil {
				return SettlementResult{}, false, err
			}
		}
	}

	result := SettlementResult{
		LeaseID: leaseID, PeriodStart: periodStart, PeriodEnd: periodEnd,
		Uptime: stats.Uptime, HasUptime: stats.HasUptime,
		CreditPercent: creditPercent, RentalAmount: rental, CreditAmount: creditAmount,
	}
	if creditMatched && creditAmount.IsPositive() {
		if _, err := q.CreditWalletBalance(ctx, db.CreditWalletBalanceParams{
			ID: walletRow.ID, Amount: creditAmount.ValueString(),
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return SettlementResult{}, false, ErrWalletNotFound
			}
			return SettlementResult{}, false, err
		}
		chargeID, err := newSLAID("ch", now)
		if err != nil {
			return SettlementResult{}, false, err
		}
		ledgerPayload, err := json.Marshal(struct {
			LeaseID       string       `json:"lease_id"`
			ChargeID      string       `json:"charge_id"`
			Kind          string       `json:"kind"`
			Amount        money.Amount `json:"amount"`
			Currency      string       `json:"currency"`
			PeriodStart   time.Time    `json:"period_start"`
			PeriodEnd     time.Time    `json:"period_end"`
			Uptime        string       `json:"uptime"`
			UptimeTarget  string       `json:"uptime_target"`
			CreditPercent string       `json:"credit_percent"`
			MatchedBelow  string       `json:"matched_below"`
			RentalAmount  money.Amount `json:"rental_amount"`
		}{
			LeaseID: leaseID, ChargeID: chargeID, Kind: "credit",
			Amount: creditAmount, Currency: walletRow.Currency,
			PeriodStart: periodStart, PeriodEnd: periodEnd,
			Uptime: stats.Uptime.StringFixed(6), UptimeTarget: c.SLA.UptimeTarget.String(),
			CreditPercent: creditPercent.String(), MatchedBelow: matchedBelow.String(),
			RentalAmount: rental,
		})
		if err != nil {
			return SettlementResult{}, false, err
		}
		entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
			RegionID: leaseRow.RegionID, Kind: "sla.credit", RefID: leaseID,
			Body: ledgerPayload, CreatedAt: now,
		})
		if err != nil {
			return SettlementResult{}, false, err
		}
		if err := q.InsertCharge(ctx, db.InsertChargeParams{
			ID: chargeID, LeaseID: nullableText(leaseID), Kind: "credit", Currency: walletRow.Currency,
			WindowStart: ts(periodStart), WindowEnd: ts(periodEnd),
			LedgerSeq: entry.Seq, Amount: creditAmount.ValueString(),
		}); err != nil {
			return SettlementResult{}, false, err
		}
		// B3-08 (§6.16): the credit reverses the owner accrual on the
		// lease's node, in the SAME transaction — the same rounding is
		// applied to the reversed amount and the lessor account balance may
		// go negative (tracked owner liability, no zero floor). A lease
		// whose node is unassigned or platform has no owner accrual to
		// reverse. Runs after the renter-side ledger append (advisory lock
		// already held; lessor_accounts last).
		if leaseRow.NodeID.Valid {
			if _, _, err := billing.AppendOwnerRevenue(ctx, tx, billing.OwnerRevenueWrite{
				NodeID:     leaseRow.NodeID.String,
				RegionID:   leaseRow.RegionID,
				Currency:   walletRow.Currency,
				Amount:     creditAmount,
				Kind:       billing.LedgerOwnerRevenueReversal,
				RefID:      chargeID,
				SourceKind: "sla_credit",
				ShareBPS:   s.ownerShareBPS,
				CreatedAt:  now,
			}); err != nil {
				return SettlementResult{}, false, err
			}
		}
		eventPayload, err := json.Marshal(struct {
			LeaseID       string       `json:"lease_id"`
			PeriodStart   time.Time    `json:"period_start"`
			PeriodEnd     time.Time    `json:"period_end"`
			Uptime        string       `json:"uptime"`
			UptimeTarget  string       `json:"uptime_target"`
			CreditPercent string       `json:"credit_percent"`
			CreditAmount  money.Amount `json:"credit_amount"`
			ChargeID      string       `json:"charge_id"`
			LedgerSeq     int64        `json:"ledger_seq"`
			Reason        string       `json:"reason"`
		}{
			LeaseID: leaseID, PeriodStart: periodStart, PeriodEnd: periodEnd,
			Uptime: stats.Uptime.StringFixed(6), UptimeTarget: c.SLA.UptimeTarget.String(),
			CreditPercent: creditPercent.String(), CreditAmount: creditAmount,
			ChargeID: chargeID, LedgerSeq: entry.Seq, Reason: "sla_credit",
		})
		if err != nil {
			return SettlementResult{}, false, err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID: leaseRow.WalletID, AgentID: nullableText(leaseRow.AgentID),
			Type: "sla.credit", Payload: eventPayload, CreatedAt: ts(now),
		}); err != nil {
			return SettlementResult{}, false, err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID: nullableText(leaseRow.AgentID), UserID: nullableText(walletRow.UserID),
			Action: "sla.credit", ParamsDigest: entry.Hash[:], Result: nullableText(chargeID),
			LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true}, CreatedAt: ts(now),
		}); err != nil {
			return SettlementResult{}, false, err
		}
		result.CreditApplied = true
		result.ChargeID = chargeID
		result.LedgerSeq = entry.Seq
	}

	uptimeText := pgtype.Text{}
	if stats.HasUptime {
		uptimeText = pgtype.Text{String: stats.Uptime.StringFixed(6), Valid: true}
	}
	chargeText := pgtype.Text{}
	ledgerSeq := pgtype.Int8{}
	if result.ChargeID != "" {
		chargeText = pgtype.Text{String: result.ChargeID, Valid: true}
		ledgerSeq = pgtype.Int8{Int64: result.LedgerSeq, Valid: true}
	}
	if err := q.InsertSlaPeriodSettlement(ctx, db.InsertSlaPeriodSettlementParams{
		LeaseID: leaseID, PeriodStart: ts(periodStart), PeriodEnd: ts(periodEnd),
		Currency: walletRow.Currency, SettledAt: ts(now),
		Uptime: uptimeText, CreditPercent: creditPercent.String(),
		RentalAmount: rental.ValueString(), CreditAmount: creditAmount.ValueString(),
		ChargeID: chargeText, LedgerSeq: ledgerSeq,
	}); err != nil {
		return SettlementResult{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SettlementResult{}, false, err
	}
	return result, true, nil
}
