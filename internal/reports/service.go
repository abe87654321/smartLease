package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/pricing"
)

// DB is the database handle required by the reports service.
type DB interface {
	db.DBTX
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
}

// Config configures the reports service clock.
type Config struct {
	Now func() time.Time
}

// Service builds wallet-scoped reports from the control-plane database.
type Service struct {
	db      DB
	catalog *pricing.Catalog
	now     func() time.Time
}

// NewService validates dependencies and builds the reports service.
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
	return &Service{db: database, catalog: catalog, now: cfg.Now}, nil
}

// Generate builds one report for the wallet in q in a read-only repeatable-read
// transaction so all figures come from one consistent snapshot.
func (s *Service) Generate(ctx context.Context, q Query) (Report, error) {
	q.WalletID = strings.TrimSpace(q.WalletID)
	if q.WalletID == "" {
		return Report{}, fmt.Errorf("%w: wallet_id is required", ErrInvalidInput)
	}
	if !q.Type.Valid() {
		return Report{}, fmt.Errorf("%w: %q", ErrUnsupportedType, q.Type)
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Report{}, fmt.Errorf("reports: begin read tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	qdb := db.New(tx)

	wallet, err := qdb.GetWalletByID(ctx, q.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Report{}, ErrWalletNotFound
		}
		return Report{}, fmt.Errorf("reports: load wallet: %w", err)
	}
	tz, err := qdb.GetRegionTimezone(ctx, wallet.RegionID)
	if err != nil {
		return Report{}, fmt.Errorf("reports: load region timezone: %w", err)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Report{}, fmt.Errorf("reports: load timezone %q: %w", tz, err)
	}
	w, err := resolveWindow(q.Type, now, loc, q.From, q.To)
	if err != nil {
		return Report{}, err
	}
	data, err := loadReportData(ctx, qdb, wallet.ID, wallet.Currency, tz, w)
	if err != nil {
		return Report{}, err
	}
	meta := buildMeta{
		Region: wallet.RegionID, Currency: wallet.Currency, Timezone: tz,
		Window: w, Now: now,
	}
	var report Report
	switch q.Type {
	case TypeSummary:
		report, err = BuildSummary(meta, data, s.catalog)
	case TypeUsage:
		report, err = BuildUsage(meta, data, s.catalog)
	case TypeCost:
		report, err = BuildCost(meta, data, s.catalog)
	case TypePerformance:
		report, err = BuildPerformance(meta, data, s.catalog)
	case TypeSLA:
		report, err = BuildSLA(meta, data, s.catalog)
	case TypeAnomalies:
		report, err = BuildAnomalies(meta, data, s.catalog)
	default:
		return Report{}, fmt.Errorf("%w: %q", ErrUnsupportedType, q.Type)
	}
	if err != nil {
		return Report{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Report{}, fmt.Errorf("reports: commit read tx: %w", err)
	}
	return report, nil
}

func loadReportData(ctx context.Context, q *db.Queries, walletID, currency, timezone string, w window) (reportData, error) {
	var out reportData

	leaseRows, err := q.ListReportLeasesForWallet(ctx, walletID)
	if err != nil {
		return reportData{}, fmt.Errorf("reports: list leases: %w", err)
	}
	for _, row := range leaseRows {
		l := leaseInfo{
			ID:          row.ID,
			State:       row.State,
			SLAStatus:   row.SlaStatus,
			CreatedAt:   reportTime(row.CreatedAt),
			PeriodStart: reportTime(row.PeriodStart),
			PeriodEnd:   reportTime(row.PeriodEnd),
		}
		if strings.TrimSpace(row.ContractBody) != "" && row.ContractBody != "{}" {
			var c contract.Contract
			if err := json.Unmarshal([]byte(row.ContractBody), &c); err == nil && c.ContractID != "" {
				l.Model = c.Workload.Model
				l.NodeClass = c.Parties.Lessor.NodeClass
				l.RecipeID = c.Workload.RecipeID
				l.BenchmarkID = c.Workload.BenchmarkID
				l.UptimeTarget = c.SLA.UptimeTarget.String()
				if c.SLA.Latency.NetworkRTTP95Ms != nil {
					l.LatencyTargetMs = c.SLA.Latency.NetworkRTTP95Ms.String()
				}
				l.TOUEnabled = c.Pricing.Rental.TimeOfUse.Enabled
				l.TOUScheduleRef = c.Pricing.Rental.TimeOfUse.ScheduleRef
			}
		}
		out.leases = append(out.leases, l)
	}

	chargeKinds, err := q.SumWalletChargesByKind(ctx, db.SumWalletChargesByKindParams{
		WalletID: walletID, Currency: currency,
		WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum charges: %w", err)
	}
	for _, row := range chargeKinds {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return reportData{}, err
		}
		out.chargeTotals = append(out.chargeTotals, chargeAgg{
			Kind: row.Kind, Amount: amt, Count: row.ChargeCount, MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	chargeLeases, err := q.SumWalletChargesByLease(ctx, db.SumWalletChargesByLeaseParams{
		WalletID: walletID, Currency: currency,
		WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum charges by lease: %w", err)
	}
	for _, row := range chargeLeases {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return reportData{}, err
		}
		out.chargeByLease = append(out.chargeByLease, leaseChargeAgg{
			LeaseID: row.LeaseID.String, Kind: row.Kind, Amount: amt, Count: row.ChargeCount,
			MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	credits, err := q.ListWalletCreditsInWindow(ctx, db.ListWalletCreditsInWindowParams{
		WalletID: walletID, Currency: currency,
		WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: list credits: %w", err)
	}
	for _, row := range credits {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return reportData{}, err
		}
		out.credits = append(out.credits, creditRow{
			ChargeID: row.ID, LeaseID: row.LeaseID.String, Amount: amt,
			WindowStart: reportTime(row.WindowStart), WindowEnd: reportTime(row.WindowEnd),
			LedgerSeq: row.LedgerSeq,
		})
	}

	usageRows, err := q.SumWalletUsageTokensForReport(ctx, db.SumWalletUsageTokensForReportParams{
		WalletID: walletID, WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum usage tokens: %w", err)
	}
	for _, row := range usageRows {
		if !row.LeaseID.Valid || strings.TrimSpace(row.LeaseID.String) == "" {
			continue
		}
		out.usageByLease = append(out.usageByLease, usageLeaseAgg{
			LeaseID: row.LeaseID.String, Model: row.Model,
			TokensIn: row.TokensIn, TokensOut: row.TokensOut, TokensCache: row.TokensCache,
			Batches: row.Batches, PendingBatches: row.PendingBatches,
		})
	}

	usageHours, err := q.SumWalletUsageTokensByLeaseLocalHour(ctx, db.SumWalletUsageTokensByLeaseLocalHourParams{
		Timezone: timezone, WalletID: walletID,
		WindowFrom: reportTS(w.From), WindowTo: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum usage by local hour: %w", err)
	}
	for _, row := range usageHours {
		if !row.LeaseID.Valid || strings.TrimSpace(row.LeaseID.String) == "" {
			continue
		}
		out.usageByLeaseHour = append(out.usageByLeaseHour, usageHourAgg{
			LeaseID: row.LeaseID.String, LocalHour: int(row.LocalHour),
			TokensIn: row.TokensIn, TokensOut: row.TokensOut, TokensCache: row.TokensCache,
		})
	}

	// Flow contract rows (B1-08, DESIGN §6.1): wallet-scoped through
	// contracts.wallet_id, keyed by contract_id.
	contractKinds, err := q.SumWalletContractChargesByKind(ctx, db.SumWalletContractChargesByKindParams{
		WalletID: walletID, Currency: currency,
		WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum contract charges: %w", err)
	}
	for _, row := range contractKinds {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return reportData{}, err
		}
		out.contractChargesByKind = append(out.contractChargesByKind, contractChargeAgg{
			Kind: row.Kind, Amount: amt, Count: row.ChargeCount, MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	contractCharges, err := q.SumWalletContractChargesByContract(ctx, db.SumWalletContractChargesByContractParams{
		WalletID: walletID, Currency: currency,
		WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum contract charges by contract: %w", err)
	}
	for _, row := range contractCharges {
		if !row.ContractID.Valid || strings.TrimSpace(row.ContractID.String) == "" {
			continue
		}
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return reportData{}, err
		}
		out.contractChargesByContract = append(out.contractChargesByContract, contractChargeAgg{
			ContractID: row.ContractID.String, Kind: row.Kind, Model: row.Model,
			Amount: amt, Count: row.ChargeCount, MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	contractTokens, err := q.SumWalletContractUsageTokens(ctx, db.SumWalletContractUsageTokensParams{
		WalletID: walletID, WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: sum contract usage tokens: %w", err)
	}
	for _, row := range contractTokens {
		if !row.ContractID.Valid || strings.TrimSpace(row.ContractID.String) == "" {
			continue
		}
		out.usageByContract = append(out.usageByContract, usageContractAgg{
			ContractID: row.ContractID.String, Model: row.Model,
			TokensIn: row.TokensIn, TokensOut: row.TokensOut, TokensCache: row.TokensCache,
			Batches: row.Batches, PendingBatches: row.PendingBatches,
		})
	}

	samples, err := q.ListWalletSlaSamplesInWindow(ctx, db.ListWalletSlaSamplesInWindowParams{
		WalletID: walletID, At: reportTS(w.From), At_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: list sla samples: %w", err)
	}
	for _, row := range samples {
		s := slaSampleRow{
			LeaseID: row.LeaseID, At: reportTime(row.At), Source: row.Source,
			Up: row.Up, HasRTT: row.HasRtt,
		}
		if row.HasRtt {
			rtt, err := parseDecimal(row.RttMs)
			if err != nil {
				return reportData{}, err
			}
			s.RTT = rtt
		}
		out.slaSamples = append(out.slaSamples, s)
	}

	dupes, err := q.ListWalletDuplicateChargeGroups(ctx, db.ListWalletDuplicateChargeGroupsParams{
		WalletID: walletID, WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: list duplicate charges: %w", err)
	}
	for _, row := range dupes {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return reportData{}, err
		}
		out.duplicates = append(out.duplicates, duplicateChargeRow{
			LeaseID: row.LeaseID.String, Kind: row.Kind, Amount: amt, Currency: row.Currency,
			WindowStart: reportTime(row.WindowStart), Count: row.ChargeCount,
			MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	failed, err := q.ListWalletFailedConfirmationsInWindow(ctx, db.ListWalletFailedConfirmationsInWindowParams{
		WalletID: walletID, CreatedAt: reportTS(w.From), CreatedAt_2: reportTS(w.To),
	})
	if err != nil {
		return reportData{}, fmt.Errorf("reports: list failed confirmations: %w", err)
	}
	for _, row := range failed {
		out.failedConfirmations = append(out.failedConfirmations, failedConfirmationRow{
			ID: row.ID, AgentID: row.AgentID, Kind: row.Kind, Status: row.Status,
			CreatedAt: reportTime(row.CreatedAt), Deadline: reportTime(row.Deadline),
		})
	}

	keys, err := q.ListWalletEndpointKeysForReport(ctx, walletID)
	if err != nil {
		return reportData{}, fmt.Errorf("reports: list endpoint keys: %w", err)
	}
	for _, row := range keys {
		ek := endpointKeyRow{
			ID: row.ID, LeaseID: row.LeaseID.String, Last4: row.Last4,
			CreatedAt: reportTime(row.CreatedAt),
		}
		if row.ExpiresAt.Valid {
			t := reportTime(row.ExpiresAt)
			ek.ExpiresAt = &t
		}
		if row.RevokedAt.Valid {
			t := reportTime(row.RevokedAt)
			ek.RevokedAt = &t
		}
		out.endpointKeys = append(out.endpointKeys, ek)
	}
	return out, nil
}

func reportTS(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func reportTime(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func parseDecimal(s string) (decimal.Decimal, error) {
	d, err := decimal.NewFromString(strings.TrimSpace(s))
	if err != nil {
		return decimal.Zero, fmt.Errorf("%w: invalid decimal in report data", ErrInvalidInput)
	}
	return d, nil
}
