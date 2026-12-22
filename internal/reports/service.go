package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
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

// Config configures the reports service clock and the B4-03 market-data
// freshness bound.
type Config struct {
	Now func() time.Time
	// MarketDataMaxAgeDays (B4-03, MARKET_DATA_MAX_AGE_DAYS, default 90 —
	// applied at the cmd/api entry point) bounds the official-API baseline
	// of the comparison report: the newest market_price_refs entry is used
	// only when its as_of is within the bound; a stale or missing entry
	// omits the baseline section with a note (never a silent mix of
	// vintages, IMPLEMENTATION.md §6.19). Must be positive.
	MarketDataMaxAgeDays int
}

// Service builds wallet-scoped reports from the control-plane database.
type Service struct {
	db                   DB
	catalog              *pricing.Catalog
	now                  func() time.Time
	marketDataMaxAgeDays int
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
	if cfg.MarketDataMaxAgeDays <= 0 {
		return nil, fmt.Errorf("%w: MarketDataMaxAgeDays must be positive (MARKET_DATA_MAX_AGE_DAYS)", ErrInvalidInput)
	}
	return &Service{
		db: database, catalog: catalog, now: cfg.Now,
		marketDataMaxAgeDays: cfg.MarketDataMaxAgeDays,
	}, nil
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
	// B3-08: additive grouping. Only the usage and cost reports support
	// ?group_by=lessor; any other combination is a 400, and an unknown
	// group_by value is a 400 (never silently ignored).
	q.GroupBy = strings.TrimSpace(q.GroupBy)
	switch q.GroupBy {
	case "":
	case GroupByLessor:
		if q.Type != TypeUsage && q.Type != TypeCost {
			return Report{}, fmt.Errorf("%w: group_by=%s is supported by the usage and cost reports only", ErrInvalidInput, q.GroupBy)
		}
	default:
		return Report{}, fmt.Errorf("%w: unknown group_by %q", ErrInvalidInput, q.GroupBy)
	}
	// B4-03: the comparison report is scoped to one model (required — a
	// missing model is a 400 input error, checked pre-DB like every other
	// input validation) and to the wallet's region (an explicit ?region=
	// that differs from the wallet's region is a 422 REGION_MISMATCH — the
	// wallet figures are wallet-scoped and hard rule 10 keeps them in one
	// region; the detail is generic, no oracle).
	q.Region = strings.TrimSpace(q.Region)
	q.Model = strings.TrimSpace(q.Model)
	if q.Type == TypeComparison && q.Model == "" {
		return Report{}, fmt.Errorf("%w: model is required for the comparison report", ErrInvalidInput)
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
	region := wallet.RegionID
	if q.Type == TypeComparison && q.Region != "" && q.Region != region {
		return Report{}, ErrRegionMismatch
	}
	tz, err := qdb.GetRegionTimezone(ctx, region)
	if err != nil {
		return Report{}, fmt.Errorf("reports: load region timezone: %w", err)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Report{}, fmt.Errorf("reports: load timezone %q: %w", tz, err)
	}
	// B4-03: the comparison report always covers the CURRENT local month
	// (the C-3 month-to-date basis of reports/summary) — the endpoint takes
	// no from/to, and any passed values are ignored by construction.
	if q.Type == TypeComparison {
		w, err := resolveWindow(q.Type, now, loc, "", "")
		if err != nil {
			return Report{}, err
		}
		meta := buildMeta{
			Region: region, Currency: wallet.Currency, Timezone: tz,
			Window: w, Now: now,
		}
		comp, err := loadComparisonData(ctx, qdb, wallet.ID, wallet.Currency, region, q.Model, now, w.From, w.To)
		if err != nil {
			return Report{}, err
		}
		report, err := BuildComparison(meta, comp, s.catalog, s.marketDataMaxAgeDays)
		if err != nil {
			return Report{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Report{}, fmt.Errorf("reports: commit read tx: %w", err)
		}
		report.clockBounds = clockBoundsFor(q.Type, w, "", "")
		return report, nil
	}
	w, err := resolveWindow(q.Type, now, loc, q.From, q.To)
	if err != nil {
		return Report{}, err
	}
	// B3-08: owner-attributed report rows are loaded for the usage and cost
	// reports (the additive per-owner lines are present with or without
	// ?group_by=lessor); all other report types keep loading nothing new.
	lessorData := q.Type == TypeUsage || q.Type == TypeCost
	data, err := loadReportData(ctx, qdb, wallet.ID, wallet.Currency, tz, w, lessorData)
	if err != nil {
		return Report{}, err
	}
	meta := buildMeta{
		Region: region, Currency: wallet.Currency, Timezone: tz,
		Window: w, Now: now, GroupByLessor: q.GroupBy == GroupByLessor,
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
	report.clockBounds = clockBoundsFor(q.Type, w, q.From, q.To)
	return report, nil
}

func loadReportData(ctx context.Context, q *db.Queries, walletID, currency, timezone string, w window, lessorData bool) (reportData, error) {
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

	// Owner-attributed rows (B3-08, DESIGN §6.1): loaded only for the usage
	// and cost reports, and only for nodes with a node owner — every query
	// filters n.owner_id IS NOT NULL, so a wallet whose rows are all on
	// platform nodes (or pre-B3 rows) gets no rows and the output stays
	// byte-identical.
	if lessorData {
		lessorCharges, err := q.SumWalletLessorLeaseCharges(ctx, db.SumWalletLessorLeaseChargesParams{
			WalletID: walletID, Currency: currency,
			WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
		})
		if err != nil {
			return reportData{}, fmt.Errorf("reports: sum lessor lease charges: %w", err)
		}
		for _, row := range lessorCharges {
			if !row.OwnerID.Valid || strings.TrimSpace(row.OwnerID.String) == "" {
				continue
			}
			amt, err := parseDecimal(row.Amount)
			if err != nil {
				return reportData{}, err
			}
			out.lessorChargesByOwner = append(out.lessorChargesByOwner, lessorChargeAgg{
				OwnerID: row.OwnerID.String, Kind: row.Kind, Amount: amt, Count: row.ChargeCount,
				MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
			})
		}

		lessorContractCharges, err := q.SumWalletLessorContractCharges(ctx, db.SumWalletLessorContractChargesParams{
			WalletID: walletID, Currency: currency,
			WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
		})
		if err != nil {
			return reportData{}, fmt.Errorf("reports: sum lessor contract charges: %w", err)
		}
		for _, row := range lessorContractCharges {
			if !row.OwnerID.Valid || strings.TrimSpace(row.OwnerID.String) == "" {
				continue
			}
			amt, err := parseDecimal(row.Amount)
			if err != nil {
				return reportData{}, err
			}
			out.lessorChargesByOwner = append(out.lessorChargesByOwner, lessorChargeAgg{
				OwnerID: row.OwnerID.String, Kind: row.Kind, Amount: amt, Count: row.ChargeCount,
				MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
			})
		}

		lessorLeaseTokens, err := q.SumWalletLessorLeaseTokens(ctx, db.SumWalletLessorLeaseTokensParams{
			WalletID: walletID, WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
		})
		if err != nil {
			return reportData{}, fmt.Errorf("reports: sum lessor lease tokens: %w", err)
		}
		for _, row := range lessorLeaseTokens {
			if !row.OwnerID.Valid || strings.TrimSpace(row.OwnerID.String) == "" {
				continue
			}
			out.lessorTokensByOwner = append(out.lessorTokensByOwner, lessorTokenAgg{
				OwnerID:  row.OwnerID.String,
				TokensIn: row.TokensIn, TokensOut: row.TokensOut, TokensCache: row.TokensCache,
				Batches: row.Batches, PendingBatches: row.PendingBatches,
			})
		}

		lessorContractTokens, err := q.SumWalletLessorContractTokens(ctx, db.SumWalletLessorContractTokensParams{
			WalletID: walletID, WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
		})
		if err != nil {
			return reportData{}, fmt.Errorf("reports: sum lessor contract tokens: %w", err)
		}
		for _, row := range lessorContractTokens {
			if !row.OwnerID.Valid || strings.TrimSpace(row.OwnerID.String) == "" {
				continue
			}
			out.lessorTokensByOwner = append(out.lessorTokensByOwner, lessorTokenAgg{
				OwnerID:  row.OwnerID.String,
				TokensIn: row.TokensIn, TokensOut: row.TokensOut, TokensCache: row.TokensCache,
				Batches: row.Batches, PendingBatches: row.PendingBatches,
			})
		}

		leaseOwners, err := q.ListWalletLeaseNodeOwners(ctx, db.ListWalletLeaseNodeOwnersParams{
			WalletID: walletID, CreatedAt: reportTS(w.From), CreatedAt_2: reportTS(w.To),
		})
		if err != nil {
			return reportData{}, fmt.Errorf("reports: list lease node owners: %w", err)
		}
		for _, row := range leaseOwners {
			if !row.OwnerID.Valid || strings.TrimSpace(row.OwnerID.String) == "" {
				continue
			}
			out.lessorLeaseOwners = append(out.lessorLeaseOwners, lessorLeaseOwner{
				LeaseID: row.LeaseID, OwnerID: row.OwnerID.String,
			})
		}

		contractOwners, err := q.ListWalletContractBatchOwners(ctx, db.ListWalletContractBatchOwnersParams{
			WalletID: walletID, WindowStart: reportTS(w.From), WindowStart_2: reportTS(w.To),
		})
		if err != nil {
			return reportData{}, fmt.Errorf("reports: list contract batch owners: %w", err)
		}
		for _, row := range contractOwners {
			if !row.OwnerID.Valid || strings.TrimSpace(row.OwnerID.String) == "" {
				continue
			}
			out.lessorContractOwners = append(out.lessorContractOwners, lessorContractOwner{
				ContractID: row.ContractID, OwnerID: row.OwnerID.String,
			})
		}

		// Display names (hard rule 7: untrusted in the builder). Owners are
		// the union of every owner id seen above.
		ownerIDs := make(map[string]bool)
		for _, row := range out.lessorChargesByOwner {
			ownerIDs[row.OwnerID] = true
		}
		for _, row := range out.lessorTokensByOwner {
			ownerIDs[row.OwnerID] = true
		}
		for _, row := range out.lessorLeaseOwners {
			ownerIDs[row.OwnerID] = true
		}
		for _, row := range out.lessorContractOwners {
			ownerIDs[row.OwnerID] = true
		}
		if len(ownerIDs) > 0 {
			ids := make([]string, 0, len(ownerIDs))
			for id := range ownerIDs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			names, err := q.ListLessorDisplayNames(ctx, ids)
			if err != nil {
				return reportData{}, fmt.Errorf("reports: list lessor display names: %w", err)
			}
			out.lessorDisplayNames = make(map[string]string, len(names))
			for _, row := range names {
				out.lessorDisplayNames[row.UserID] = row.DisplayName
			}
		}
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
