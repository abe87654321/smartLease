// Package account is the customer account console read model
// (docs/CUSTOMER-CONSOLE-BUILD.md C2-02). It is read-only: every page runs in
// one repeatable-read, read-only transaction and starts from the authenticated
// user's wallet (user-scoped, region- and currency-isolated). Money is exact
// decimal via money.Amount; no floats.
package account

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
)

var (
	// ErrInvalidInput is returned for malformed month/filter/pagination input.
	ErrInvalidInput = errors.New("account: invalid input")
	// ErrWalletNotFound is the no-oracle error for a missing or foreign wallet.
	ErrWalletNotFound = errors.New("account: wallet not found")
	// ErrBalanceMismatch is returned when the statement balance check fails
	// (balance_now != wallet balance + held, or the equation does not add up).
	ErrBalanceMismatch = errors.New("account: wallet balance does not match the ledger")
)

// DB is the database handle required by the account read model.
type DB interface {
	db.DBTX
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
}

// Config configures the account service clock.
type Config struct {
	Now func() time.Time
}

// Service builds wallet-scoped Billing/Statement read models.
type Service struct {
	db  DB
	now func() time.Time
}

// NewService validates dependencies and builds the account service.
func NewService(database DB, cfg Config) (*Service, error) {
	if database == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{db: database, now: cfg.Now}, nil
}

// Wallet is the wallet snapshot carried by Month/Statement views.
type Wallet struct {
	ID        string
	UserID    string
	Region    string
	Currency  string
	Available string
	Held      string
}

// Entry is one ledger-dated money movement in the account console.
type Entry struct {
	ID           string
	Kind         string
	Amount       string
	Currency     string
	LedgerSeq    int64
	LedgerRegion string
	BookedAt     time.Time
	LeaseID      string
	ContractID   string
	Model        string
	TokensIn     int64
	TokensOut    int64
	TokensCache  int64
}

// EntryFilter selects the entries shown on the Billing page.
type EntryFilter string

const (
	FilterAll     EntryFilter = ""
	FilterCharges EntryFilter = "charges"
	FilterTopups  EntryFilter = "topups"
	FilterCredits EntryFilter = "credits"
)

// EntriesOption tweaks the Entries view (filter/pagination).
type EntriesOption func(*entriesOptions)

type entriesOptions struct {
	filter EntryFilter
	limit  int
	offset int
}

// WithFilter selects charges, top-ups or credits.
func WithFilter(f EntryFilter) EntriesOption {
	return func(o *entriesOptions) { o.filter = f }
}

// WithLimit caps the returned entries (0 = all).
func WithLimit(limit int) EntriesOption {
	return func(o *entriesOptions) { o.limit = limit }
}

// WithOffset skips entries for pagination.
func WithOffset(offset int) EntriesOption {
	return func(o *entriesOptions) { o.offset = offset }
}

// Month is the Billing/Statement read model for one local month.
type Month struct {
	Month          string
	Wallet         Wallet
	Region         string
	Currency       string
	Timezone       string
	From           time.Time
	To             time.Time
	OpenedAt       time.Time
	Entries        []Entry
	Topups         string
	Charges        string
	Credits        string
	Spent          string
	OpeningBalance string
	ClosingBalance string
	TokensIn       int64
	TokensOut      int64
	TokensCache    int64
}

// Statement is a monthly statement view (same totals as Month).
type Statement struct {
	Month
	Number string
}

// StatementMonths returns the full local months for which a statement is
// available (newest first), per the build rule: every full month after the
// wallet's opening row appears at 01:00 local time on the first day of the
// following month.
func (s *Service) StatementMonths(ctx context.Context, userID, walletID string) ([]string, error) {
	userID = strings.TrimSpace(userID)
	walletID = strings.TrimSpace(walletID)
	if userID == "" || walletID == "" {
		return nil, ErrWalletNotFound
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("account: begin read tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	walletRow, err := q.GetWalletForUser(ctx, db.GetWalletForUserParams{ID: walletID, UserID: userID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrWalletNotFound
		}
		return nil, fmt.Errorf("account: load wallet: %w", err)
	}
	tz, err := q.GetRegionTimezone(ctx, walletRow.RegionID)
	if err != nil {
		return nil, fmt.Errorf("account: load region timezone: %w", err)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("account: load timezone %q: %w", tz, err)
	}
	opening, err := q.GetAccountOpeningRow(ctx, db.GetAccountOpeningRowParams{
		WalletID: walletRow.ID, RegionID: walletRow.RegionID,
	})
	if err != nil {
		return nil, fmt.Errorf("account: load opening row: %w", err)
	}
	var openedAt time.Time
	if opening.CreatedAt.Valid {
		openedAt = opening.CreatedAt.Time.UTC()
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("account: commit read tx: %w", err)
	}
	return statementMonthsFor(openedAt, s.now(), loc), nil
}

// statementMonthsFor computes the available full statement months for one
// wallet; the opening month itself is never a full month. A month becomes
// available at 01:00 local time on the first day of the following month.
func statementMonthsFor(openedAt, now time.Time, loc *time.Location) []string {
	if loc == nil {
		loc = time.UTC
	}
	openedLocal := openedAt.In(loc)
	first := time.Date(openedLocal.Year(), openedLocal.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, 1, 0)
	nowLocal := now.In(loc)
	var months []string
	for cur := first; ; cur = cur.AddDate(0, 1, 0) {
		next := cur.AddDate(0, 1, 0)
		availableAt := time.Date(next.Year(), next.Month(), 1, 1, 0, 0, 0, loc)
		if nowLocal.Before(availableAt) {
			break
		}
		months = append(months, cur.Format("2006-01"))
	}
	for i, j := 0, len(months)-1; i < j; i, j = i+1, j-1 {
		months[i], months[j] = months[j], months[i]
	}
	return months
}

// Month builds the month view for one wallet. month is YYYY-MM in the
// wallet's region timezone; empty means the current local month.
func (s *Service) Month(ctx context.Context, userID, walletID, month string) (Month, error) {
	return s.load(ctx, userID, walletID, month, false)
}

// Entries returns the same month totals with the entries filtered/paged.
func (s *Service) Entries(ctx context.Context, userID, walletID, month string, opts ...EntriesOption) (Month, error) {
	var o entriesOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.limit < 0 || o.offset < 0 {
		return Month{}, fmt.Errorf("%w: limit/offset must be non-negative", ErrInvalidInput)
	}
	switch o.filter {
	case FilterAll, FilterCharges, FilterTopups, FilterCredits:
	default:
		return Month{}, fmt.Errorf("%w: unknown entry filter %q", ErrInvalidInput, o.filter)
	}
	m, err := s.load(ctx, userID, walletID, month, false)
	if err != nil {
		return Month{}, err
	}
	filtered := make([]Entry, 0, len(m.Entries))
	for _, e := range m.Entries {
		if matchesFilter(e.Kind, o.filter) {
			filtered = append(filtered, e)
		}
	}
	if o.offset > len(filtered) {
		o.offset = len(filtered)
	}
	filtered = filtered[o.offset:]
	if o.limit > 0 && len(filtered) > o.limit {
		filtered = filtered[:o.limit]
	}
	m.Entries = filtered
	return m, nil
}

// Statement builds the statement for one full local month and verifies the
// Appendix B2 balance invariant inside the same read snapshot. It refuses with
// ErrBalanceMismatch when balance_now != wallets.balance + wallets.held or the
// opening + topups - charges + credits = closing equation does not hold.
func (s *Service) Statement(ctx context.Context, userID, walletID, month string) (Statement, error) {
	m, err := s.load(ctx, userID, walletID, month, true)
	if err != nil {
		return Statement{}, err
	}
	return Statement{Month: m, Number: m.Region + "/" + m.Month + "/" + m.Wallet.ID}, nil
}

func matchesFilter(kind string, filter EntryFilter) bool {
	switch filter {
	case FilterAll:
		return true
	case FilterCharges:
		return kind == "rental_hour" || kind == "usage" || kind == "plan_purchase"
	case FilterTopups:
		return kind == "topup"
	case FilterCredits:
		return kind == "credit" || kind == "refund"
	default:
		return false
	}
}

func (s *Service) load(ctx context.Context, userID, walletID, month string, checkBalance bool) (Month, error) {
	userID = strings.TrimSpace(userID)
	walletID = strings.TrimSpace(walletID)
	if userID == "" || walletID == "" {
		return Month{}, ErrWalletNotFound
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Month{}, fmt.Errorf("account: begin read tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	walletRow, err := q.GetWalletForUser(ctx, db.GetWalletForUserParams{ID: walletID, UserID: userID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Month{}, ErrWalletNotFound
		}
		return Month{}, fmt.Errorf("account: load wallet: %w", err)
	}
	tz, err := q.GetRegionTimezone(ctx, walletRow.RegionID)
	if err != nil {
		return Month{}, fmt.Errorf("account: load region timezone: %w", err)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Month{}, fmt.Errorf("account: load timezone %q: %w", tz, err)
	}
	monthLabel, from, to, err := s.resolveMonth(month, loc)
	if err != nil {
		return Month{}, err
	}
	currency := walletRow.Currency
	available, err := canonicalAmount(walletRow.Balance, currency)
	if err != nil {
		return Month{}, err
	}
	held, err := canonicalAmount(walletRow.Held, currency)
	if err != nil {
		return Month{}, err
	}
	m := Month{
		Month: monthLabel, Region: walletRow.RegionID, Currency: currency, Timezone: tz,
		From: from, To: to,
		Wallet: Wallet{
			ID: walletRow.ID, UserID: walletRow.UserID, Region: walletRow.RegionID,
			Currency: currency, Available: available, Held: held,
		},
	}

	rows, err := q.ListAccountEntriesForWallet(ctx, db.ListAccountEntriesForWalletParams{
		RegionID: walletRow.RegionID, WalletID: walletRow.ID, Currency: currency,
		FromAt: pgtype.Timestamptz{Time: from, Valid: true},
		ToAt:   pgtype.Timestamptz{Time: to, Valid: true},
	})
	if err != nil {
		return Month{}, fmt.Errorf("account: list entries: %w", err)
	}
	tokenRows, err := q.SumAccountTokensInWindow(ctx, db.SumAccountTokensInWindowParams{
		RegionID: walletRow.RegionID, WalletID: walletRow.ID, Currency: currency,
		FromAt: pgtype.Timestamptz{Time: from, Valid: true},
		ToAt:   pgtype.Timestamptz{Time: to, Valid: true},
	})
	if err != nil {
		return Month{}, fmt.Errorf("account: sum tokens: %w", err)
	}
	tokensByCharge := make(map[string]db.SumAccountTokensInWindowRow, len(tokenRows))
	for _, tr := range tokenRows {
		if tr.ChargeID.Valid {
			tokensByCharge[tr.ChargeID.String] = tr
		}
		m.TokensIn += tr.TokensIn
		m.TokensOut += tr.TokensOut
		m.TokensCache += tr.TokensCache
	}
	entries := make([]Entry, 0, len(rows))
	charges, credits, topups, err := zeroAmount(currency)
	if err != nil {
		return Month{}, err
	}
	for _, row := range rows {
		amt, err := money.Parse(row.Amount, currency)
		if err != nil {
			return Month{}, fmt.Errorf("account: entry amount: %w", err)
		}
		entry := Entry{
			ID: row.ID, Kind: row.Kind, Amount: amt.ValueString(), Currency: row.Currency,
			LedgerSeq: row.LedgerSeq, LedgerRegion: walletRow.RegionID,
			LeaseID: row.LeaseID, ContractID: row.ContractID, Model: row.Model,
		}
		if row.BookedAt.Valid {
			entry.BookedAt = row.BookedAt.Time.UTC()
		}
		if tr, ok := tokensByCharge[row.ID]; ok {
			entry.TokensIn, entry.TokensOut, entry.TokensCache = tr.TokensIn, tr.TokensOut, tr.TokensCache
		}
		switch row.Kind {
		case "topup":
			topups, err = topups.Add(amt)
		case "credit", "refund":
			credits, err = credits.Add(amt)
		default:
			charges, err = charges.Add(amt)
		}
		if err != nil {
			return Month{}, err
		}
		entries = append(entries, entry)
	}
	m.Entries = entries
	spent, err := charges.Sub(credits)
	if err != nil {
		return Month{}, err
	}
	m.Charges, m.Credits, m.Topups, m.Spent = charges.ValueString(), credits.ValueString(), topups.ValueString(), spent.ValueString()

	balFrom, err := q.GetAccountBalanceAtWallet(ctx, db.GetAccountBalanceAtWalletParams{
		At:       pgtype.Timestamptz{Time: from, Valid: true},
		WalletID: walletRow.ID, RegionID: walletRow.RegionID, Currency: currency,
	})
	if err != nil {
		return Month{}, fmt.Errorf("account: opening balance: %w", err)
	}
	balTo, err := q.GetAccountBalanceAtWallet(ctx, db.GetAccountBalanceAtWalletParams{
		At:       pgtype.Timestamptz{Time: to, Valid: true},
		WalletID: walletRow.ID, RegionID: walletRow.RegionID, Currency: currency,
	})
	if err != nil {
		return Month{}, fmt.Errorf("account: closing balance: %w", err)
	}
	opening, err := canonicalAmount(balFrom.BalanceAt, currency)
	if err != nil {
		return Month{}, err
	}
	closing, err := canonicalAmount(balTo.BalanceAt, currency)
	if err != nil {
		return Month{}, err
	}
	m.OpeningBalance, m.ClosingBalance = opening, closing
	if balTo.OpenedAt.Valid {
		m.OpenedAt = balTo.OpenedAt.Time.UTC()
	}
	if checkBalance {
		walletTotal, err := money.Parse(walletRow.Balance, currency)
		if err != nil {
			return Month{}, err
		}
		heldAmt, err := money.Parse(walletRow.Held, currency)
		if err != nil {
			return Month{}, err
		}
		walletTotal, err = walletTotal.Add(heldAmt)
		if err != nil {
			return Month{}, err
		}
		nowAmt, err := money.Parse(balTo.BalanceNow, currency)
		if err != nil {
			return Month{}, err
		}
		// §4.5: the wallet and the ledger must agree right now before any
		// statement is shown.
		if cmp, err := walletTotal.Cmp(nowAmt); err != nil || cmp != 0 {
			return Month{}, ErrBalanceMismatch
		}
		openAmt, _ := money.Parse(opening, currency)
		chargeAmt, _ := money.Parse(m.Charges, currency)
		creditAmt, _ := money.Parse(m.Credits, currency)
		topupAmt, _ := money.Parse(m.Topups, currency)
		expected, err := openAmt.Add(topupAmt)
		if err == nil {
			expected, err = expected.Sub(chargeAmt)
		}
		if err == nil {
			expected, err = expected.Add(creditAmt)
		}
		if err != nil {
			return Month{}, err
		}
		// The statement equation closes against the balance at the END of the
		// statement month (balTo.BalanceAt), not the current wallet total:
		// later activity is legitimately in the wallet but belongs to a later
		// statement.
		closingAmt, err := money.Parse(closing, currency)
		if err != nil {
			return Month{}, err
		}
		if cmp, err := expected.Cmp(closingAmt); err != nil || cmp != 0 {
			return Month{}, ErrBalanceMismatch
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Month{}, fmt.Errorf("account: commit read tx: %w", err)
	}
	return m, nil
}

func (s *Service) resolveMonth(month string, loc *time.Location) (string, time.Time, time.Time, error) {
	if month == "" {
		month = s.now().In(loc).Format("2006-01")
	}
	parsed, err := time.ParseInLocation("2006-01", month, loc)
	if err != nil || parsed.Format("2006-01") != month {
		return "", time.Time{}, time.Time{}, fmt.Errorf("%w: month must be YYYY-MM", ErrInvalidInput)
	}
	year, mon, _ := parsed.Date()
	from := time.Date(year, mon, 1, 0, 0, 0, 0, loc).UTC()
	to := time.Date(year, mon+1, 1, 0, 0, 0, 0, loc).UTC()
	return month, from, to, nil
}

func canonicalAmount(raw, currency string) (string, error) {
	amt, err := money.Parse(raw, currency)
	if err != nil {
		return "", fmt.Errorf("account: invalid money amount: %w", err)
	}
	return amt.ValueString(), nil
}

func zeroAmount(currency string) (money.Amount, money.Amount, money.Amount, error) {
	z, err := money.Parse("0", currency)
	if err != nil {
		return money.Amount{}, money.Amount{}, money.Amount{}, err
	}
	return z, z, z, nil
}
