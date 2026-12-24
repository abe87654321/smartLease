package approval

// Customer account console C2-03: Billing page + CSV export
// (docs/CUSTOMER-CONSOLE-BUILD.md §4.4/§7 C2-03).

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

const accountBillingPageSize = 50

type accountBillingView struct {
	CSRF             string
	Active           string
	Wallets          []AccountWallet
	SelectedWalletID string
	HasWallets       bool
	Billing          AccountBilling
	Currency         string
	View             string
	Filter           string
	Page             int
	TotalPages       int
	PrevURL          string
	NextURL          string
	TableURL         string
	ChartURL         string
	CSVURL           string
	Days             []billingDayView
	HasPlans         bool
	Lines            []billingLineView
	Entries          []billingEntryView
	HasEntries       bool
	Statements       []string
}

type billingDayView struct {
	Day       string
	DayLabel  string
	Rental    string
	Usage     string
	Plans     string
	Total     string
	BarX      int
	BarW      int
	LabelX    int
	RentalY   int
	RentalH   int
	UsageY    int
	UsageH    int
	PlansY    int
	PlansH    int
	ChartBase int
}

type billingLineView struct {
	Label       string
	Model       string
	Quantity    string
	Rate        string
	Amount      string
	Detail      string
	TokensIn    int64
	TokensCache int64
	UncachedIn  int64
	TokensOut   int64
	IsUsage     bool
}

type billingEntryView struct {
	Ledger   string
	Date     string
	Kind     string
	Item     string
	Amount   string
	Currency string
	Detail   string
	IsGroup  bool
}

type paidGroup struct {
	kind   string
	model  string
	amount decimal.Decimal
	count  int64
	tIn    int64
	tOut   int64
	tCache int64
}

func accountBillingError(w http.ResponseWriter, h *Handler, err error) bool {
	switch {
	case errors.Is(err, ErrConsoleNotFound):
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "Wallet not found."})
		return true
	case errors.Is(err, ErrConsoleInvalid):
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid request", Message: "The month must be YYYY-MM."})
		return true
	default:
		h.serverError(w)
		return true
	}
}

func (h *Handler) handleAccountBilling(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	wallets, err := h.account.AccountWallets(r.Context(), s.UserID)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	view := accountBillingView{
		CSRF: s.CSRF, Active: "billing", Wallets: wallets, HasWallets: len(wallets) > 0,
		View: "chart", Filter: "everything", Page: 1, TotalPages: 1,
	}
	if len(wallets) == 0 {
		h.render(w, http.StatusOK, "account_billing.html", view)
		return
	}
	walletID := strings.TrimSpace(r.URL.Query().Get("wallet"))
	if walletID == "" {
		walletID = wallets[0].ID
	}
	found := false
	for _, wl := range wallets {
		if wl.ID == walletID {
			found = true
			break
		}
	}
	if !found {
		accountBillingError(w, h, ErrConsoleNotFound)
		return
	}
	view.SelectedWalletID = walletID
	month := strings.TrimSpace(r.URL.Query().Get("month"))
	filter := normalizeBillingFilter(r.URL.Query().Get("filter"))
	view.Filter = filter
	if strings.TrimSpace(r.URL.Query().Get("view")) == "table" {
		view.View = "table"
	}
	page, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page")))
	if page < 1 {
		page = 1
	}
	billing, err := h.account.AccountBilling(r.Context(), s.UserID, walletID, month)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	view.Billing = billing
	view.Currency = billing.Currency
	if billing.Wallet.ID != "" {
		view.SelectedWalletID = billing.Wallet.ID
	}
	view.Days = buildBillingDays(billing)
	for _, day := range view.Days {
		if parseDecimalAmount(day.Plans).IsPositive() {
			view.HasPlans = true
			break
		}
	}
	view.Lines = buildBillingLines(billing)
	view.CSVURL = "/account/billing.csv?wallet=" + url.QueryEscape(view.SelectedWalletID) + "&month=" + url.QueryEscape(billing.Month)
	view.TableURL = billingViewURL(view, "table")
	view.ChartURL = billingViewURL(view, "chart")

	all := append([]AccountEntry(nil), billing.Entries...)
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].LedgerSeq != all[j].LedgerSeq {
			return all[i].LedgerSeq > all[j].LedgerSeq
		}
		return all[i].ID > all[j].ID
	})
	filtered := make([]AccountEntry, 0, len(all))
	for _, e := range all {
		if entryMatchesBillingFilter(e.Kind, filter) {
			filtered = append(filtered, e)
		}
	}
	view.TotalPages = (len(filtered) + accountBillingPageSize - 1) / accountBillingPageSize
	if view.TotalPages < 1 {
		view.TotalPages = 1
	}
	if page > view.TotalPages {
		page = view.TotalPages
	}
	view.Page = page
	start := (page - 1) * accountBillingPageSize
	end := start + accountBillingPageSize
	if start > len(filtered) {
		start = len(filtered)
	}
	if end > len(filtered) {
		end = len(filtered)
	}
	pageEntries := filtered[start:end]
	view.Entries = buildBillingEntryViews(billing, pageEntries)
	view.HasEntries = len(filtered) > 0
	if months, merr := h.account.AccountStatementMonths(r.Context(), s.UserID, walletID); merr == nil {
		view.Statements = months
	}
	if page > 1 {
		view.PrevURL = billingPageURL(view, page-1)
	}
	if page < view.TotalPages {
		view.NextURL = billingPageURL(view, page+1)
	}
	h.render(w, http.StatusOK, "account_billing.html", view)
}

func (h *Handler) handleAccountBillingCSV(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	wallets, err := h.account.AccountWallets(r.Context(), s.UserID)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	if len(wallets) == 0 {
		accountBillingError(w, h, ErrConsoleNotFound)
		return
	}
	walletID := strings.TrimSpace(r.URL.Query().Get("wallet"))
	if walletID == "" {
		walletID = wallets[0].ID
	}
	found := false
	for _, wl := range wallets {
		if wl.ID == walletID {
			found = true
			break
		}
	}
	if !found {
		accountBillingError(w, h, ErrConsoleNotFound)
		return
	}
	month := strings.TrimSpace(r.URL.Query().Get("month"))
	billing, err := h.account.AccountBilling(r.Context(), s.UserID, walletID, month)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	entries := append([]AccountEntry(nil), billing.Entries...)
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].LedgerSeq != entries[j].LedgerSeq {
			return entries[i].LedgerSeq > entries[j].LedgerSeq
		}
		return entries[i].ID > entries[j].ID
	})
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"billing-%s-%s.csv\"", accountCSVFilename(walletID), accountCSVFilename(billing.Month)))
	w.Header().Set("Cache-Control", "no-store")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"date_utc", "kind", "item", "amount", "currency", "ledger_region", "ledger_seq"})
	for _, e := range entries {
		item := billingEntryItem(e)
		_ = cw.Write([]string{
			e.BookedAt.UTC().Format(time.RFC3339),
			csvTextCell(e.Kind),
			csvTextCell(item),
			e.Amount,
			csvTextCell(e.Currency),
			csvTextCell(e.LedgerRegion),
			strconv.FormatInt(e.LedgerSeq, 10),
		})
	}
	cw.Flush()
}

func accountCSVFilename(s string) string {
	var b strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "account"
	}
	return b.String()
}

// csvTextCell prefixes spreadsheet formula starters so text cells stay data.
// Amount cells are written raw (plain numbers).
func csvTextCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

func normalizeBillingFilter(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "charges":
		return "charges"
	case "topups", "top-ups":
		return "topups"
	case "credits":
		return "credits"
	default:
		return "everything"
	}
}

func entryMatchesBillingFilter(kind, filter string) bool {
	switch filter {
	case "charges":
		return kind == "rental_hour" || kind == "usage" || kind == "plan_purchase"
	case "topups":
		return kind == "topup"
	case "credits":
		return kind == "credit" || kind == "refund"
	default:
		return true
	}
}

func billingKindLabel(kind string) string {
	switch kind {
	case "rental_hour":
		return "Machine rental"
	case "usage":
		return "Token usage"
	case "plan_purchase":
		return "Prepaid plan"
	case "topup":
		return "Top-up"
	case "credit":
		return "Credit"
	case "refund":
		return "Refund"
	default:
		return kind
	}
}

func billingEntryItem(e AccountEntry) string {
	if strings.TrimSpace(e.Model) != "" {
		return e.Model
	}
	return billingKindLabel(e.Kind)
}

func billingViewURL(v accountBillingView, view string) string {
	q := url.Values{}
	q.Set("wallet", v.SelectedWalletID)
	if v.Billing.Month != "" {
		q.Set("month", v.Billing.Month)
	}
	q.Set("view", view)
	if v.Filter != "" {
		q.Set("filter", v.Filter)
	}
	return "/account/billing?" + q.Encode()
}

func billingPageURL(v accountBillingView, page int) string {
	q := url.Values{}
	q.Set("wallet", v.SelectedWalletID)
	if v.Billing.Month != "" {
		q.Set("month", v.Billing.Month)
	}
	if v.View != "" && v.View != "chart" {
		q.Set("view", v.View)
	}
	if v.Filter != "" && v.Filter != "everything" {
		q.Set("filter", v.Filter)
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	return "/account/billing?" + q.Encode()
}

func billingLocation(tz string) *time.Location {
	if tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc
		}
	}
	return time.UTC
}

func formatCurrencyDecimal(d decimal.Decimal, currency string) string {
	places := int32(2)
	if cur, err := money.ParseCurrency(currency); err == nil {
		if p, err := cur.Decimals(); err == nil {
			places = p
		}
	}
	return d.StringFixed(places)
}

func parseDecimalAmount(raw string) decimal.Decimal {
	d, err := decimal.NewFromString(strings.TrimSpace(raw))
	if err != nil {
		return decimal.Zero
	}
	return d
}

func buildBillingDays(billing AccountBilling) []billingDayView {
	loc := billingLocation(billing.Timezone)
	type sums struct{ rental, usage, plans decimal.Decimal }
	byDay := map[string]*sums{}
	for _, e := range billing.Entries {
		var key string
		switch e.Kind {
		case "rental_hour":
			key = "rental"
		case "usage":
			key = "usage"
		case "plan_purchase":
			key = "plans"
		default:
			continue
		}
		day := e.BookedAt.In(loc).Format("2006-01-02")
		s := byDay[day]
		if s == nil {
			s = &sums{}
			byDay[day] = s
		}
		amt := parseDecimalAmount(e.Amount)
		switch key {
		case "rental":
			s.rental = s.rental.Add(amt)
		case "usage":
			s.usage = s.usage.Add(amt)
		case "plans":
			s.plans = s.plans.Add(amt)
		}
	}
	days := make([]string, 0, len(byDay))
	for day := range byDay {
		days = append(days, day)
	}
	sort.Strings(days)
	maxTotal := decimal.Zero
	for _, day := range days {
		s := byDay[day]
		if t := s.rental.Add(s.usage).Add(s.plans); t.GreaterThan(maxTotal) {
			maxTotal = t
		}
	}
	const chartHeight = 160
	const baseY = 180
	const chartLeft = 24
	const chartRight = 16
	const chartWidth = 640
	const maxBarW = 46
	const minBarW = 6
	n := len(days)
	usable := chartWidth - chartLeft - chartRight
	slot := usable
	if n > 0 {
		slot = usable / n
	}
	barW := slot * 3 / 5
	if barW > maxBarW {
		barW = maxBarW
	}
	if barW < minBarW {
		barW = minBarW
	}
	out := make([]billingDayView, 0, len(days))
	for i, day := range days {
		s := byDay[day]
		total := s.rental.Add(s.usage).Add(s.plans)
		height := func(d decimal.Decimal) int {
			if !maxTotal.IsPositive() || !d.IsPositive() {
				return 0
			}
			h := d.Mul(decimal.NewFromInt(chartHeight)).Div(maxTotal).Round(0).IntPart()
			if h < 0 {
				return 0
			}
			if h > chartHeight {
				return chartHeight
			}
			return int(h)
		}
		rh, uh, ph := height(s.rental), height(s.usage), height(s.plans)
		label := day
		if len(day) >= 10 {
			label = day[5:]
			if n > 12 {
				label = day[8:10]
			}
		}
		x := chartLeft + i*slot + (slot-barW)/2
		view := billingDayView{
			Day: day, DayLabel: label,
			Rental: formatCurrencyDecimal(s.rental, billing.Currency),
			Usage:  formatCurrencyDecimal(s.usage, billing.Currency),
			Plans:  formatCurrencyDecimal(s.plans, billing.Currency),
			Total:  formatCurrencyDecimal(total, billing.Currency),
			BarX:   x, BarW: barW, LabelX: x + barW/2,
			RentalH: rh, UsageH: uh, PlansH: ph, ChartBase: baseY,
		}
		view.RentalY = baseY - rh
		view.UsageY = view.RentalY - uh
		view.PlansY = view.UsageY - ph
		out = append(out, view)
	}
	return out
}

func buildBillingLines(billing AccountBilling) []billingLineView {
	groups := map[string]*paidGroup{}
	for _, e := range billing.Entries {
		var key string
		switch e.Kind {
		case "rental_hour", "usage", "plan_purchase", "credit", "refund":
			model := e.Model
			if e.Kind == "credit" || e.Kind == "refund" {
				model = ""
			}
			key = e.Kind + "|" + model
		default:
			continue
		}
		g := groups[key]
		if g == nil {
			g = &paidGroup{kind: e.Kind, model: e.Model}
			if e.Kind == "credit" || e.Kind == "refund" {
				g.model = ""
			}
			groups[key] = g
		}
		g.amount = g.amount.Add(parseDecimalAmount(e.Amount))
		g.count++
		g.tIn += e.TokensIn
		g.tOut += e.TokensOut
		g.tCache += e.TokensCache
	}
	rank := map[string]int{"rental_hour": 0, "usage": 1, "plan_purchase": 2, "credit": 3, "refund": 4}
	list := make([]*paidGroup, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool {
		if rank[list[i].kind] != rank[list[j].kind] {
			return rank[list[i].kind] < rank[list[j].kind]
		}
		return list[i].model < list[j].model
	})
	out := make([]billingLineView, 0, len(list))
	half := decimal.RequireFromString("0.005")
	for _, g := range list {
		l := billingLineView{
			Label:  billingKindLabel(g.kind),
			Model:  g.model,
			Amount: formatCurrencyDecimal(g.amount, billing.Currency),
		}
		switch g.kind {
		case "rental_hour", "plan_purchase":
			unit := "h"
			if g.kind == "plan_purchase" {
				unit = "plan"
			}
			qty := decimal.NewFromInt(g.count)
			l.Quantity = fmt.Sprintf("%d %s", g.count, unit)
			if g.kind == "plan_purchase" && g.count > 1 {
				l.Quantity = fmt.Sprintf("%d plans", g.count)
			}
			rate := g.amount.Div(qty).Round(2)
			diff := rate.Mul(qty).Sub(g.amount).Abs()
			tolerance := half.Mul(qty).Add(half)
			if diff.LessThanOrEqual(tolerance) {
				l.Rate = formatCurrencyDecimal(rate, billing.Currency) + " / " + unit + func() string {
					if g.kind == "plan_purchase" && g.count > 1 {
						return "s"
					}
					return ""
				}()
			}
		case "usage":
			uncached := g.tIn - g.tCache
			if uncached < 0 {
				uncached = 0
			}
			l.IsUsage = true
			l.TokensIn, l.TokensCache, l.UncachedIn, l.TokensOut = g.tIn, g.tCache, uncached, g.tOut
			l.Detail = fmt.Sprintf("uncached input %d, cached input %d, output %d", uncached, g.tCache, g.tOut)
			l.Quantity = fmt.Sprintf("%d tokens out", g.tOut)
		case "credit", "refund":
			l.Quantity = fmt.Sprintf("%d entries", g.count)
		}
		out = append(out, l)
	}
	return out
}

func buildBillingEntryViews(billing AccountBilling, entries []AccountEntry) []billingEntryView {
	loc := billingLocation(billing.Timezone)
	out := make([]billingEntryView, 0, len(entries))
	for i := 0; i < len(entries); {
		e := entries[i]
		if e.Kind == "usage" {
			day := e.BookedAt.In(loc).Format("2006-01-02")
			j := i + 1
			sum := parseDecimalAmount(e.Amount)
			minSeq, maxSeq := e.LedgerSeq, e.LedgerSeq
			tIn, tOut, tCache := e.TokensIn, e.TokensOut, e.TokensCache
			count := 1
			for j < len(entries) && entries[j].Kind == "usage" && entries[j].Model == e.Model &&
				entries[j].BookedAt.In(loc).Format("2006-01-02") == day {
				sum = sum.Add(parseDecimalAmount(entries[j].Amount))
				if entries[j].LedgerSeq < minSeq {
					minSeq = entries[j].LedgerSeq
				}
				if entries[j].LedgerSeq > maxSeq {
					maxSeq = entries[j].LedgerSeq
				}
				tIn += entries[j].TokensIn
				tOut += entries[j].TokensOut
				tCache += entries[j].TokensCache
				count++
				j++
			}
			if count > 1 {
				uncached := tIn - tCache
				if uncached < 0 {
					uncached = 0
				}
				out = append(out, billingEntryView{
					Ledger:   fmt.Sprintf("#%d–#%d", minSeq, maxSeq),
					Date:     e.BookedAt.In(loc).Format("2006-01-02 15:04"),
					Kind:     billingKindLabel("usage"),
					Item:     billingEntryItem(e),
					Amount:   "-" + formatCurrencyDecimal(sum, billing.Currency),
					Currency: billing.Currency,
					Detail:   fmt.Sprintf("%d entries; uncached input %d, cached %d, output %d", count, uncached, tCache, tOut),
					IsGroup:  true,
				})
				i = j
				continue
			}
		}
		sign := "-"
		if e.Kind == "topup" || e.Kind == "credit" || e.Kind == "refund" {
			sign = "+"
		}
		out = append(out, billingEntryView{
			Ledger:   fmt.Sprintf("#%d", e.LedgerSeq),
			Date:     e.BookedAt.In(loc).Format("2006-01-02 15:04"),
			Kind:     billingKindLabel(e.Kind),
			Item:     billingEntryItem(e),
			Amount:   sign + formatCurrencyDecimal(parseDecimalAmount(e.Amount), billing.Currency),
			Currency: billing.Currency,
		})
		i++
	}
	return out
}
