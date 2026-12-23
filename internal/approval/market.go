package approval

// B5-14: signed-in provider performance billboard, one-step provider switch
// and contract history page. The web layer stays decoupled from the market /
// tokenflow domains: it depends on the narrow MarketData interface below and
// cmd/api implements it. Every route is a HUMAN surface behind the existing
// passkey session cookie and CSRF (hard rules 3 and 8). Third-party provider
// names are rendered HTML-escaped and labelled as their own text.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrMarketNotFound is the no-oracle refusal (unknown contract, another
	// user's contract, unknown model/snapshot). Maps to 404.
	ErrMarketNotFound = errors.New("market: not found")
	// ErrMarketConflict is a state/version conflict (no saved choice to lock,
	// stale expected version). Maps to 409.
	ErrMarketConflict = errors.New("market: conflict")
	// ErrMarketInvalid is a malformed page input. Maps to 400.
	ErrMarketInvalid = errors.New("market: invalid input")
)

func marketStatus(err error) int {
	switch {
	case errors.Is(err, ErrMarketNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrMarketConflict):
		return http.StatusConflict
	case errors.Is(err, ErrMarketInvalid):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

// MarketText is a display label with its trust marker. Provider names are
// third-party text (Untrusted true).
type MarketText struct {
	Text      string `json:"text"`
	Untrusted bool   `json:"untrusted"`
}

// MarketContract is one signed token contract owned by the session user.
type MarketContract struct {
	ID       string
	Kind     string
	WalletID string
	Region   string
	Currency string
	Model    string
	RecipeID string
	Quant    string
}

// MarketReason is one server-rendered reason (untrusted when it contains a
// lessor's display name).
type MarketReason struct {
	Code      string `json:"code"`
	Text      string `json:"text"`
	Untrusted bool   `json:"untrusted"`
}

// MarketRow is one offer row on a board.
type MarketRow struct {
	OfferID          string
	Provider         MarketText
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
	PriceAmount      string
	PriceCurrency    string
	SameContract     bool
	Reasons          []MarketReason
	LastCheckAt      time.Time
}

// MarketVariant is one recipe column of a board.
type MarketVariant struct {
	RecipeID    string
	Quant       string
	ComputedAt  time.Time
	HasComputed bool
	Stale       bool
	SnapshotID  int64
	Rows        []MarketRow
}

// MarketPreference is one saved route choice (mode "default" means none).
type MarketPreference struct {
	ContractID  string
	Mode        string
	OfferID     string
	Offer       MarketText
	Fallback    string
	RequestType string
	OwnerLocked bool
	Version     int
	SetByKind   string
	SetByID     string
	UpdatedAt   time.Time
}

// MarketBoardQuery selects one billboard view.
type MarketBoardQuery struct {
	ContractID  string
	Model       string
	RequestType string
	Sort        string
}

// MarketBoard is the board data the page needs.
type MarketBoard struct {
	Region             string
	Currency           string
	Models             []string
	Contracts          []MarketContract
	SelectedContractID string
	Model              string
	RequestType        string
	Sort               string
	Preference         MarketPreference
	Variants           []MarketVariant
	NoWallet           bool
}

// MarketChoiceInput is a pin / always-best owner action.
type MarketChoiceInput struct {
	ContractID      string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	Note            string
	ExpectedVersion int
}

// MarketChoiceResult is returned after saving a choice; Previous is the
// choice before the save (mode "default" when none existed).
type MarketChoiceResult struct {
	Previous MarketPreference
	Current  MarketPreference
	From     MarketText
	To       MarketText
	Switched bool
}

// MarketLockInput is a lock/unlock owner action.
type MarketLockInput struct {
	ContractID      string
	Locked          bool
	ExpectedVersion int
}

// MarketHistoryQuery selects one contract's trail page.
type MarketHistoryQuery struct {
	ContractID string
	Before     int64
	Limit      int
}

// MarketHistoryActor is who made a change.
type MarketHistoryActor struct {
	Kind string
	ID   string
	Name string
}

// MarketHistoryEntry is one trail row shown on the history page.
type MarketHistoryEntry struct {
	ID           int64
	At           time.Time
	Kind         string
	Actor        MarketHistoryActor
	FromOfferID  string
	ToOfferID    string
	From         MarketText
	To           MarketText
	Before       *MarketPreference
	After        *MarketPreference
	Reason       MarketReason
	ReasonParams map[string]string
	Note         string
	SnapshotID   int64
}

// MarketHistory is one contract's trail, newest first.
type MarketHistory struct {
	Contract   MarketContract
	Contracts  []MarketContract
	Changes    []MarketHistoryEntry
	HasMore    bool
	NextBefore int64
}

// MarketSnapshotQuery selects one stored ranking snapshot.
type MarketSnapshotQuery struct {
	ContractID string
	SnapshotID int64
}

// MarketSnapshot is the read-only stored ranking at one moment.
type MarketSnapshot struct {
	Contract      MarketContract
	SnapshotID    int64
	Region        string
	Model         string
	RequestType   string
	RecipeID      string
	Quant         string
	ComputedAt    time.Time
	PriceAmount   string
	PriceCurrency string
	Rows          []MarketRow
}

// MarketEvidenceCheck is one sanitized probe check behind a row.
type MarketEvidenceCheck struct {
	Time         time.Time
	Node         string
	Outcome      string
	FirstTokenMS *int64
	TotalMS      *int64
}

// MarketEvidence is the evidence for one offer.
type MarketEvidence struct {
	OfferID     string
	Model       string
	Region      string
	RecipeID    string
	RequestType string
	Provider    MarketText
	Platform    bool
	NodeClass   string
	NodeCount   int
	NodesUp     int
	Definitions map[string]string
	Checks      []MarketEvidenceCheck
	ComputedAt  time.Time
	Stale       bool
}

// MarketData is the narrow contract the market web pages need from the
// market/tokenflow domains. Every method is scoped to the session user.
type MarketData interface {
	MarketContracts(ctx context.Context, userID string) ([]MarketContract, error)
	MarketPreference(ctx context.Context, userID, contractID string) (MarketPreference, error)
	MarketBoard(ctx context.Context, userID string, q MarketBoardQuery) (MarketBoard, error)
	MarketSetChoice(ctx context.Context, userID string, in MarketChoiceInput) (MarketChoiceResult, error)
	MarketSetLock(ctx context.Context, userID string, in MarketLockInput) (MarketPreference, error)
	MarketHistory(ctx context.Context, userID string, q MarketHistoryQuery) (MarketHistory, error)
	MarketSnapshot(ctx context.Context, userID string, q MarketSnapshotQuery) (MarketSnapshot, error)
	MarketEvidence(ctx context.Context, userID, contractID, offerID, requestType string) (MarketEvidence, error)
}

// SetMarketData wires the market page backend. nil leaves /market routes
// unregistered.
func (h *Handler) SetMarketData(md MarketData) {
	h.market = md
}

func (h *Handler) marketSignedIn(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	s, ok := h.begin(w, r)
	if !ok {
		return nil, false
	}
	if s.UserID == "" {
		h.render(w, http.StatusUnauthorized, "link_message.html", messageView{
			Title: "Sign in required", Message: "Sign in with your passkey to open the market page.",
		})
		return nil, false
	}
	return s, true
}

func (h *Handler) marketFail(w http.ResponseWriter, status int, title, msg string) {
	h.render(w, status, "link_message.html", messageView{Title: title, Message: msg})
}

func (h *Handler) marketDataFail(w http.ResponseWriter, err error, what string) {
	status := marketStatus(err)
	switch status {
	case http.StatusNotFound:
		h.marketFail(w, status, "Not found", "That item was not found.")
	case http.StatusConflict:
		h.marketFail(w, status, "Not possible", "That change conflicts with the current saved choice. Reload the page and try again.")
	case http.StatusBadRequest:
		h.marketFail(w, status, "Invalid", "That request could not be processed.")
	default:
		h.serverError(w)
	}
	_ = what
}

// --- Presentation view types ------------------------------------------------

type marketOption struct {
	Value string
	Label string
}

type marketRowView struct {
	OfferID             string
	ProviderText        string
	ProviderUntrusted   bool
	Platform            bool
	NodeClass           string
	NodeCount           int
	NodesUp             int
	RankText            string
	Tied                bool
	Recommended         bool
	Current             bool
	State               string
	StatusText          string
	TypicalText         string
	SlowCaseText        string
	SuccessText         string
	TypicalBarWidth     int
	ShowPrice           bool
	PriceText           string
	ReasonText          string
	ReasonUntrusted     bool
	Reasons             []MarketReason
	Checks              int
	Failures            int
	Rounds              int
	LastCheckText       string
	LastCheckAgo        string
	EvidenceURL         string
	DetailsOpen         bool
	FormCSRF            string
	FormContractID      string
	FormExpectedVersion int
	FormRequestType     string
	FormFallback        string
	CanSwitch           bool
	ActionLabel         string
}

type marketVariantView struct {
	RecipeID       string
	Quant          string
	Stale          bool
	PauseText      string
	UpdatedText    string
	SamePrice      bool
	PriceText      string
	Ranked         []marketRowView
	Measuring      []marketRowView
	NotRecommended []marketRowView
	AllRows        []marketRowView
	SnapshotID     int64
	// GraphRows is the same rows as AllRows for the graph view.
	GraphRows []marketRowView
}

type marketSwitchView struct {
	Message         string
	CanSwitchBack   bool
	CSRF            string
	ContractID      string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	ExpectedVersion int
	From            MarketText
	To              MarketText
	NamesUntrusted  bool
}

type marketSnapshotView struct {
	SnapshotID  int64
	ContractID  string
	Region      string
	Model       string
	RequestType string
	RecipeID    string
	Quant       string
	ComputedAt  string
	PriceText   string
	Rows        []marketRowView
	BackURL     string
}

type marketEvidenceView struct {
	OfferID           string
	ProviderText      string
	ProviderUntrusted bool
	Platform          bool
	NodeClass         string
	NodeCount         int
	NodesUp           int
	Model             string
	Region            string
	RecipeID          string
	RequestType       string
	Definitions       []string
	Checks            []marketEvidenceCheckView
	ComputedAt        string
	Stale             bool
	BackURL           string
}

type marketEvidenceCheckView struct {
	Time       string
	Node       string
	Outcome    string
	FirstToken string
	Total      string
}

type marketBoardView struct {
	CSRF             string
	ContractID       string
	Model            string
	RequestType      string
	Sort             string
	View             string
	Region           string
	Currency         string
	Contracts        []MarketContract
	Models           []string
	RequestTypes     []marketOption
	Sorts            []marketOption
	HasContract      bool
	SelectedContract MarketContract
	Preference       MarketPreference
	HasPreference    bool
	Locked           bool
	LockValue        string
	LockAction       string
	Paused           bool
	PauseText        string
	UpdatedText      string
	Recommended      *marketRowView
	NoRecommendation bool
	NoWallet         bool
	Variants         []marketVariantView
	SwitchResult     *marketSwitchView
	Snapshot         *marketSnapshotView
	Evidence         *marketEvidenceView
	RankingURL       string
	GraphURL         string
	HistoryURL       string
	RowsURL          string
}

func marketAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d d", int(d.Hours()/24))
}

func formatMS(ms *int64) string {
	if ms == nil {
		return "—"
	}
	v := *ms
	if v < 0 {
		v = 0
	}
	// Round to tenths of a second with integer arithmetic only (no float
	// leaves internal/perf for timing values either).
	tenths := (v + 50) / 100
	return strconv.FormatInt(tenths/10, 10) + "." + strconv.FormatInt(tenths%10, 10) + " s"
}

func formatDateTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05") + " UTC"
}

func marketRowViewFrom(row MarketRow, csrf, contractID string, prefVersion int, prefFallback, requestType string, hasContract bool, evidenceOffer string, now time.Time) marketRowView {
	v := marketRowView{
		OfferID: row.OfferID, ProviderText: row.Provider.Text, ProviderUntrusted: row.Provider.Untrusted,
		Platform: row.Platform, NodeClass: row.NodeClass, NodeCount: row.NodeCount, NodesUp: row.NodesUp,
		Tied: row.Tied, Recommended: row.Recommended, Current: row.Current, State: row.State,
		StatusText: row.Status, TypicalText: formatMS(row.TypicalMS), SlowCaseText: formatMS(row.SlowCaseMS),
		SuccessText: "—", TypicalBarWidth: 0, ShowPrice: true,
		PriceText: strings.TrimSpace(row.PriceAmount + " " + row.PriceCurrency),
		Reasons:   row.Reasons, Checks: row.Checks, Failures: row.Failures, Rounds: row.Rounds,
		LastCheckText: formatDateTime(row.LastCheckAt), LastCheckAgo: "—",
		FormCSRF: csrf, FormContractID: contractID, FormExpectedVersion: prefVersion,
		FormRequestType: requestType, FormFallback: prefFallback,
		CanSwitch: hasContract && row.SameContract,
	}
	if row.Rank != nil {
		if row.Tied {
			v.RankText = "Tied"
		} else {
			v.RankText = strconv.Itoa(*row.Rank)
		}
	} else {
		v.RankText = "—"
	}
	if strings.TrimSpace(row.SuccessPct) != "" {
		v.SuccessText = row.SuccessPct + "%"
	}
	if !row.LastCheckAt.IsZero() {
		v.LastCheckAgo = marketAge(now.Sub(row.LastCheckAt)) + " ago"
	}
	if len(row.Reasons) > 0 {
		v.ReasonText = row.Reasons[0].Text
		v.ReasonUntrusted = row.Reasons[0].Untrusted
	}
	if row.TypicalMS != nil && *row.TypicalMS > 0 {
		v.TypicalBarWidth = 30 // scaled per variant later
	}
	if evidenceOffer != "" && evidenceOffer == row.OfferID {
		v.DetailsOpen = true
	}
	q := url.Values{}
	q.Set("contract", contractID)
	q.Set("offer", row.OfferID)
	q.Set("evidence", row.OfferID)
	q.Set("request_type", requestType)
	v.EvidenceURL = "/market?" + q.Encode()
	if v.CanSwitch && !row.Current {
		v.ActionLabel = "Use this provider"
	} else if !v.CanSwitch {
		v.ActionLabel = "Get a quote"
	}
	return v
}

func scaleBars(rows []MarketRow, views []marketRowView) {
	var maxMS int64
	for _, r := range rows {
		if r.TypicalMS != nil && *r.TypicalMS > maxMS {
			maxMS = *r.TypicalMS
		}
	}
	for i := range views {
		if rows[i].TypicalMS == nil || maxMS <= 0 {
			views[i].TypicalBarWidth = 0
			continue
		}
		// Shorter answers get a shorter bar; keep at least 6 so a very fast
		// result is still visible.
		w := int((*rows[i].TypicalMS * 100) / maxMS)
		if w < 6 {
			w = 6
		}
		if w > 100 {
			w = 100
		}
		views[i].TypicalBarWidth = w
	}
}

func buildVariantView(v MarketVariant, csrf, contractID string, prefVersion int, hasContract bool, evidenceOffer, requestType, fallback string, now time.Time) marketVariantView {
	vv := marketVariantView{
		RecipeID: v.RecipeID, Quant: v.Quant, Stale: v.Stale,
		UpdatedText: "Updated " + marketAge(now.Sub(v.ComputedAt)) + " ago",
		PriceText:   "",
		SnapshotID:  v.SnapshotID,
	}
	if !v.ComputedAt.IsZero() {
		vv.UpdatedText = "Updated " + marketAge(now.Sub(v.ComputedAt)) + " ago"
	} else {
		vv.UpdatedText = "Not updated yet"
	}
	if v.Stale {
		if v.ComputedAt.IsZero() {
			vv.PauseText = "Live ranking is paused. Last update unknown."
		} else {
			vv.PauseText = "Live ranking is paused. Last update " + v.ComputedAt.UTC().Format("15:04") + "."
		}
	}
	allRows := make([]marketRowView, 0, len(v.Rows))
	for _, row := range v.Rows {
		rv := marketRowViewFrom(row, csrf, contractID, prefVersion, fallback, requestType, hasContract, evidenceOffer, now)
		allRows = append(allRows, rv)
	}
	scaleBars(v.Rows, allRows)
	// Price once when the same for all rows.
	samePrice := len(v.Rows) > 0
	firstPrice := ""
	if len(v.Rows) > 0 {
		firstPrice = strings.TrimSpace(v.Rows[0].PriceAmount + " " + v.Rows[0].PriceCurrency)
		for _, row := range v.Rows[1:] {
			if strings.TrimSpace(row.PriceAmount+" "+row.PriceCurrency) != firstPrice {
				samePrice = false
				break
			}
		}
	}
	vv.SamePrice = samePrice
	if samePrice {
		vv.PriceText = firstPrice
		for i := range allRows {
			allRows[i].ShowPrice = false
		}
	}
	vv.AllRows = allRows
	vv.GraphRows = allRows
	for i, row := range v.Rows {
		rv := allRows[i]
		switch row.State {
		case "ranked":
			vv.Ranked = append(vv.Ranked, rv)
		case "measuring":
			vv.Measuring = append(vv.Measuring, rv)
		default:
			vv.NotRecommended = append(vv.NotRecommended, rv)
		}
	}
	return vv
}

func marketURL(contract, model, requestType, sort, view string) string {
	q := url.Values{}
	if contract != "" {
		q.Set("contract", contract)
	}
	if model != "" {
		q.Set("model", model)
	}
	if requestType != "" {
		q.Set("request_type", requestType)
	}
	if sort != "" {
		q.Set("sort", sort)
	}
	if view != "" {
		q.Set("view", view)
	}
	if len(q) == 0 {
		return "/market"
	}
	return "/market?" + q.Encode()
}

func buildBoardView(s *Session, board MarketBoard, query MarketBoardQuery, view string, now time.Time) *marketBoardView {
	v := &marketBoardView{
		CSRF: s.CSRF, ContractID: board.SelectedContractID, Model: board.Model,
		RequestType: board.RequestType, Sort: board.Sort, View: view,
		Region: board.Region, Currency: board.Currency, Contracts: board.Contracts,
		Models: board.Models, Preference: board.Preference, NoWallet: board.NoWallet,
		RequestTypes: []marketOption{
			{Value: "chat", Label: "Chat — typical answer"},
			{Value: "coding", Label: "Coding"},
			{Value: "long_doc", Label: "Long document"},
		},
		Sorts: []marketOption{
			{Value: "answer_time", Label: "Typical answer time"},
			{Value: "first_word", Label: "First word"},
			{Value: "writing_speed", Label: "Writing speed"},
			{Value: "slow_case", Label: "Slow case"},
			{Value: "price", Label: "Price"},
		},
	}
	if view == "" {
		v.View = "ranking"
	}
	if board.RequestType == "" {
		v.RequestType = "chat"
	}
	if board.Sort == "" {
		v.Sort = "answer_time"
	}
	for _, c := range board.Contracts {
		if c.ID == board.SelectedContractID {
			v.SelectedContract = c
			v.HasContract = true
			break
		}
	}
	v.HasPreference = board.Preference.Mode == "pinned" || board.Preference.Mode == "auto"
	v.Locked = board.Preference.OwnerLocked
	if v.HasPreference {
		if v.Locked {
			v.LockValue = "0"
			v.LockAction = "Unlock this choice"
		} else {
			v.LockValue = "1"
			v.LockAction = "Lock this choice"
		}
	}
	v.RankingURL = marketURL(v.ContractID, v.Model, v.RequestType, v.Sort, "ranking")
	v.GraphURL = marketURL(v.ContractID, v.Model, v.RequestType, v.Sort, "graph")
	v.HistoryURL = "/market/history?contract=" + url.QueryEscape(v.ContractID)
	rq := url.Values{}
	if v.ContractID != "" {
		rq.Set("contract", v.ContractID)
	}
	rq.Set("model", v.Model)
	rq.Set("request_type", v.RequestType)
	rq.Set("sort", v.Sort)
	rq.Set("view", v.View)
	v.RowsURL = "/market/rows?" + rq.Encode()

	prefVersion := board.Preference.Version
	fallback := board.Preference.Fallback
	if fallback == "" {
		fallback = "next_best"
	}
	for _, mv := range board.Variants {
		vv := buildVariantView(mv, s.CSRF, v.ContractID, prefVersion, v.HasContract, "", v.RequestType, fallback, now)
		v.Variants = append(v.Variants, vv)
	}
	// Pick the primary variant: the contract's recipe if present, else the
	// first variant.
	primaryIdx := 0
	if v.HasContract && v.SelectedContract.RecipeID != "" {
		for i, mv := range board.Variants {
			if mv.RecipeID == v.SelectedContract.RecipeID {
				primaryIdx = i
				break
			}
		}
	}
	if len(v.Variants) > 0 {
		primary := v.Variants[primaryIdx]
		if primary.Stale {
			v.Paused = true
			v.PauseText = primary.PauseText
		} else {
			v.UpdatedText = primary.UpdatedText
			for i := range primary.Ranked {
				if primary.Ranked[i].Recommended {
					r := primary.Ranked[i]
					v.Recommended = &r
					break
				}
			}
			if v.Recommended == nil {
				// Recommended can also sit outside the ranked list in a
				// mislabelled board; scan all rows.
				for i := range primary.AllRows {
					if primary.AllRows[i].Recommended {
						r := primary.AllRows[i]
						v.Recommended = &r
						break
					}
				}
			}
			if v.Recommended == nil {
				v.NoRecommendation = true
			}
		}
	} else {
		v.NoRecommendation = true
	}
	_ = query
	return v
}

func buildSwitchView(s *Session, res MarketChoiceResult, contractID, requestType string) *marketSwitchView {
	fromName := strings.TrimSpace(res.From.Text)
	if fromName == "" {
		fromName = "the previous provider"
	}
	toName := strings.TrimSpace(res.To.Text)
	if toName == "" {
		toName = "the new provider"
	}
	sw := &marketSwitchView{
		CSRF: s.CSRF, ContractID: contractID, From: res.From, To: res.To,
		ExpectedVersion: res.Current.Version,
		NamesUntrusted:  res.From.Untrusted || res.To.Untrusted,
	}
	if !res.Switched {
		sw.Message = "This is already your saved choice."
		return sw
	}
	sw.Message = fmt.Sprintf("New sessions use %s. Answers in progress finish on %s. The first answer may be slower.", toName, fromName)
	if res.Previous.Mode == "pinned" || res.Previous.Mode == "auto" {
		sw.CanSwitchBack = true
		sw.Mode = res.Previous.Mode
		sw.OfferID = res.Previous.OfferID
		sw.Fallback = res.Previous.Fallback
		if sw.Fallback == "" {
			sw.Fallback = "next_best"
		}
		sw.RequestType = res.Previous.RequestType
		if sw.RequestType == "" {
			sw.RequestType = requestType
		}
		if sw.RequestType == "" {
			sw.RequestType = "chat"
		}
	}
	return sw
}

// handleMarket serves GET /market.
func (h *Handler) handleMarket(w http.ResponseWriter, r *http.Request) {
	s, ok := h.marketSignedIn(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	view := strings.TrimSpace(q.Get("view"))
	if view != "graph" {
		view = "ranking"
	}
	now := h.svc.Now()
	if rawSnap := strings.TrimSpace(q.Get("snapshot")); rawSnap != "" {
		id, err := strconv.ParseInt(rawSnap, 10, 64)
		if err != nil || id <= 0 {
			h.marketFail(w, http.StatusBadRequest, "Invalid", "Invalid snapshot id.")
			return
		}
		snap, err := h.market.MarketSnapshot(r.Context(), s.UserID, MarketSnapshotQuery{
			ContractID: strings.TrimSpace(q.Get("contract")), SnapshotID: id,
		})
		if err != nil {
			h.marketDataFail(w, err, "snapshot")
			return
		}
		contracts, err := h.market.MarketContracts(r.Context(), s.UserID)
		if err != nil {
			h.marketDataFail(w, err, "contracts")
			return
		}
		sv := &marketSnapshotView{
			SnapshotID: snap.SnapshotID, ContractID: snap.Contract.ID,
			Region: snap.Region, Model: snap.Model, RequestType: snap.RequestType,
			RecipeID: snap.RecipeID, Quant: snap.Quant,
			ComputedAt: formatDateTime(snap.ComputedAt),
			PriceText:  strings.TrimSpace(snap.PriceAmount + " " + snap.PriceCurrency),
			BackURL:    "/market?contract=" + url.QueryEscape(snap.Contract.ID),
		}
		rows := make([]marketRowView, 0, len(snap.Rows))
		for _, row := range snap.Rows {
			rv := marketRowViewFrom(row, s.CSRF, snap.Contract.ID, 0, "next_best", snap.RequestType, false, "", now)
			rv.ActionLabel = ""
			rv.EvidenceURL = ""
			rv.ShowPrice = true
			rows = append(rows, rv)
		}
		sv.Rows = rows
		page := &marketBoardView{
			CSRF: s.CSRF, ContractID: snap.Contract.ID, Model: snap.Model,
			RequestType: snap.RequestType, View: "ranking", Region: snap.Region,
			Currency: snap.Contract.Currency, Contracts: contracts, Snapshot: sv,
			HistoryURL: "/market/history?contract=" + url.QueryEscape(snap.Contract.ID),
		}
		page.SelectedContract = snap.Contract
		page.HasContract = true
		h.render(w, http.StatusOK, "market_board.html", page)
		return
	}
	boardQuery := MarketBoardQuery{
		ContractID:  strings.TrimSpace(q.Get("contract")),
		Model:       strings.TrimSpace(q.Get("model")),
		RequestType: strings.TrimSpace(q.Get("request_type")),
		Sort:        strings.TrimSpace(q.Get("sort")),
	}
	board, err := h.market.MarketBoard(r.Context(), s.UserID, boardQuery)
	if err != nil {
		h.marketDataFail(w, err, "board")
		return
	}
	page := buildBoardView(s, board, boardQuery, view, now)
	if evidenceOffer := strings.TrimSpace(q.Get("evidence")); evidenceOffer != "" && page.HasContract {
		ev, err := h.market.MarketEvidence(r.Context(), s.UserID, page.ContractID, evidenceOffer, page.RequestType)
		if err == nil {
			page.Evidence = buildEvidenceView(ev, page.ContractID, page.RequestType)
		} else if !errors.Is(err, ErrMarketNotFound) {
			h.marketDataFail(w, err, "evidence")
			return
		}
	}
	h.render(w, http.StatusOK, "market_board.html", page)
}

func buildEvidenceView(ev MarketEvidence, contractID, requestType string) *marketEvidenceView {
	v := &marketEvidenceView{
		OfferID: ev.OfferID, ProviderText: ev.Provider.Text, ProviderUntrusted: ev.Provider.Untrusted,
		Platform: ev.Platform, NodeClass: ev.NodeClass, NodeCount: ev.NodeCount,
		NodesUp: ev.NodesUp, Model: ev.Model, Region: ev.Region, RecipeID: ev.RecipeID,
		RequestType: ev.RequestType, ComputedAt: formatDateTime(ev.ComputedAt), Stale: ev.Stale,
		BackURL: marketURL(contractID, ev.Model, requestType, "", "ranking"),
	}
	for k, text := range ev.Definitions {
		v.Definitions = append(v.Definitions, k+": "+text)
	}
	for _, c := range ev.Checks {
		v.Checks = append(v.Checks, marketEvidenceCheckView{
			Time: formatDateTime(c.Time), Node: c.Node, Outcome: c.Outcome,
			FirstToken: formatMS(c.FirstTokenMS), Total: formatMS(c.TotalMS),
		})
	}
	return v
}

// handleMarketRows serves GET /market/rows: the refreshable rows fragment.
func (h *Handler) handleMarketRows(w http.ResponseWriter, r *http.Request) {
	s, ok := h.marketSignedIn(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	view := strings.TrimSpace(q.Get("view"))
	if view != "graph" {
		view = "ranking"
	}
	boardQuery := MarketBoardQuery{
		ContractID:  strings.TrimSpace(q.Get("contract")),
		Model:       strings.TrimSpace(q.Get("model")),
		RequestType: strings.TrimSpace(q.Get("request_type")),
		Sort:        strings.TrimSpace(q.Get("sort")),
	}
	board, err := h.market.MarketBoard(r.Context(), s.UserID, boardQuery)
	if err != nil {
		h.marketDataFail(w, err, "rows")
		return
	}
	page := buildBoardView(s, board, boardQuery, view, h.svc.Now())
	h.render(w, http.StatusOK, "market_rows", page)
}

func (h *Handler) marketExpectedVersion(r *http.Request, s *Session, contractID string) (int, error) {
	raw := strings.TrimSpace(r.PostFormValue("expected_version"))
	if raw == "" {
		// The rendered forms always send the current version. A hand-made
		// request without the field is treated as expecting version 0 (a
		// first choice), never as "whatever the current version is": an
		// existing choice then fails closed with 409.
		return 0, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, ErrMarketInvalid
	}
	return v, nil
}

// handleMarketChoice serves POST /market/choice (pin or always use best).
func (h *Handler) handleMarketChoice(w http.ResponseWriter, r *http.Request) {
	s, ok := h.marketSignedIn(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.marketFail(w, http.StatusBadRequest, "Invalid", "Invalid form.")
		return
	}
	contractID := strings.TrimSpace(r.PostFormValue("contract_id"))
	if contractID == "" {
		h.marketFail(w, http.StatusBadRequest, "Invalid", "Choose a contract first.")
		return
	}
	version, err := h.marketExpectedVersion(r, s, contractID)
	if err != nil {
		h.marketDataFail(w, err, "choice version")
		return
	}
	in := MarketChoiceInput{
		ContractID:      contractID,
		Mode:            strings.TrimSpace(r.PostFormValue("mode")),
		OfferID:         strings.TrimSpace(r.PostFormValue("offer_id")),
		Fallback:        strings.TrimSpace(r.PostFormValue("fallback")),
		RequestType:     strings.TrimSpace(r.PostFormValue("request_type")),
		Note:            strings.TrimSpace(r.PostFormValue("note")),
		ExpectedVersion: version,
	}
	res, err := h.market.MarketSetChoice(r.Context(), s.UserID, in)
	if err != nil {
		h.marketDataFail(w, err, "choice")
		return
	}
	reqType := in.RequestType
	if reqType == "" {
		reqType = res.Current.RequestType
	}
	if reqType == "" {
		reqType = "chat"
	}
	board, err := h.market.MarketBoard(r.Context(), s.UserID, MarketBoardQuery{
		ContractID: contractID, RequestType: reqType,
	})
	if err != nil {
		h.marketDataFail(w, err, "board after choice")
		return
	}
	page := buildBoardView(s, board, MarketBoardQuery{ContractID: contractID}, "ranking", h.svc.Now())
	page.SwitchResult = buildSwitchView(s, res, contractID, reqType)
	h.render(w, http.StatusOK, "market_board.html", page)
}

// handleMarketLock serves POST /market/lock (lock or unlock).
func (h *Handler) handleMarketLock(w http.ResponseWriter, r *http.Request) {
	s, ok := h.marketSignedIn(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.marketFail(w, http.StatusBadRequest, "Invalid", "Invalid form.")
		return
	}
	contractID := strings.TrimSpace(r.PostFormValue("contract_id"))
	if contractID == "" {
		h.marketFail(w, http.StatusBadRequest, "Invalid", "Choose a contract first.")
		return
	}
	raw := strings.TrimSpace(r.PostFormValue("locked"))
	if raw == "" {
		switch strings.TrimSpace(r.PostFormValue("action")) {
		case "lock":
			raw = "1"
		case "unlock":
			raw = "0"
		}
	}
	locked, ok := parseBoolForm(raw)
	if !ok {
		h.marketFail(w, http.StatusBadRequest, "Invalid", "Invalid lock value.")
		return
	}
	version, err := h.marketExpectedVersion(r, s, contractID)
	if err != nil {
		h.marketDataFail(w, err, "lock version")
		return
	}
	if _, err := h.market.MarketSetLock(r.Context(), s.UserID, MarketLockInput{
		ContractID: contractID, Locked: locked, ExpectedVersion: version,
	}); err != nil {
		h.marketDataFail(w, err, "lock")
		return
	}
	http.Redirect(w, r, "/market?contract="+url.QueryEscape(contractID), http.StatusSeeOther)
}

func parseBoolForm(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes", "lock":
		return true, true
	case "0", "false", "off", "no", "unlock":
		return false, true
	default:
		return false, false
	}
}

type marketHistoryEntryView struct {
	ID              string
	Time            string
	Who             string
	WhoUntrusted    bool
	From            string
	FromUntrusted   bool
	To              string
	ToUntrusted     bool
	Reason          string
	ReasonUntrusted bool
	Note            string
	SnapshotURL     string
	Kind            string
}

type marketHistoryView struct {
	CSRF        string
	ContractID  string
	Contract    MarketContract
	Contracts   []MarketContract
	HasContract bool
	Region      string
	Entries     []marketHistoryEntryView
	HasMore     bool
	NextBefore  int64
	NextURL     string
	JSONURL     string
	BoardURL    string
	NoChanges   bool
}

func historyFromTo(entry MarketHistoryEntry) (string, bool, string, bool) {
	from := strings.TrimSpace(entry.From.Text)
	fromUntrusted := entry.From.Untrusted
	if from == "" {
		from = strings.TrimSpace(entry.FromOfferID)
		if from == "" && entry.Before != nil && entry.Before.Mode == "auto" {
			from = "the best provider"
		}
		if from == "" && entry.Before != nil && entry.Before.OfferID != "" {
			from = entry.Before.OfferID
		}
	}
	to := strings.TrimSpace(entry.To.Text)
	toUntrusted := entry.To.Untrusted
	if to == "" {
		to = strings.TrimSpace(entry.ToOfferID)
		if to == "" && entry.After != nil && entry.After.Mode == "auto" {
			to = "the best provider"
		}
		if to == "" && entry.After != nil && entry.After.OfferID != "" {
			to = entry.After.OfferID
		}
	}
	if from == "" {
		from = "—"
	}
	if to == "" {
		to = "—"
	}
	return from, fromUntrusted, to, toUntrusted
}

func buildHistoryView(s *Session, hist MarketHistory) *marketHistoryView {
	v := &marketHistoryView{
		CSRF: s.CSRF, ContractID: hist.Contract.ID, Contract: hist.Contract,
		Contracts: hist.Contracts, HasContract: hist.Contract.ID != "",
		Region: hist.Contract.Region, HasMore: hist.HasMore, NextBefore: hist.NextBefore,
		NoChanges: len(hist.Changes) == 0,
	}
	v.BoardURL = "/market?contract=" + url.QueryEscape(hist.Contract.ID)
	v.JSONURL = "/market/history.json?contract=" + url.QueryEscape(hist.Contract.ID)
	if hist.HasMore && hist.NextBefore > 0 {
		v.NextURL = "/market/history?contract=" + url.QueryEscape(hist.Contract.ID) +
			"&before=" + strconv.FormatInt(hist.NextBefore, 10)
	}
	for _, e := range hist.Changes {
		ev := marketHistoryEntryView{
			ID: "rc_" + strconv.FormatInt(e.ID, 10), Time: formatDateTime(e.At), Kind: e.Kind,
			Reason: e.Reason.Text, ReasonUntrusted: e.Reason.Untrusted,
		}
		switch e.Actor.Kind {
		case "user":
			ev.Who = "You"
		case "agent":
			name := strings.TrimSpace(e.Actor.Name)
			if name == "" {
				name = e.Actor.ID
			}
			ev.Who = "Your agent " + name
			ev.WhoUntrusted = true
		case "system":
			ev.Who = "Automatic"
		default:
			ev.Who = e.Actor.Kind
		}
		from, fu, to, tu := historyFromTo(e)
		ev.From, ev.FromUntrusted, ev.To, ev.ToUntrusted = from, fu, to, tu
		if strings.TrimSpace(e.Note) != "" {
			ev.Note = e.Note
		}
		if e.SnapshotID > 0 {
			q := url.Values{}
			q.Set("contract", hist.Contract.ID)
			q.Set("snapshot", strconv.FormatInt(e.SnapshotID, 10))
			ev.SnapshotURL = "/market?" + q.Encode()
		}
		v.Entries = append(v.Entries, ev)
	}
	return v
}

// handleMarketHistory serves GET /market/history.
func (h *Handler) handleMarketHistory(w http.ResponseWriter, r *http.Request) {
	s, ok := h.marketSignedIn(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	contractID := strings.TrimSpace(q.Get("contract"))
	contracts, err := h.market.MarketContracts(r.Context(), s.UserID)
	if err != nil {
		h.marketDataFail(w, err, "contracts")
		return
	}
	if contractID == "" && len(contracts) > 0 {
		contractID = contracts[0].ID
	}
	if contractID == "" {
		h.render(w, http.StatusOK, "market_history.html", &marketHistoryView{CSRF: s.CSRF, Contracts: contracts, NoChanges: true})
		return
	}
	var before int64
	if raw := strings.TrimSpace(q.Get("before")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			h.marketFail(w, http.StatusBadRequest, "Invalid", "Invalid page cursor.")
			return
		}
		before = v
	}
	hist, err := h.market.MarketHistory(r.Context(), s.UserID, MarketHistoryQuery{
		ContractID: contractID, Before: before,
	})
	if err != nil {
		h.marketDataFail(w, err, "history")
		return
	}
	if hist.Contracts == nil {
		hist.Contracts = contracts
	}
	h.render(w, http.StatusOK, "market_history.html", buildHistoryView(s, hist))
}

type marketHistoryJSONEntry struct {
	ID         string                     `json:"id"`
	At         time.Time                  `json:"at"`
	Kind       string                     `json:"kind"`
	Actor      marketHistoryJSONActor     `json:"actor"`
	From       *marketHistoryJSONOfferRef `json:"from"`
	To         *marketHistoryJSONOfferRef `json:"to"`
	Before     *marketHistoryJSONPref     `json:"before"`
	After      *marketHistoryJSONPref     `json:"after"`
	Reason     marketHistoryJSONReason    `json:"reason"`
	Note       *MarketText                `json:"note"`
	SnapshotID *int64                     `json:"board_snapshot_id"`
}

type marketHistoryJSONActor struct {
	Kind      string `json:"kind"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Untrusted bool   `json:"untrusted,omitempty"`
}

type marketHistoryJSONOfferRef struct {
	OfferID  string      `json:"offer_id"`
	Provider *MarketText `json:"provider,omitempty"`
}

type marketHistoryJSONPref struct {
	Mode        string `json:"mode"`
	OfferID     string `json:"offer_id,omitempty"`
	Fallback    string `json:"fallback"`
	RequestType string `json:"request_type"`
	OwnerLocked bool   `json:"owner_locked"`
}

type marketHistoryJSONReason struct {
	Code      string            `json:"code"`
	Text      string            `json:"text"`
	Params    map[string]string `json:"params"`
	Untrusted bool              `json:"untrusted"`
}

func jsonPref(p *MarketPreference) *marketHistoryJSONPref {
	if p == nil {
		return nil
	}
	return &marketHistoryJSONPref{
		Mode: p.Mode, OfferID: p.OfferID, Fallback: p.Fallback,
		RequestType: p.RequestType, OwnerLocked: p.OwnerLocked,
	}
}

// handleMarketHistoryJSON serves GET /market/history.json.
func (h *Handler) handleMarketHistoryJSON(w http.ResponseWriter, r *http.Request) {
	s, ok := h.marketSignedIn(w, r)
	if !ok {
		return
	}
	contractID := strings.TrimSpace(r.URL.Query().Get("contract"))
	if contractID == "" {
		h.marketFail(w, http.StatusBadRequest, "Invalid", "Choose a contract first.")
		return
	}
	hist, err := h.market.MarketHistory(r.Context(), s.UserID, MarketHistoryQuery{ContractID: contractID})
	if err != nil {
		h.marketDataFail(w, err, "history json")
		return
	}
	entries := make([]marketHistoryJSONEntry, 0, len(hist.Changes))
	for _, e := range hist.Changes {
		je := marketHistoryJSONEntry{
			ID: "rc_" + strconv.FormatInt(e.ID, 10), At: e.At, Kind: e.Kind,
			Actor:  marketHistoryJSONActor{Kind: e.Actor.Kind, ID: e.Actor.ID},
			Before: jsonPref(e.Before), After: jsonPref(e.After),
			Reason: marketHistoryJSONReason{Code: e.Reason.Code, Text: e.Reason.Text, Params: e.ReasonParams, Untrusted: e.Reason.Untrusted},
		}
		if e.Actor.Kind == "agent" {
			je.Actor.Name = e.Actor.Name
			je.Actor.Untrusted = e.Actor.Name != ""
		}
		if e.FromOfferID != "" {
			ref := &marketHistoryJSONOfferRef{OfferID: e.FromOfferID}
			if e.From.Text != "" {
				t := e.From
				ref.Provider = &t
			}
			je.From = ref
		}
		if e.ToOfferID != "" {
			ref := &marketHistoryJSONOfferRef{OfferID: e.ToOfferID}
			if e.To.Text != "" {
				t := e.To
				ref.Provider = &t
			}
			je.To = ref
		}
		if strings.TrimSpace(e.Note) != "" {
			t := MarketText{Text: e.Note, Untrusted: true}
			je.Note = &t
		}
		if e.SnapshotID > 0 {
			snap := e.SnapshotID
			je.SnapshotID = &snap
		}
		if je.Reason.Params == nil {
			je.Reason.Params = map[string]string{}
		}
		entries = append(entries, je)
	}
	body := map[string]any{
		"contract_id": hist.Contract.ID,
		"model":       hist.Contract.Model,
		"recipe_id":   hist.Contract.RecipeID,
		"region":      hist.Contract.Region,
		"changes":     entries,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="market-history-`+safeFilename(hist.Contract.ID)+`.json"`)
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(body)
}

func safeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "contract"
	}
	return b.String()
}
