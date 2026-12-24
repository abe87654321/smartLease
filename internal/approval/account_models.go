package approval

// Customer account console C3-01/C3-02: Models page with prices, provider
// success/speed checks and provider actions (docs/CUSTOMER-CONSOLE-BUILD.md
// §4.3/§7 C3-01/C3-02/C4-01).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type accountModelsSavedView struct {
	CSRF    string
	Active  string
	BackURL string
}

type accountModelsView struct {
	CSRF         string
	Active       string
	Zones        []AccountZone
	SelectedZone string
	SelectedName string
	Sort         string
	Good         int
	HasWallets   bool
	HasZones     bool
	WalletInZone bool
	ShowChecks   bool
	Blocks       []accountModelBlockView
	SwitchResult *accountModelsSwitchView
	Error        string
}

type accountModelBlockView struct {
	AccountModelBlock
	ProviderRows    []accountProviderView
	StaleNotice     string
	NoGoodProviders bool
}

type accountProviderView struct {
	Name             string
	Untrusted        bool
	OfferID          string
	UpText           string
	Up               bool
	Hours            [24]accountProviderHourView
	AriaText         string
	SuccessText      string
	SuccessCountText string
	FirstWordText    string
	TypicalText      string
	ButtonLabel      string
	Action           accountProviderActionView
}

type accountProviderActionView struct {
	Kind            string // in_use, use, settings, how_to, label
	Label           string
	OfferID         string
	ContractID      string
	ExpectedVersion int
	Fallback        string
	RequestType     string
	Zone            string
	Sort            string
	Good            int
	CSRF            string
}

type accountModelsSwitchView struct {
	Message         string
	NamesUntrusted  bool
	CSRF            string
	ContractID      string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	ExpectedVersion int
	Zone            string
	Sort            string
	Good            int
	CanSwitchBack   bool
}

type accountProviderHourView struct {
	State  string
	Class  string
	Height int
	X      int
}

func (h *Handler) handleAccountModels(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	view, err := h.buildAccountModelsView(r.Context(), s.UserID, s.CSRF, r.URL.Query())
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	h.render(w, http.StatusOK, "account_models.html", view)
}

func (h *Handler) buildAccountModelsView(ctx context.Context, userID, csrf string, q url.Values) (accountModelsView, error) {
	data, err := h.account.AccountModels(ctx, userID)
	if err != nil {
		return accountModelsView{}, err
	}
	view := accountModelsView{CSRF: csrf, Active: "models", Sort: "success", ShowChecks: h.showAccountChecks}
	shown := make([]AccountZone, 0, len(data.Zones))
	zoneIDs := make(map[string]bool)
	hasWallets := false
	for _, z := range data.Zones {
		if z.Enabled || z.HasWallet {
			shown = append(shown, z)
			zoneIDs[z.ID] = true
		}
		if z.HasWallet {
			hasWallets = true
		}
	}
	view.Zones = shown
	view.HasWallets = hasWallets
	view.HasZones = len(shown) > 0

	selected := ""
	for _, wz := range data.WalletZones {
		if zoneIDs[wz] {
			selected = wz
			break
		}
	}
	if selected == "" && len(shown) > 0 {
		selected = shown[0].ID
	}
	if z := strings.TrimSpace(q.Get("zone")); z != "" && zoneIDs[z] {
		selected = z
	}
	view.SelectedZone = selected
	for _, z := range shown {
		if z.ID == selected {
			view.SelectedName = z.Name
			view.WalletInZone = z.HasWallet
		}
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("sort"))) {
	case "price":
		view.Sort = "price"
	case "time":
		view.Sort = "time"
	case "success", "":
		view.Sort = "success"
	default:
		view.Sort = "success"
	}
	if strings.TrimSpace(q.Get("good")) == "1" {
		view.Good = 1
	}
	if selected != "" {
		blocks := append([]AccountModelBlock(nil), data.Blocks[selected]...)
		var contracts []AccountRouteContract
		if h.showAccountChecks && view.WalletInZone {
			for _, block := range blocks {
				if len(block.Providers) > 0 {
					routesData, rerr := h.account.AccountRoutes(ctx, userID)
					if rerr != nil {
						return accountModelsView{}, rerr
					}
					contracts = routesData.Contracts
					break
				}
			}
		}
		views := make([]accountModelBlockView, 0, len(blocks))
		for _, block := range blocks {
			others := make([]AccountZonePrice, 0, len(block.OtherZones))
			for _, o := range block.OtherZones {
				if zoneIDs[o.ZoneID] && o.ZoneID != selected {
					others = append(others, o)
				}
			}
			block.OtherZones = others
			bv := accountModelBlockView{AccountModelBlock: block}
			if h.showAccountChecks && view.WalletInZone && len(block.Providers) > 0 {
				providers := block.Providers
				if view.Good == 1 {
					good := make([]AccountProviderRow, 0, len(providers))
					for _, p := range providers {
						if p.Rounds < 72 {
							continue
						}
						if parseDecimalAmount(p.SuccessPct).LessThan(parseDecimalAmount("99")) {
							continue
						}
						good = append(good, p)
					}
					providers = good
					if len(good) == 0 {
						bv.NoGoodProviders = true
					}
				}
				if len(providers) > 0 {
					bv.ProviderRows = buildProviderViews(providers)
					attachBlockProviderActions(bv.ProviderRows, block.RecipeID, contracts, selected, view.Sort, view.Good, csrf)
				}
				if block.BoardStale && !block.BoardUpdatedAt.IsZero() {
					bv.StaleNotice = "Last updated " + block.BoardUpdatedAt.UTC().Format(time.RFC3339)
				}
			}
			views = append(views, bv)
		}
		if view.Sort == "price" {
			sort.SliceStable(views, func(i, j int) bool {
				if views[i].Price.HasPrice != views[j].Price.HasPrice {
					return views[i].Price.HasPrice
				}
				oi, oj := parseDecimalAmount(views[i].Price.Out), parseDecimalAmount(views[j].Price.Out)
				if !oi.Equal(oj) {
					return oi.LessThan(oj)
				}
				ii, ij := parseDecimalAmount(views[i].Price.In), parseDecimalAmount(views[j].Price.In)
				if !ii.Equal(ij) {
					return ii.LessThan(ij)
				}
				return views[i].RecipeID < views[j].RecipeID
			})
		}
		view.Blocks = views
	}
	return view, nil
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func attachBlockProviderActions(rows []accountProviderView, blockRecipeID string, contracts []AccountRouteContract, zone, sortKey string, good int, csrf string) {
	var recipeContracts []AccountRouteContract
	for _, c := range contracts {
		if c.Region == zone && c.RecipeID == blockRecipeID {
			recipeContracts = append(recipeContracts, c)
		}
	}
	for i := range rows {
		p := &rows[i]
		label := p.ButtonLabel
		if len(recipeContracts) == 0 {
			if label == "In use" || label == "Use this" {
				p.Action = accountProviderActionView{Kind: "label", Label: label}
			} else {
				p.Action = accountProviderActionView{Kind: "how_to", Label: "How to use"}
			}
			continue
		}
		pinned := false
		for _, c := range recipeContracts {
			if c.Preference.Mode == "pinned" && c.Preference.OfferID != "" && c.Preference.OfferID == p.OfferID {
				pinned = true
				break
			}
		}
		if pinned {
			p.Action = accountProviderActionView{Kind: "in_use", Label: "In use"}
			continue
		}
		if len(recipeContracts) > 1 {
			p.Action = accountProviderActionView{Kind: "settings", Label: "Use this"}
			continue
		}
		c := recipeContracts[0]
		p.Action = accountProviderActionView{
			Kind: "use", Label: "Use this", OfferID: p.OfferID,
			ContractID: c.ID, ExpectedVersion: c.Preference.Version,
			Fallback:    defaultString(c.Preference.Fallback, "next_best"),
			RequestType: defaultString(c.Preference.RequestType, "chat"),
			Zone:        zone, Sort: sortKey, Good: good, CSRF: csrf,
		}
	}
}

func (h *Handler) handleAccountModelsChoice(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.renderAccountModelsError(w, r, s, http.StatusBadRequest, "Invalid form.")
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	contractID := strings.TrimSpace(r.PostFormValue("contract_id"))
	if contractID == "" {
		h.renderAccountModelsError(w, r, s, http.StatusBadRequest, "Choose a contract first.")
		return
	}
	version, ok := parseAccountVersion(r.PostFormValue("expected_version"))
	if !ok {
		h.renderAccountModelsError(w, r, s, http.StatusBadRequest, "That request could not be processed.")
		return
	}
	mode := strings.TrimSpace(r.PostFormValue("mode"))
	offerID := strings.TrimSpace(r.PostFormValue("offer_id"))
	switch mode {
	case "auto":
		offerID = ""
	case "pinned":
		if offerID == "" {
			h.renderAccountModelsError(w, r, s, http.StatusBadRequest, "Choose a provider first.")
			return
		}
	default:
		h.renderAccountModelsError(w, r, s, http.StatusBadRequest, "That request could not be processed.")
		return
	}
	fallback := strings.TrimSpace(r.PostFormValue("fallback"))
	if fallback == "" {
		fallback = "next_best"
	}
	requestType := strings.TrimSpace(r.PostFormValue("request_type"))
	if requestType == "" {
		requestType = "chat"
	}
	routesData, err := h.account.AccountRoutes(r.Context(), s.UserID)
	if err != nil {
		h.accountModelsFail(w, r, s, err)
		return
	}
	prevIdx := -1
	for i := range routesData.Contracts {
		if routesData.Contracts[i].ID == contractID {
			prevIdx = i
			break
		}
	}
	if prevIdx < 0 {
		h.renderAccountModelsError(w, r, s, http.StatusNotFound, "That contract was not found.")
		return
	}
	prev := routesData.Contracts[prevIdx].Preference
	saved, err := h.account.AccountSetRouteChoice(r.Context(), s.UserID, AccountRouteChoiceInput{
		ContractID: contractID, Mode: mode, OfferID: offerID,
		Fallback: fallback, RequestType: requestType, ExpectedVersion: version,
	})
	if err != nil {
		h.accountModelsFail(w, r, s, err)
		return
	}
	zone := strings.TrimSpace(r.PostFormValue("zone"))
	sortKey := strings.TrimSpace(r.PostFormValue("sort"))
	good := 0
	if strings.TrimSpace(r.PostFormValue("good")) == "1" {
		good = 1
	}
	q := url.Values{"zone": {zone}, "sort": {sortKey}}
	if good == 1 {
		q.Set("good", "1")
	}
	view, err := h.buildAccountModelsView(r.Context(), s.UserID, s.CSRF, q)
	if err != nil {
		// The provider choice was already committed. Do not show a misleading
		// "not found" or error page for the failed refresh; tell the person the
		// save succeeded and give them a safe way back to Models.
		if h.logger != nil {
			h.logger.Error("approval: account models refresh after saved provider choice failed", "err", err)
		}
		back := "/account/models"
		if enc := q.Encode(); enc != "" {
			back += "?" + enc
		}
		h.render(w, http.StatusOK, "account_saved.html", accountModelsSavedView{
			CSRF: s.CSRF, Active: "models", BackURL: back,
		})
		return
	}
	view.SwitchResult = buildModelsSwitchView(s.CSRF, contractID, prev, saved, view.SelectedZone, view.Sort, view.Good)
	h.render(w, http.StatusOK, "account_models.html", view)
}

func buildModelsSwitchView(csrf, contractID string, prev, saved AccountRoutePreference, zone, sortKey string, good int) *accountModelsSwitchView {
	fromName := "the old provider"
	fromUntrusted := false
	if prev.Mode == "pinned" && strings.TrimSpace(prev.OfferName) != "" {
		fromName = prev.OfferName
		fromUntrusted = prev.OfferUntrusted
	}
	toName := "the new provider"
	toUntrusted := false
	switch saved.Mode {
	case "auto":
		toName = "the best provider"
	case "pinned":
		if strings.TrimSpace(saved.OfferName) != "" {
			toName = saved.OfferName
			toUntrusted = saved.OfferUntrusted
		}
	}
	sw := &accountModelsSwitchView{
		CSRF: csrf, Zone: zone, Sort: sortKey, Good: good,
		NamesUntrusted: fromUntrusted || toUntrusted,
	}
	switched := prev.Mode != saved.Mode || prev.OfferID != saved.OfferID ||
		prev.Fallback != saved.Fallback || prev.RequestType != saved.RequestType
	if !switched {
		sw.Message = "This is already your saved choice."
		return sw
	}
	sw.Message = fmt.Sprintf("New sessions use %s. Answers in progress finish on %s.", toName, fromName)
	if prev.Mode == "pinned" || prev.Mode == "auto" {
		sw.CanSwitchBack = true
		sw.ContractID = contractID
		sw.Mode = prev.Mode
		sw.OfferID = prev.OfferID
		sw.Fallback = defaultString(prev.Fallback, "next_best")
		sw.RequestType = defaultString(prev.RequestType, defaultString(saved.RequestType, "chat"))
		sw.ExpectedVersion = saved.Version
	}
	return sw
}

func (h *Handler) accountModelsFail(w http.ResponseWriter, r *http.Request, s *Session, err error) {
	status := accountRouteStatus(err)
	switch status {
	case http.StatusNotFound:
		h.renderAccountModelsError(w, r, s, status, "That contract was not found.")
	case http.StatusConflict:
		h.renderAccountModelsError(w, r, s, status, "That change conflicts with the current saved choice. Reload the page and try again.")
	case http.StatusBadRequest:
		h.renderAccountModelsError(w, r, s, status, "That request could not be processed.")
	default:
		h.serverError(w)
	}
}

func (h *Handler) renderAccountModelsError(w http.ResponseWriter, r *http.Request, s *Session, status int, message string) {
	q := url.Values{}
	if r.PostForm != nil {
		for _, k := range []string{"zone", "sort", "good"} {
			if v := r.PostFormValue(k); v != "" {
				q.Set(k, v)
			}
		}
	}
	view, err := h.buildAccountModelsView(r.Context(), s.UserID, s.CSRF, q)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) || errors.Is(err, ErrConsoleInvalid) {
			accountBillingError(w, h, err)
			return
		}
		h.serverError(w)
		return
	}
	view.Error = message
	h.render(w, status, "account_models.html", view)
}

func buildProviderViews(rows []AccountProviderRow) []accountProviderView {
	cp := append([]AccountProviderRow(nil), rows...)
	sort.SliceStable(cp, func(i, j int) bool {
		si, sj := parseDecimalAmount(cp[i].SuccessPct), parseDecimalAmount(cp[j].SuccessPct)
		if !si.Equal(sj) {
			return si.GreaterThan(sj)
		}
		ti, tj := int64(1<<62), int64(1<<62)
		if cp[i].TypicalMS != nil {
			ti = *cp[i].TypicalMS
		}
		if cp[j].TypicalMS != nil {
			tj = *cp[j].TypicalMS
		}
		if ti != tj {
			return ti < tj
		}
		return cp[i].Name < cp[j].Name
	})
	out := make([]accountProviderView, 0, len(cp))
	for _, p := range cp {
		pv := accountProviderView{
			Name: p.Name, Untrusted: p.Untrusted, OfferID: p.OfferID, Up: p.Up,
			SuccessCountText: fmt.Sprintf("%d of %d checks", p.Checks-p.Failures, p.Checks),
			FirstWordText:    formatMsSeconds2(p.FirstWordMS),
			TypicalText:      formatMsSeconds1(p.TypicalMS),
			ButtonLabel:      p.ButtonLabel,
		}
		if pv.ButtonLabel == "" {
			pv.ButtonLabel = "How to use"
		}
		if p.Up {
			pv.UpText = "up"
		} else {
			pv.UpText = "down"
		}
		if p.Rounds < 72 {
			pv.SuccessText = "Not enough checks yet"
		} else {
			pv.SuccessText = p.SuccessPct + "%"
		}
		failedHours := 0
		for i := 0; i < 24; i++ {
			state := "none"
			if i < len(p.Hours) && p.Hours[i].State != "" {
				state = p.Hours[i].State
			}
			hv := accountProviderHourView{State: state, X: 4 + i*7}
			switch state {
			case "ok":
				hv.Class = "hour-ok"
				hv.Height = 20
			case "fail":
				hv.Class = "hour-fail"
				hv.Height = 12
				failedHours++
			default:
				hv.Class = "hour-none"
				hv.Height = 2
			}
			pv.Hours[i] = hv
		}
		if failedHours == 1 {
			pv.AriaText = "24 hours, 1 hour with a failed check"
		} else {
			pv.AriaText = fmt.Sprintf("24 hours, %d hours with a failed check", failedHours)
		}
		out = append(out, pv)
	}
	return out
}

func formatMsSeconds2(ms *int64) string {
	if ms == nil {
		return "Not measured"
	}
	v := *ms
	if v < 0 {
		v = 0
	}
	return fmt.Sprintf("%d.%02d s", v/1000, (v%1000)/10)
}

func formatMsSeconds1(ms *int64) string {
	if ms == nil {
		return "Not measured"
	}
	v := *ms
	if v < 0 {
		v = 0
	}
	return fmt.Sprintf("%d.%d s", v/1000, (v%1000)/100)
}
