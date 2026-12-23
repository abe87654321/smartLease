package approval

// Customer account console C3-01/C3-02: Models page with prices and provider
// success/speed checks (docs/CUSTOMER-CONSOLE-BUILD.md §4.3/§7 C3-01/C3-02).

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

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
	UpText           string
	Up               bool
	Hours            [24]accountProviderHourView
	AriaText         string
	SuccessText      string
	SuccessCountText string
	FirstWordText    string
	TypicalText      string
	ButtonLabel      string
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
	data, err := h.account.AccountModels(r.Context(), s.UserID)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	view := accountModelsView{CSRF: s.CSRF, Active: "models", Sort: "success", ShowChecks: h.showAccountChecks}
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
	if q := strings.TrimSpace(r.URL.Query().Get("zone")); q != "" && zoneIDs[q] {
		selected = q
	}
	view.SelectedZone = selected
	for _, z := range shown {
		if z.ID == selected {
			view.SelectedName = z.Name
			view.WalletInZone = z.HasWallet
		}
	}
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort"))) {
	case "price":
		view.Sort = "price"
	case "time":
		view.Sort = "time"
	case "success", "":
		view.Sort = "success"
	default:
		view.Sort = "success"
	}
	if strings.TrimSpace(r.URL.Query().Get("good")) == "1" {
		view.Good = 1
	}
	if selected != "" {
		blocks := append([]AccountModelBlock(nil), data.Blocks[selected]...)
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
	h.render(w, http.StatusOK, "account_models.html", view)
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
			Name: p.Name, Untrusted: p.Untrusted, Up: p.Up,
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
