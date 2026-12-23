package approval

// Customer account console C2-04: monthly statement page
// (docs/CUSTOMER-CONSOLE-BUILD.md §4.5/§7 C2-04).

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

type accountStatementView struct {
	CSRF             string
	Active           string
	Wallets          []AccountWallet
	SelectedWalletID string
	HasWallets       bool
	Months           []string
	SelectedMonth    string
	NotReady         bool
	Checking         bool
	NoStatements     bool
	Statement        AccountStatement
	CompanyLegalName string
	CompanyAddress   string
	CompanyRegNo     string
}

func validStatementMonth(month string) bool {
	t, err := time.Parse("2006-01", month)
	if err != nil {
		return false
	}
	return t.Format("2006-01") == month
}

func (h *Handler) handleAccountStatement(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	wallets, err := h.account.AccountWallets(r.Context(), s.UserID)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	view := accountStatementView{
		CSRF: s.CSRF, Active: "billing", Wallets: wallets, HasWallets: len(wallets) > 0,
		CompanyLegalName: h.companyLegalName, CompanyAddress: h.companyAddress, CompanyRegNo: h.companyRegNo,
	}
	if len(wallets) == 0 {
		h.render(w, http.StatusOK, "account_statement.html", view)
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

	// Statement issuer details are required: never invent a value.
	if strings.TrimSpace(h.companyLegalName) == "" || strings.TrimSpace(h.companyAddress) == "" || strings.TrimSpace(h.companyRegNo) == "" {
		view.NotReady = true
		h.render(w, http.StatusOK, "account_statement.html", view)
		return
	}

	months, err := h.account.AccountStatementMonths(r.Context(), s.UserID, walletID)
	if err != nil {
		accountBillingError(w, h, err)
		return
	}
	view.Months = months
	month := strings.TrimSpace(r.URL.Query().Get("month"))
	if month != "" && !validStatementMonth(month) {
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid request", Message: "The month must be YYYY-MM."})
		return
	}
	if month == "" {
		if len(months) == 0 {
			view.NoStatements = true
			h.render(w, http.StatusOK, "account_statement.html", view)
			return
		}
		month = months[0]
	}
	available := false
	for _, m := range months {
		if m == month {
			available = true
			break
		}
	}
	if !available {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "That statement is not available."})
		return
	}
	view.SelectedMonth = month
	stmt, err := h.account.AccountStatement(r.Context(), s.UserID, walletID, month)
	if err != nil {
		if errors.Is(err, ErrConsoleConflict) {
			// Balance mismatch: never show a statement that does not add up.
			if h.logger != nil {
				h.logger.Error("approval: account statement balance mismatch", "wallet_id", walletID)
			}
			view.Checking = true
			h.render(w, http.StatusOK, "account_statement.html", view)
			return
		}
		accountBillingError(w, h, err)
		return
	}
	view.Statement = stmt
	h.render(w, http.StatusOK, "account_statement.html", view)
}
