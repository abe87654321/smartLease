package main

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/payments"
	"github.com/ql/compute-lease/internal/wallet"
)

func apiWallet(w wallet.Wallet) (api.Wallet, error) {
	balance, held, available, err := w.Amounts()
	if err != nil {
		return api.Wallet{}, err
	}
	return api.Wallet{
		SpecVersion: api.N11,
		Id:          w.ID,
		Region:      w.RegionID,
		Currency:    w.Currency,
		Balance:     apiMoney(balance),
		Held:        apiMoney(held),
		Available:   apiMoney(available),
	}, nil
}

// GetWallet implements GET /v1/wallet for the authenticated agent's wallet.
func (s *apiServer) GetWallet(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.wallets == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	record, err := s.wallets.Get(r.Context(), p.WalletID)
	if err != nil {
		writeWalletError(w, err)
		return
	}
	out, err := apiWallet(record)
	if err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// TopupWallet implements POST /v1/wallet/topup (dev-only Fake payment rail).
func (s *apiServer) TopupWallet(w http.ResponseWriter, r *http.Request, params api.TopupWalletParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if !s.devFakePayments || s.wallets == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired,
			"top-up requires human approval; fake payments are disabled",
			"enable the dev-only Fake payment rail (DEV_FAKE_PAYMENTS=true) in development",
			"top up through the human approval flow"))
		return
	}
	idempotencyKey := strings.TrimSpace(string(params.IdempotencyKey))
	if idempotencyKey == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.WalletTopupRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	amount, err := money.Parse(req.Amount.Amount, req.Amount.Currency)
	if err != nil {
		apierr.WriteError(w, badRequest("amount must be a decimal string in the wallet currency"))
		return
	}
	if !amount.IsPositive() {
		apierr.WriteError(w, badRequest("amount must be positive"))
		return
	}
	updated, err := s.wallets.Topup(r.Context(), p.WalletID, p.AgentID, idempotencyKey, amount)
	if err != nil {
		writeWalletError(w, err)
		return
	}
	out, err := apiWallet(updated)
	if err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func writeWalletError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, money.ErrCurrencyMismatch), errors.Is(err, money.ErrInvalidCurrency):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "top-up currency does not match the wallet currency"))
	case errors.Is(err, wallet.ErrInvalidAmount), errors.Is(err, payments.ErrInvalidTopup):
		apierr.WriteError(w, badRequest("invalid top-up amount"))
	case errors.Is(err, wallet.ErrNotFound):
		e := apierr.New(apierr.CodeInternal, "wallet not found")
		e.HTTP = http.StatusNotFound
		apierr.WriteError(w, e)
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
