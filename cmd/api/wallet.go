package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/payments"
	"github.com/ql/compute-lease/internal/wallet"
)

var walletRelativeDurationPattern = regexp.MustCompile(`^([0-9]{1,4})([mhdw])$`)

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
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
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
	// Currency is checked against the authenticated wallet before the policy
	// gate so a wrong-currency request is a REGION_MISMATCH (not misreported
	// as needing policy approval).
	walletRow, err := s.wallets.Get(r.Context(), p.WalletID)
	if err != nil {
		writeWalletError(w, err)
		return
	}
	if err := amount.CheckCurrency(money.Currency(walletRow.Currency)); err != nil {
		writeWalletError(w, err)
		return
	}
	// Policy gate (DESIGN §5.2): an agent may top up autonomously only when
	// its current policy has topup.enabled and the amount is <= max_topup in
	// the policy/wallet currency. Missing/disabled/over-limit policy fails
	// closed to human approval before any payment rail or wallet write.
	//
	// Check-then-rail window (accepted, DECISIONS item-2 security review): a
	// concurrent owner-approved policy change that disables top-up between
	// this read and Topup can let one in-flight request through, bounded by
	// the prior policy's max_topup; the dev-only Fake rail remains gated by
	// DEV_FAKE_PAYMENTS and production rails require a human-approved task.
	if !s.topupAllowedByPolicy(r.Context(), p.AgentID, amount) {
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired,
			"top-up requires human approval under the current policy",
			"ask the wallet owner to enable topup in the policy with a sufficient max_topup",
			"top up through the human approval flow"))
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

func (s *apiServer) topupAllowedByPolicy(ctx context.Context, agentID string, amount money.Amount) bool {
	if s.policies == nil {
		return false
	}
	pol, err := s.policies.Get(ctx, agentID)
	if err != nil || pol.Topup == nil || !pol.Topup.Enabled {
		return false
	}
	if err := amount.CheckCurrency(money.Currency(pol.Currency)); err != nil {
		return false
	}
	maxTopup, err := money.Parse(pol.Topup.MaxTopup, pol.Currency)
	if err != nil || !maxTopup.IsPositive() {
		return false
	}
	cmp, err := amount.Cmp(maxTopup)
	return err == nil && cmp <= 0
}

func parseWalletTxTime(raw string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: timestamps must be RFC 3339", wallet.ErrInvalidQuery)
	}
	return parsed.UTC(), nil
}

func parseWalletTxRelative(raw string) (time.Duration, bool, error) {
	m := walletRelativeDurationPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return 0, false, nil
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, true, fmt.Errorf("%w: relative duration must be positive", wallet.ErrInvalidQuery)
	}
	switch m[2] {
	case "m":
		return time.Duration(n) * time.Minute, true, nil
	case "h":
		return time.Duration(n) * time.Hour, true, nil
	case "d":
		return time.Duration(n) * 24 * time.Hour, true, nil
	case "w":
		return time.Duration(n) * 7 * 24 * time.Hour, true, nil
	default:
		return 0, true, fmt.Errorf("%w: invalid relative duration unit", wallet.ErrInvalidQuery)
	}
}

// ListWalletTransactions implements GET /v1/wallet/transactions. It returns
// the authenticated agent wallet's money movements newest first; hold and
// release entries are excluded (they do not change the wallet total).
func (s *apiServer) ListWalletTransactions(w http.ResponseWriter, r *http.Request, params api.ListWalletTransactionsParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.wallets == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	now := s.clock().UTC()
	var fromPtr, toPtr *time.Time
	if params.To != nil && strings.TrimSpace(string(*params.To)) != "" {
		to, err := parseWalletTxTime(string(*params.To))
		if err != nil {
			writeWalletError(w, err)
			return
		}
		toPtr = &to
	}
	if params.From != nil && strings.TrimSpace(string(*params.From)) != "" {
		raw := strings.TrimSpace(string(*params.From))
		if d, rel, err := parseWalletTxRelative(raw); err != nil {
			writeWalletError(w, err)
			return
		} else if rel {
			anchor := now
			if toPtr != nil {
				anchor = *toPtr
			}
			from := anchor.Add(-d)
			fromPtr = &from
		} else {
			from, err := parseWalletTxTime(raw)
			if err != nil {
				writeWalletError(w, err)
				return
			}
			fromPtr = &from
		}
	}
	limit := 0
	if params.Limit != nil {
		limit = int(*params.Limit)
		if limit < 1 || limit > 100 {
			writeWalletError(w, wallet.ErrInvalidQuery)
			return
		}
	}
	cursor := ""
	if params.Cursor != nil {
		cursor = string(*params.Cursor)
	}
	page, err := s.wallets.ListTransactions(r.Context(), wallet.TransactionQuery{
		WalletID: p.WalletID, From: fromPtr, To: toPtr, Cursor: cursor, Limit: limit,
	})
	if err != nil {
		writeWalletError(w, err)
		return
	}
	out := api.WalletTransactionsResponse{
		SpecVersion:  api.N11,
		Transactions: make([]api.WalletTransaction, 0, len(page.Transactions)),
	}
	for _, tx := range page.Transactions {
		item := api.WalletTransaction{
			Id:        tx.ID,
			Kind:      api.WalletTransactionKind(tx.Kind),
			Amount:    api.Money{Amount: tx.Amount, Currency: tx.Currency},
			CreatedAt: tx.CreatedAt,
			LedgerSeq: tx.LedgerSeq,
		}
		if strings.TrimSpace(tx.SourceRef) != "" {
			ref := tx.SourceRef
			item.SourceRef = &ref
		}
		out.Transactions = append(out.Transactions, item)
	}
	if page.NextCursor != "" {
		next := page.NextCursor
		out.NextCursor = &next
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
	case errors.Is(err, wallet.ErrInvalidQuery):
		apierr.WriteError(w, badRequest("invalid transaction query"))
	case errors.Is(err, wallet.ErrNotFound):
		e := apierr.New(apierr.CodeInternal, "wallet not found")
		e.HTTP = http.StatusNotFound
		apierr.WriteError(w, e)
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
