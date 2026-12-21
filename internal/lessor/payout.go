// Package lessor: payout stub (B3-08, IMPLEMENTATION §6.16, DESIGN §0.3).
//
// The platform sets the price and the owner accrues a configured share in
// lessor_accounts (the billing package writes the accruals and reversals
// in the money transactions). Getting that money OUT of the platform is a
// real payment rail — a launch-gate, owner-approved task. Until then the
// PayoutRail interface has exactly one implementation, the Stub, which
// records a payout request (payouts row 'pending' + payout.requested
// event + audit row) and NOTHING else:
//
//   - no rail integration, no real money movement;
//   - no automatic payout (nothing ever moves a payouts row from
//     'pending' — a real rail will, out-of-band, when it lands);
//   - the stub never debits a lessor_accounts balance (the account is a
//     balance-sheet line, §6.16) and never touches a renter wallet.
//
// B3-09 wires the owner-console route on top of Service.RequestPayout;
// this task ships the service + stub only (no API route moves money).

package lessor

import (
	"context"
	"errors"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

// PayoutRequest is one owner payout request (the acting owner's region and
// currency — the account is per (owner, region, currency), hard rule 10).
// WalletID/AgentID identify the acting agent (the events table is
// wallet-scoped and NOT NULL on wallet_id); OwnerID is the lessor user the
// request belongs to.
type PayoutRequest struct {
	OwnerID  string
	RegionID string
	Currency string
	// Amount is the requested payout amount (>= 0, exact decimal). The
	// stub records it as requested and never checks or debits the
	// lessor_accounts balance.
	Amount money.Amount
	// WalletID is the acting agent's wallet (event scope).
	WalletID string
	// AgentID is the acting agent (audit scope; may be empty for a
	// human-only session — the B3-09 owner console passes "", which
	// scopes the event platform-side).
	AgentID string
	// IdempotencyKey scopes the request's dedupe: one payouts row per
	// (owner, key). A resubmitted request with the same key returns the
	// recorded record and never writes a second row (B3-09: the owner
	// console issues one key per rendered payout form, so a re-posted
	// form is an idempotent replay).
	IdempotencyKey string
	// Now stamps the request (the transaction's logical now).
	Now time.Time
}

// PayoutRecord is the stored payout request.
type PayoutRecord struct {
	ID        string
	OwnerID   string
	RegionID  string
	Currency  string
	Amount    money.Amount
	Status    string // 'pending' for the stub; 'paid'/'failed' exist for the future rail
	CreatedAt time.Time
}

// PayoutStatusPending is the stub's only status: a recorded, not-yet-served
// request. The stub never transitions it (no rail, no automatic payout).
const PayoutStatusPending = "pending"

// PayoutRail is the payout integration contract (§6.16). B3-08 ships the
// Stub only; the launch gate swaps in a real rail via an owner-approved
// task (DESIGN launch gate: "real payment rails"). A rail's RequestPayout
// records the request and must NOT move money from lessor_accounts or a
// renter wallet — money leaves the platform out-of-band against the
// recorded request (a real rail will move the row to paid/failed).
type PayoutRail interface {
	RequestPayout(ctx context.Context, in PayoutRequest) (PayoutRecord, error)
}

// ErrPayoutUnavailable is returned by Service.RequestPayout when no
// PayoutRail is configured (fail closed — a payout request is a write and
// must never silently no-op).
var ErrPayoutUnavailable = errors.New("lessor: payout rail not configured")

// ErrPayoutRegionMismatch is returned when a payout request's currency
// disagrees with the region's settlement currency (regions.currency —
// hard rule 10: a wallet, node, schedule and contract share one region and
// one currency), or when the region cannot be resolved (fail closed — no
// oracle, no row). It maps to 422 REGION_MISMATCH at the API boundary
// (hard rule 1) and the amount is NEVER converted (money is exact decimal
// in one currency; cross-currency arithmetic is refused).
var ErrPayoutRegionMismatch = errors.New("lessor: payout currency does not match the region currency")
