package lease_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/lease"
)

// TestInt_ContractProposalGenerateApproveExpire pins the platform-side
// contract proposal generation/approval flow (DESIGN §5.4 condition 5,
// §6.3 contract.proposed): generation creates a pending proposal + linked
// contract_change confirmation + untrusted-marked wallet event + audit,
// blocks a second pending proposal and renewal condition 5, human approval on
// the confirmation marks the proposal approved, and expiry marks it expired.
func TestInt_ContractProposalGenerateApproveExpire(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("cpprop%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)
	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	draft, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v, want draft", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Platform proposals target live leases (active/expiring); a signed-only
	// lease is rejected.
	if _, err := svc.ProposeContractChange(ctx, lease.ContractProposalInput{
		LeaseID: draft.LeaseID,
		Changes: []lease.ContractTermChange{{Field: "rate_per_day_list", Current: "69.00", Proposed: "75.00"}},
	}); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("proposal on signed lease err = %v, want ErrInvalidStateTransition", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'active' WHERE id = $1`, draft.LeaseID); err != nil {
		t.Fatalf("activate lease: %v", err)
	}

	changes := []lease.ContractTermChange{
		{Field: "rate_per_day_list", Current: "69.00", Proposed: "75.00"},
		{Field: "usage_price_ref", Current: "usage-cn-gd-dsv41f-2026-12", Proposed: "usage-cn-gd-dsv41f-2027-01"},
	}
	// Validation failures write nothing.
	for _, bad := range []lease.ContractProposalInput{
		{LeaseID: draft.LeaseID, Changes: nil},
		{LeaseID: draft.LeaseID, Changes: []lease.ContractTermChange{{Field: "x", Current: "a", Proposed: "b"}, {Field: "x", Current: "c", Proposed: "d"}}},
		{LeaseID: draft.LeaseID, Changes: []lease.ContractTermChange{{Field: "x", Current: "a", Proposed: "b\x00c"}}},
		{LeaseID: draft.LeaseID, Changes: changes, Deadline: now0.Add(-time.Hour)},
		{LeaseID: "ls_missing_" + suffix, Changes: changes},
	} {
		if _, err := svc.ProposeContractChange(ctx, bad); !errors.Is(err, lease.ErrInvalidInput) && !errors.Is(err, lease.ErrLeaseNotFound) {
			t.Fatalf("bad proposal err = %v, want ErrInvalidInput/ErrLeaseNotFound", err)
		}
	}
	var proposalRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM contract_proposals WHERE lease_id = $1`, draft.LeaseID).Scan(&proposalRows); err != nil || proposalRows != 0 {
		t.Fatalf("proposal rows after invalid inputs = %d err=%v, want 0", proposalRows, err)
	}

	res, err := svc.ProposeContractChange(ctx, lease.ContractProposalInput{
		LeaseID: draft.LeaseID, Changes: changes, Note: "platform rate update", Deadline: now0.Add(72 * time.Hour),
	})
	if err != nil {
		t.Fatalf("ProposeContractChange: %v", err)
	}
	if !strings.HasPrefix(res.ProposalID, "cp_") || res.ConfirmationID != res.ProposalID || res.Status != "pending" ||
		res.LeaseID != draft.LeaseID || !res.Deadline.Equal(now0.Add(72*time.Hour)) || len(res.Changes) != 2 {
		t.Fatalf("proposal result = %+v", res)
	}
	var propStatus string
	var propBody []byte
	var propDeadline time.Time
	if err := pool.QueryRow(ctx, `SELECT status, body, deadline FROM contract_proposals WHERE id = $1 AND lease_id = $2`,
		res.ProposalID, draft.LeaseID).Scan(&propStatus, &propBody, &propDeadline); err != nil {
		t.Fatalf("query contract proposal: %v", err)
	}
	if propStatus != "pending" || !propDeadline.Equal(now0.Add(72*time.Hour)) {
		t.Fatalf("stored proposal status=%q deadline=%v", propStatus, propDeadline)
	}
	var bodyDoc struct {
		LeaseID      string                     `json:"lease_id"`
		ContractID   string                     `json:"contract_id"`
		ContractHash string                     `json:"contract_hash"`
		Changes      []lease.ContractTermChange `json:"changes"`
		Note         string                     `json:"note"`
	}
	if err := json.Unmarshal(propBody, &bodyDoc); err != nil || bodyDoc.LeaseID != draft.LeaseID ||
		bodyDoc.ContractID != draft.Contract.ContractID || !strings.HasPrefix(bodyDoc.ContractHash, "sha256:") ||
		len(bodyDoc.Changes) != 2 || bodyDoc.Note != "platform rate update" {
		t.Fatalf("proposal body = %s err=%v", propBody, err)
	}
	// Confirmation kind contract_change pending, subject canonical hash valid.
	var confKind, confStatus string
	var subject, subjectHash []byte
	if err := pool.QueryRow(ctx, `SELECT kind, status, subject, subject_hash FROM confirmations WHERE id = $1`, res.ProposalID).
		Scan(&confKind, &confStatus, &subject, &subjectHash); err != nil {
		t.Fatalf("query confirmation: %v", err)
	}
	canonical, err := canonjson.Canonicalize(subject)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(canonical)
	if confKind != "contract_change" || confStatus != "pending" || len(subjectHash) != 32 || string(subjectHash) != string(wantHash[:]) {
		t.Fatalf("confirmation kind=%q status=%q hash=%s want=%x", confKind, confStatus, hex.EncodeToString(subjectHash), wantHash)
	}
	var subjectDoc struct {
		Action             string                     `json:"action"`
		Currency           string                     `json:"currency"`
		ContractHashPrefix string                     `json:"contract_hash_prefix"`
		Changes            []lease.ContractTermChange `json:"changes"`
	}
	if err := json.Unmarshal(canonical, &subjectDoc); err != nil || subjectDoc.Action != "contract_change" ||
		subjectDoc.Currency != "CNY" || len(subjectDoc.Changes) != 2 || strings.Contains(string(canonical), "platform rate update") {
		t.Fatalf("confirmation subject = %s err=%v", canonical, err)
	}
	// Event wallet-scoped, marked untrusted (SI-19), carrying the changes/note.
	var eventPayload []byte
	if err := pool.QueryRow(ctx, `SELECT payload FROM events
		WHERE wallet_id = $1 AND agent_id = $2 AND type = 'contract.proposed' AND payload->>'proposal_id' = $3`,
		f.walletID, f.agentID, res.ProposalID).Scan(&eventPayload); err != nil {
		t.Fatalf("query contract.proposed event: %v", err)
	}
	var ev struct {
		ProposalID     string                     `json:"proposal_id"`
		ConfirmationID string                     `json:"confirmation_id"`
		LeaseID        string                     `json:"lease_id"`
		Untrusted      bool                       `json:"untrusted"`
		Changes        []lease.ContractTermChange `json:"changes"`
		Note           string                     `json:"note"`
	}
	if err := json.Unmarshal(eventPayload, &ev); err != nil || ev.ProposalID != res.ProposalID ||
		ev.ConfirmationID != res.ProposalID || ev.LeaseID != draft.LeaseID || !ev.Untrusted ||
		len(ev.Changes) != 2 || ev.Note != "platform rate update" {
		t.Fatalf("contract.proposed payload = %s err=%v", eventPayload, err)
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'contract.proposed' AND result = $2`,
		f.agentID, res.ProposalID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("contract.proposed audits = %d err=%v, want 1", audits, err)
	}
	store := db.NewStore(pool)
	if pending, err := db.New(pool).HasPendingContractProposal(ctx, draft.LeaseID); err != nil || !pending {
		t.Fatalf("HasPendingContractProposal = %v err=%v, want true", pending, err)
	}
	// One pending proposal per lease: a second proposal is refused, no rows.
	if _, err := svc.ProposeContractChange(ctx, lease.ContractProposalInput{LeaseID: draft.LeaseID, Changes: changes}); !errors.Is(err, lease.ErrContractProposalPending) {
		t.Fatalf("second pending proposal err = %v, want ErrContractProposalPending", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM contract_proposals WHERE lease_id = $1`, draft.LeaseID).Scan(&proposalRows); err != nil || proposalRows != 1 {
		t.Fatalf("proposal rows after second attempt = %d err=%v, want 1", proposalRows, err)
	}

	// Human approval via the existing confirmation flow marks the proposal
	// approved in the same transaction (condition 5 unblocks).
	approvalSvc, err := approval.NewService(store, approval.Config{
		RPID: "app.ql.example", RPOrigins: []string{"https://app.ql.example"},
		Now: func() time.Time { return now0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	approved, token, err := approvalSvc.ApproveConfirmation(ctx, f.userID, res.ProposalID)
	if err != nil {
		t.Fatalf("ApproveConfirmation: %v", err)
	}
	if approved.Status != approval.ConfirmationApproved || len(token) < 40 {
		t.Fatalf("approved confirmation = %+v tokenLen=%d", approved, len(token))
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM contract_proposals WHERE id = $1`, res.ProposalID).Scan(&propStatus); err != nil || propStatus != "approved" {
		t.Fatalf("proposal status after approval = %q err=%v, want approved", propStatus, err)
	}
	if pending, err := db.New(pool).HasPendingContractProposal(ctx, draft.LeaseID); err != nil || pending {
		t.Fatalf("HasPendingContractProposal after approval = %v err=%v, want false", pending, err)
	}
	// Re-approval stays refused and does not duplicate events.
	if _, _, err := approvalSvc.ApproveConfirmation(ctx, f.userID, res.ProposalID); !errors.Is(err, approval.ErrConfirmationNotPending) {
		t.Fatalf("second approval err = %v, want ErrConfirmationNotPending", err)
	}

	// Expiry: a pending proposal whose deadline passes is marked expired with
	// its confirmation, unblocking condition 5 without approval.
	res2, err := svc.ProposeContractChange(ctx, lease.ContractProposalInput{
		LeaseID: draft.LeaseID, Changes: changes, Deadline: now0.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("second proposal: %v", err)
	}
	expired, err := store.ExpireDueConfirmations(ctx, now0.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("ExpireDueConfirmations: %v", err)
	}
	found := false
	for _, item := range expired {
		if item.ID == res2.ProposalID {
			found = true
		}
	}
	if !found {
		t.Fatalf("ExpireDueConfirmations did not expire %s: %+v", res2.ProposalID, expired)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM contract_proposals WHERE id = $1`, res2.ProposalID).Scan(&propStatus); err != nil || propStatus != "expired" {
		t.Fatalf("proposal status after expiry = %q err=%v, want expired", propStatus, err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res2.ProposalID).Scan(&confStatus); err != nil || confStatus != "expired" {
		t.Fatalf("confirmation status after expiry = %q err=%v, want expired", confStatus, err)
	}
}
