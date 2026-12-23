package tokenflow

// B5-14/C4-01 owner-side route choice, lock and contract listing. The owner
// web page is the only caller that can lock or unlock a saved choice; these
// methods scope every read/write to the session user's own contract (wallet
// ownership join, no existence oracle) and write trail rows with actor
// "user" in the same transaction as the change.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/tokencontract"
)

// OwnerWallet is one wallet belonging to the session user.
type OwnerWallet struct {
	ID       string
	RegionID string
	Currency string
}

// OwnerContract is the picker/trail metadata of one signed token contract
// owned by the session user. No secret material is carried.
type OwnerContract struct {
	ID       string
	Kind     string
	WalletID string
	RegionID string
	Currency string
	Model    string
	RecipeID string
	Quant    string
}

// OwnerPreferenceInput is the owner web form input for pin/always-best.
type OwnerPreferenceInput struct {
	UserID          string
	ContractID      string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	Note            string
	ExpectedVersion int
}

// OwnerLockInput is the owner web form input for lock/unlock.
type OwnerLockInput struct {
	UserID          string
	ContractID      string
	Locked          bool
	ExpectedVersion int
}

// OwnerRouteChangesInput is the owner history query.
type OwnerRouteChangesInput struct {
	UserID     string
	ContractID string
	Before     int64
	Limit      int
}

// ListOwnerWallets returns the session user's wallets.
func (s *Service) ListOwnerWallets(ctx context.Context, userID string) ([]OwnerWallet, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := db.New(tx).ListWalletsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]OwnerWallet, 0, len(rows))
	for _, w := range rows {
		out = append(out, OwnerWallet{ID: w.ID, RegionID: w.RegionID, Currency: w.Currency})
	}
	return out, nil
}

// ListOwnerContracts returns every signed active flow/plan contract across
// the session user's wallets.
func (s *Service) ListOwnerContracts(ctx context.Context, userID string) ([]OwnerContract, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	wallets, err := q.ListWalletsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]OwnerContract, 0)
	for _, w := range wallets {
		rows, err := q.ListWalletSignedTokenContracts(ctx, db.ListWalletSignedTokenContractsParams{
			WalletID: w.ID, Now: ts(now),
		})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out = append(out, OwnerContract{
				ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, RegionID: r.RegionID,
				Currency: r.Currency, Model: r.Model, RecipeID: r.RecipeID, Quant: r.Quant,
			})
		}
	}
	return out, nil
}

// GetOwnerContract loads one signed token contract owned by the session
// user, verifying the stored body hash. Another user's or unknown contract
// is ErrContractNotFound (no existence oracle).
func (s *Service) GetOwnerContract(ctx context.Context, userID, contractID string) (OwnerContract, error) {
	userID = strings.TrimSpace(userID)
	contractID = strings.TrimSpace(contractID)
	if userID == "" || contractID == "" {
		return OwnerContract{}, fmt.Errorf("%w: user_id and contract_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return OwnerContract{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	row, c, _, err := loadOwnerTokenContract(ctx, db.New(tx), contractID, userID, false)
	if err != nil {
		return OwnerContract{}, err
	}
	return OwnerContract{
		ID: row.ID, Kind: row.Kind, WalletID: row.WalletID, RegionID: row.RegionID,
		Currency: c.Currency, Model: c.Workload.Model, RecipeID: c.Workload.RecipeID,
		Quant: c.Workload.Quant,
	}, nil
}

func ownerTokenContractRowFrom(raw any) (tokenContractRow, error) {
	switch r := raw.(type) {
	case db.GetOwnerTokenContractRow:
		return tokenContractRow{
			ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, AgentID: r.AgentID,
			RegionID: r.RegionID, Body: r.Body, BodyHash: r.BodyHash,
			LesseeSig: r.LesseeSig, LessorSig: r.LessorSig, LedgerSeq: r.LedgerSeq,
		}, nil
	case db.GetOwnerTokenContractForUpdateRow:
		return tokenContractRow{
			ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, AgentID: r.AgentID,
			RegionID: r.RegionID, Body: r.Body, BodyHash: r.BodyHash,
			LesseeSig: r.LesseeSig, LessorSig: r.LessorSig, LedgerSeq: r.LedgerSeq,
		}, nil
	}
	return tokenContractRow{}, fmt.Errorf("%w: unknown owner token contract row type %T", ErrInvalidInput, raw)
}

func loadOwnerTokenContract(ctx context.Context, q *db.Queries, contractID, userID string, forUpdate bool) (tokenContractRow, tokencontract.TokenContract, [32]byte, error) {
	var raw any
	var err error
	if forUpdate {
		raw, err = q.GetOwnerTokenContractForUpdate(ctx, db.GetOwnerTokenContractForUpdateParams{ID: contractID, UserID: userID})
	} else {
		raw, err = q.GetOwnerTokenContract(ctx, db.GetOwnerTokenContractParams{ID: contractID, UserID: userID})
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, ErrContractNotFound
		}
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, err
	}
	row, err := ownerTokenContractRowFrom(raw)
	if err != nil {
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, err
	}
	c, hash, err := verifyTokenContractBody(row)
	if err != nil {
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, err
	}
	return row, c, hash, nil
}

func attachPreferenceProvider(view PreferenceView, providers map[string]*RouteProviderView) PreferenceView {
	if view.OfferID == "" {
		return view
	}
	if p := providers[view.OfferID]; p != nil && p.Text != "" {
		view.OfferProviderText = p.Text
		view.OfferProviderUntrusted = p.Untrusted
	}
	return view
}

// GetRoutePreferenceAsOwner reads one contract's saved choice, scoped to the
// session user. No row returns mode "default".
func (s *Service) GetRoutePreferenceAsOwner(ctx context.Context, userID, contractID string) (PreferenceView, error) {
	userID = strings.TrimSpace(userID)
	contractID = strings.TrimSpace(contractID)
	if userID == "" || contractID == "" {
		return PreferenceView{}, fmt.Errorf("%w: user_id and contract_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PreferenceView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, c, _, err := loadOwnerTokenContract(ctx, q, contractID, userID, false)
	if err != nil {
		return PreferenceView{}, err
	}
	pref, err := q.GetRoutePreference(ctx, row.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PreferenceView{
				ContractID: row.ID, Mode: PreferenceModeDefault,
				Fallback: preferenceFallbackNextBest, RequestType: preferenceRequestChat,
			}, nil
		}
		return PreferenceView{}, err
	}
	view := preferenceViewFromRow(pref)
	if providers, err := offerProviders(ctx, q, row.RegionID, c.Workload.RecipeID); err == nil {
		view = attachPreferenceProvider(view, providers)
	}
	return view, nil
}

// SetRoutePreferenceAsOwner saves the owner's pin/always-best choice. It
// works on a locked choice and keeps the lock (C4-01). The update, trail row
// and audit row are written in one transaction; owner scope is contract ->
// wallet -> user.
func (s *Service) SetRoutePreferenceAsOwner(ctx context.Context, in OwnerPreferenceInput) (PreferenceView, error) {
	in.UserID = strings.TrimSpace(in.UserID)
	in.ContractID = strings.TrimSpace(in.ContractID)
	mode := strings.TrimSpace(in.Mode)
	offerID := strings.TrimSpace(in.OfferID)
	fallback := strings.TrimSpace(in.Fallback)
	requestType := strings.TrimSpace(in.RequestType)
	note := strings.TrimSpace(in.Note)
	if in.UserID == "" || in.ContractID == "" {
		return PreferenceView{}, fmt.Errorf("%w: user_id and contract_id are required", ErrInvalidInput)
	}
	if mode != PreferenceModeAuto && mode != PreferenceModePinned {
		return PreferenceView{}, fmt.Errorf("%w: mode must be auto or pinned", ErrInvalidInput)
	}
	if mode == PreferenceModePinned && offerID == "" {
		return PreferenceView{}, fmt.Errorf("%w: offer_id is required when mode is pinned", ErrInvalidInput)
	}
	if mode == PreferenceModeAuto && offerID != "" {
		return PreferenceView{}, fmt.Errorf("%w: offer_id is not allowed when mode is auto", ErrInvalidInput)
	}
	if fallback == "" {
		fallback = preferenceFallbackNextBest
	}
	if fallback != preferenceFallbackNextBest && fallback != preferenceFallbackStop {
		return PreferenceView{}, fmt.Errorf("%w: fallback must be next_best or stop", ErrInvalidInput)
	}
	if requestType == "" {
		requestType = preferenceRequestChat
	}
	if requestType != preferenceRequestChat && requestType != preferenceRequestCoding && requestType != preferenceRequestLongDoc {
		return PreferenceView{}, fmt.Errorf("%w: request_type is invalid", ErrInvalidInput)
	}
	if utf8.RuneCountInString(note) > routelog.MaxNoteChars {
		return PreferenceView{}, fmt.Errorf("%w: note exceeds %d characters", ErrInvalidInput, routelog.MaxNoteChars)
	}
	if in.ExpectedVersion < 0 {
		return PreferenceView{}, fmt.Errorf("%w: expected_version must be non-negative", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PreferenceView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, c, _, err := loadOwnerTokenContract(ctx, q, in.ContractID, in.UserID, true)
	if err != nil {
		return PreferenceView{}, err
	}
	if c.Region != row.RegionID || c.Workload.RecipeID == "" || c.Workload.Model == "" {
		return PreferenceView{}, fmt.Errorf("%w: contract workload/region mismatch", ErrContractInvalid)
	}
	var cur *db.RoutePreference
	curRow, err := q.GetRoutePreference(ctx, row.ID)
	if err == nil {
		cur = &curRow
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return PreferenceView{}, err
	}
	providers, err := offerProviders(ctx, q, c.Region, c.Workload.RecipeID)
	if err != nil {
		return PreferenceView{}, err
	}
	if cur != nil {
		curPref := preferenceRow(*cur)
		if samePreference(curPref, mode, offerID, fallback, requestType) {
			if int(cur.Version) != in.ExpectedVersion {
				return PreferenceView{}, ErrPreferenceVersionConflict
			}
			return attachPreferenceProvider(preferenceViewFromRow(*cur), providers), nil
		}
	}
	if int32(in.ExpectedVersion) != versionOf(cur) {
		return PreferenceView{}, ErrPreferenceVersionConflict
	}
	if mode == PreferenceModePinned {
		if _, ok := providers[offerID]; !ok {
			return PreferenceView{}, ErrOfferNotForContract
		}
	}
	var snapshotID int64
	rankText := "not ranked"
	snap, err := q.GetLatestBoardSnapshot(ctx, db.GetLatestBoardSnapshotParams{
		RegionID: c.Region, RecipeID: c.Workload.RecipeID, RequestType: requestType,
	})
	if err == nil {
		snapshotID = snap.ID
		rankText = offerRankText(snap.Body, offerID)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return PreferenceView{}, err
	}
	var code string
	params := map[string]string{}
	if mode == PreferenceModePinned {
		toName := offerID
		if p := providers[offerID]; p != nil && p.Text != "" {
			toName = p.Text
		}
		code = "pinned_by_request"
		params["to"] = toName
		params["to_rank_text"] = rankText
	} else {
		code = "auto_by_request"
		params["request_type"] = requestType
	}
	var saved db.RoutePreference
	if cur == nil {
		saved, err = q.InsertRoutePreference(ctx, db.InsertRoutePreferenceParams{
			ContractID: row.ID, Mode: mode, OfferID: nullableText(offerID),
			Fallback: fallback, RequestType: requestType,
			SetByKind: "user", SetByID: in.UserID, UpdatedAt: ts(now),
		})
	} else {
		saved, err = q.UpdateRoutePreference(ctx, db.UpdateRoutePreferenceParams{
			Mode: mode, OfferID: nullableText(offerID), Fallback: fallback,
			RequestType: requestType, SetByKind: "user", SetByID: in.UserID,
			UpdatedAt: ts(now), ContractID: row.ID, ExpectedVersion: cur.Version,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return PreferenceView{}, ErrPreferenceVersionConflict
		}
	}
	if err != nil {
		return PreferenceView{}, err
	}
	fromOffer := ""
	var before *routelog.Preference
	if cur != nil {
		if cur.OfferID.Valid {
			fromOffer = cur.OfferID.String
		}
		p := preferenceRow(*cur)
		before = &p
	}
	after := preferenceFromInput(mode, offerID, fallback, requestType, saved.OwnerLocked)
	if _, err := routelog.Record(ctx, q, routelog.Entry{
		ContractID: row.ID, WalletID: row.WalletID, RegionID: row.RegionID,
		Kind: "preference_changed", ActorKind: "user", ActorID: in.UserID,
		FromOfferID: fromOffer, ToOfferID: offerID, Before: before, After: &after,
		Code: code, Params: params, Note: note, SnapshotID: snapshotID, At: now,
	}); err != nil {
		return PreferenceView{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PreferenceView{}, err
	}
	return attachPreferenceProvider(preferenceViewFromRow(saved), providers), nil
}

// SetRouteLock locks or unlocks an existing saved choice. There must be a
// saved choice first (ErrPreferenceNotFound, 409). A conflicting expected
// version is ErrPreferenceVersionConflict (409). An unchanged lock writes
// nothing and logs nothing.
func (s *Service) SetRouteLock(ctx context.Context, in OwnerLockInput) (PreferenceView, error) {
	in.UserID = strings.TrimSpace(in.UserID)
	in.ContractID = strings.TrimSpace(in.ContractID)
	if in.UserID == "" || in.ContractID == "" {
		return PreferenceView{}, fmt.Errorf("%w: user_id and contract_id are required", ErrInvalidInput)
	}
	if in.ExpectedVersion < 0 {
		return PreferenceView{}, fmt.Errorf("%w: expected_version must be non-negative", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PreferenceView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, c, _, err := loadOwnerTokenContract(ctx, q, in.ContractID, in.UserID, true)
	if err != nil {
		return PreferenceView{}, err
	}
	cur, err := q.GetRoutePreference(ctx, row.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PreferenceView{}, ErrPreferenceNotFound
		}
		return PreferenceView{}, err
	}
	providers, err := offerProviders(ctx, q, c.Region, c.Workload.RecipeID)
	if err != nil {
		return PreferenceView{}, err
	}
	if cur.OwnerLocked == in.Locked {
		if int(cur.Version) != in.ExpectedVersion {
			return PreferenceView{}, ErrPreferenceVersionConflict
		}
		return attachPreferenceProvider(preferenceViewFromRow(cur), providers), nil
	}
	if int32(in.ExpectedVersion) != cur.Version {
		return PreferenceView{}, ErrPreferenceVersionConflict
	}
	saved, err := q.UpdateRoutePreferenceLock(ctx, db.UpdateRoutePreferenceLockParams{
		OwnerLocked: in.Locked, SetByKind: "user", SetByID: in.UserID,
		UpdatedAt: ts(now), ContractID: row.ID, ExpectedVersion: cur.Version,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PreferenceView{}, ErrPreferenceVersionConflict
	}
	if err != nil {
		return PreferenceView{}, err
	}
	var snapshotID int64
	if snap, err := q.GetLatestBoardSnapshot(ctx, db.GetLatestBoardSnapshotParams{
		RegionID: c.Region, RecipeID: c.Workload.RecipeID, RequestType: cur.RequestType,
	}); err == nil {
		snapshotID = snap.ID
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return PreferenceView{}, err
	}
	before := preferenceRow(cur)
	after := before
	after.OwnerLocked = in.Locked
	code := "locked_by_owner"
	if !in.Locked {
		code = "unlocked_by_owner"
	}
	if _, err := routelog.Record(ctx, q, routelog.Entry{
		ContractID: row.ID, WalletID: row.WalletID, RegionID: row.RegionID,
		Kind: "lock_changed", ActorKind: "user", ActorID: in.UserID,
		Before: &before, After: &after, Code: code,
		Params: map[string]string{}, SnapshotID: snapshotID, At: now,
	}); err != nil {
		return PreferenceView{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PreferenceView{}, err
	}
	return attachPreferenceProvider(preferenceViewFromRow(saved), providers), nil
}

// GetOwnerRouteChanges returns one contract's trail, newest first, scoped to
// the session user. Agent actors carry the agent display name for the page.
func (s *Service) GetOwnerRouteChanges(ctx context.Context, in OwnerRouteChangesInput) (RouteChangesResult, error) {
	in.UserID = strings.TrimSpace(in.UserID)
	in.ContractID = strings.TrimSpace(in.ContractID)
	if in.UserID == "" || in.ContractID == "" {
		return RouteChangesResult{}, fmt.Errorf("%w: user_id and contract_id are required", ErrInvalidInput)
	}
	limit := in.Limit
	if limit == 0 {
		limit = defaultRouteChangesLimit
	}
	if limit < 1 || limit > maxRouteChangesLimit {
		return RouteChangesResult{}, fmt.Errorf("%w: limit must be 1..%d", ErrInvalidInput, maxRouteChangesLimit)
	}
	if in.Before < 0 {
		return RouteChangesResult{}, fmt.Errorf("%w: before must be non-negative", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return RouteChangesResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, c, _, err := loadOwnerTokenContract(ctx, q, in.ContractID, in.UserID, false)
	if err != nil {
		return RouteChangesResult{}, err
	}
	providers, err := offerProviders(ctx, q, row.RegionID, c.Workload.RecipeID)
	if err != nil {
		return RouteChangesResult{}, err
	}
	rows, err := q.ListRouteChanges(ctx, db.ListRouteChangesParams{
		WalletID: row.WalletID, ContractID: row.ID, BeforeID: in.Before, FetchLimit: int32(limit + 1),
	})
	if err != nil {
		return RouteChangesResult{}, err
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	agents, err := q.ListAgentsByWallet(ctx, row.WalletID)
	if err != nil {
		return RouteChangesResult{}, err
	}
	names := make(map[string]string, len(agents))
	for _, a := range agents {
		names[a.ID] = a.DisplayName
	}
	out := RouteChangesResult{Changes: make([]RouteChangeView, 0, len(rows)), HasMore: hasMore}
	for _, r := range rows {
		view, err := routeChangeViewFromRow(r, providers)
		if err != nil {
			return RouteChangesResult{}, err
		}
		if view.Actor.Kind == "agent" {
			view.Actor.Name = names[view.Actor.ID]
		}
		out.Changes = append(out.Changes, view)
	}
	if hasMore && len(out.Changes) > 0 {
		out.NextBefore = out.Changes[len(out.Changes)-1].ID
	}
	return out, nil
}
