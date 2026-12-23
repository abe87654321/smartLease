package tokenflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/tokencontract"
)

// B5-11 (docs/PERFORMANCE-BILLBOARD-BUILD.md §7.4/§8.1): the saved route
// choice for a token contract and its append-only trail. The preference
// routes are agent-authenticated (/v1): only the owner web page (B5-14) can
// lock/unlock a choice, so no API input carries a lock field and the update
// query never writes owner_locked.
var (
	// ErrPreferenceLocked is returned when the owner locked the saved choice
	// and an agent tries to change it (403 HUMAN_APPROVAL_REQUIRED).
	ErrPreferenceLocked = errors.New("tokenflow: route preference is locked by the owner")
	// ErrPreferenceVersionConflict is returned when expected_version differs
	// from the stored row version (409 INVALID_STATE_TRANSITION).
	ErrPreferenceVersionConflict = errors.New("tokenflow: route preference version conflict")
	// ErrOfferNotForContract is returned when offer_id does not exist for
	// the contract's region and recipe (400; another variant needs a new
	// contract).
	ErrOfferNotForContract = errors.New("tokenflow: offer does not match this contract's variant")
	// ErrPreferenceNotFound is returned when the owner tries to lock or
	// unlock before a saved choice exists (B5-14/C4-01; 409).
	ErrPreferenceNotFound = errors.New("tokenflow: route preference not found")
)

const (
	// PreferenceModeDefault is the read-only view mode when no row exists.
	PreferenceModeDefault = "default"
	// PreferenceModeAuto always uses the best provider for the request type.
	PreferenceModeAuto = "auto"
	// PreferenceModePinned uses one saved offer.
	PreferenceModePinned = "pinned"

	preferenceFallbackNextBest = "next_best"
	preferenceFallbackStop     = "stop"
	preferenceRequestChat      = "chat"
	preferenceRequestCoding    = "coding"
	preferenceRequestLongDoc   = "long_doc"

	defaultRouteChangesLimit = 50
	maxRouteChangesLimit     = 100
)

// PreferenceView is the saved route choice shown by the API. Mode "default"
// with Version 0 means no row exists (today's behaviour).
type PreferenceView struct {
	ContractID  string
	Mode        string
	OfferID     string
	Fallback    string
	RequestType string
	OwnerLocked bool
	Version     int
	SetByKind   string
	SetByID     string
	UpdatedAt   time.Time
	// OfferProviderText/Untrusted resolve the saved pinned offer for the
	// owner web page (B5-14); third-party lessor names are untrusted.
	OfferProviderText      string
	OfferProviderUntrusted bool
}

// SetPreferenceInput is the PUT route-preference request.
type SetPreferenceInput struct {
	ContractID      string
	AgentID         string
	WalletID        string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	Note            string
	ExpectedVersion int
}

// RouteChangesInput is the GET route-changes query.
type RouteChangesInput struct {
	ContractID string
	AgentID    string
	WalletID   string
	Before     int64
	Limit      int
}

// RouteProviderView is the provider display text for a trail offer. Lessor
// display names are third-party text (Untrusted true).
type RouteProviderView struct {
	Text      string
	Untrusted bool
}

// RouteOfferRefView is the from/to offer reference in a trail entry.
type RouteOfferRefView struct {
	OfferID  string
	Provider *RouteProviderView
}

// RouteActorView is who made a change.
type RouteActorView struct {
	Kind string
	ID   string
	// Name is the agent display name for agent actors (owner history page).
	Name string
}

// RouteReasonView is the server-built reason of a trail entry.
type RouteReasonView struct {
	Code      string
	Text      string
	Params    map[string]string
	Untrusted bool
}

// RouteChangeView is one route_changes row with resolved provider names.
type RouteChangeView struct {
	ID         int64
	At         time.Time
	Kind       string
	Actor      RouteActorView
	From       *RouteOfferRefView
	To         *RouteOfferRefView
	Before     *routelog.Preference
	After      *routelog.Preference
	Reason     RouteReasonView
	Note       string
	SessionID  string
	SnapshotID int64
}

// RouteChangesResult is one page of the contract trail (newest first).
type RouteChangesResult struct {
	Changes    []RouteChangeView
	HasMore    bool
	NextBefore int64
}

func preferenceViewFromRow(r db.RoutePreference) PreferenceView {
	offer := ""
	if r.OfferID.Valid {
		offer = r.OfferID.String
	}
	return PreferenceView{
		ContractID:  r.ContractID,
		Mode:        r.Mode,
		OfferID:     offer,
		Fallback:    r.Fallback,
		RequestType: r.RequestType,
		OwnerLocked: r.OwnerLocked,
		Version:     int(r.Version),
		SetByKind:   r.SetByKind,
		SetByID:     r.SetByID,
		UpdatedAt:   timeFrom(r.UpdatedAt),
	}
}

func preferenceFromInput(mode, offerID, fallback, requestType string, locked bool) routelog.Preference {
	return routelog.Preference{
		Mode: mode, OfferID: offerID, Fallback: fallback,
		RequestType: requestType, OwnerLocked: locked,
	}
}

func preferenceRow(r db.RoutePreference) routelog.Preference {
	offer := ""
	if r.OfferID.Valid {
		offer = r.OfferID.String
	}
	return preferenceFromInput(r.Mode, offer, r.Fallback, r.RequestType, r.OwnerLocked)
}

func samePreference(p routelog.Preference, mode, offerID, fallback, requestType string) bool {
	return p.Mode == mode && p.OfferID == offerID && p.Fallback == fallback && p.RequestType == requestType
}

// GetRoutePreference returns the saved choice for one token contract (scoped
// to the calling agent and wallet; cross-agent/cross-wallet is the same
// ErrContractNotFound as unknown). No row returns mode "default".
func (s *Service) GetRoutePreference(ctx context.Context, in GetInput) (PreferenceView, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return PreferenceView{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PreferenceView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, _, _, err := loadOwnedTokenContract(ctx, q, in.ContractID, in.AgentID, in.WalletID, false)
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
	return preferenceViewFromRow(pref), nil
}

// routePreferenceWrite is the validated form/body input of a route choice,
// shared by the agent API path and the owner account-console path (C4-01).
type routePreferenceWrite struct {
	ContractID      string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	Note            string
	ExpectedVersion int
}

// routePreferenceLoader loads and verifies the contract under the caller's
// ownership scope (agent+wallet for /v1, session user contract->wallet->user
// for /account), locking the contract row for the write transaction.
type routePreferenceLoader func(ctx context.Context, q *db.Queries, contractID string, forUpdate bool) (tokenContractRow, tokencontract.TokenContract, [32]byte, error)

// SetRoutePreference writes the saved choice in one transaction: lock the
// contract row, verify ownership, check the lock, validate the offer for the
// contract's region+recipe, write the row (optimistic expected_version) and
// record the trail + audit row in the same transaction.
func (s *Service) SetRoutePreference(ctx context.Context, in SetPreferenceInput) (PreferenceView, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return PreferenceView{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	agentID, walletID := in.AgentID, in.WalletID
	return s.setRoutePreference(ctx, "agent", in.AgentID, routePreferenceWrite{
		ContractID: in.ContractID, Mode: in.Mode, OfferID: in.OfferID,
		Fallback: in.Fallback, RequestType: in.RequestType, Note: in.Note,
		ExpectedVersion: in.ExpectedVersion,
	}, func(ctx context.Context, q *db.Queries, contractID string, forUpdate bool) (tokenContractRow, tokencontract.TokenContract, [32]byte, error) {
		return loadOwnedTokenContract(ctx, q, contractID, agentID, walletID, forUpdate)
	})
}

// setRoutePreference is the shared inner preference write. ActorKind is
// "agent" (locked choices refuse with a switch_refused trail row) or "user"
// (the owner can change a locked choice and keeps the lock). The preference
// row, route_changes trail row and audit_log row commit together.
func (s *Service) setRoutePreference(ctx context.Context, actorKind, actorID string, in routePreferenceWrite, load routePreferenceLoader) (PreferenceView, error) {
	mode := strings.TrimSpace(in.Mode)
	offerID := strings.TrimSpace(in.OfferID)
	fallback := strings.TrimSpace(in.Fallback)
	requestType := strings.TrimSpace(in.RequestType)
	note := strings.TrimSpace(in.Note)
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
	rolledBack := false
	rollback := func() {
		if !rolledBack {
			_ = tx.Rollback(ctx)
			rolledBack = true
		}
	}
	defer rollback()
	q := db.New(tx)
	row, c, _, err := load(ctx, q, in.ContractID, true)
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

	// Saving the same choice again changes nothing and logs nothing. A stale
	// expected_version is still a version conflict (409), even when the
	// requested choice equals the saved one — never a switch_refused row.
	if cur != nil {
		curPref := preferenceRow(*cur)
		if samePreference(curPref, mode, offerID, fallback, requestType) {
			if int(cur.Version) != in.ExpectedVersion {
				return PreferenceView{}, ErrPreferenceVersionConflict
			}
			view := preferenceViewFromRow(*cur)
			if actorKind == "user" {
				providers, err := offerProviders(ctx, q, c.Region, c.Workload.RecipeID)
				if err != nil {
					return PreferenceView{}, err
				}
				view = attachPreferenceProvider(view, providers)
			}
			return view, nil
		}
	}

	providers, err := offerProviders(ctx, q, c.Region, c.Workload.RecipeID)
	if err != nil {
		return PreferenceView{}, err
	}
	if actorKind == "agent" && cur != nil && cur.OwnerLocked {
		// A refused switch rolls back its main transaction, then writes the
		// switch_refused row in a new short transaction (if that write fails
		// the refusal is not returned — the caller gets the 500).
		fromOffer := ""
		beforePref := preferenceRow(*cur)
		if cur.OfferID.Valid {
			fromOffer = cur.OfferID.String
		}
		rollback()
		toName := "the best provider"
		if mode == PreferenceModePinned {
			if p := providers[offerID]; p != nil && p.Text != "" {
				toName = p.Text
			} else {
				toName = offerID
			}
		}
		if err := s.recordSwitchRefused(ctx, row.ID, row.WalletID, row.RegionID, fromOffer, offerID,
			beforePref, toName, note, actorID, now); err != nil {
			return PreferenceView{}, err
		}
		return PreferenceView{}, ErrPreferenceLocked
	}
	if int32(in.ExpectedVersion) != versionOf(cur) {
		return PreferenceView{}, ErrPreferenceVersionConflict
	}
	if mode == PreferenceModePinned {
		// The offer must belong to this contract's region + recipe. Use the
		// variant provider map (all deployments of the variant, including
		// disabled/suspended ones) rather than the live router-eligible
		// catalog: a saved choice remains valid when its lessor is suspended
		// or its node retires; availability is a session-time concern.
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
			ContractID:  row.ID,
			Mode:        mode,
			OfferID:     nullableText(offerID),
			Fallback:    fallback,
			RequestType: requestType,
			SetByKind:   actorKind,
			SetByID:     actorID,
			UpdatedAt:   ts(now),
		})
	} else {
		saved, err = q.UpdateRoutePreference(ctx, db.UpdateRoutePreferenceParams{
			Mode:            mode,
			OfferID:         nullableText(offerID),
			Fallback:        fallback,
			RequestType:     requestType,
			SetByKind:       actorKind,
			SetByID:         actorID,
			UpdatedAt:       ts(now),
			ContractID:      row.ID,
			ExpectedVersion: cur.Version,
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
	auditAgentID := ""
	if actorKind == "agent" {
		auditAgentID = actorID
	}
	after := preferenceFromInput(mode, offerID, fallback, requestType, saved.OwnerLocked)
	if _, err := routelog.Record(ctx, q, routelog.Entry{
		ContractID:   row.ID,
		WalletID:     row.WalletID,
		RegionID:     row.RegionID,
		Kind:         "preference_changed",
		ActorKind:    actorKind,
		ActorID:      actorID,
		AuditAgentID: auditAgentID,
		FromOfferID:  fromOffer,
		ToOfferID:    offerID,
		Before:       before,
		After:        &after,
		Code:         code,
		Params:       params,
		Note:         note,
		SnapshotID:   snapshotID,
		At:           now,
	}); err != nil {
		return PreferenceView{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PreferenceView{}, err
	}
	rolledBack = true
	view := preferenceViewFromRow(saved)
	if actorKind == "user" {
		view = attachPreferenceProvider(view, providers)
	}
	return view, nil
}

func versionOf(cur *db.RoutePreference) int32 {
	if cur == nil {
		return 0
	}
	return cur.Version
}

func (s *Service) recordSwitchRefused(ctx context.Context, contractID, walletID, regionID, fromOffer, toOffer string,
	before routelog.Preference, toName, note, agentID string, at time.Time) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	afterPref := before
	// The refused change leaves no saved-choice change; before = the saved
	// choice at the time, after = nil.
	if _, err := routelog.Record(ctx, q, routelog.Entry{
		ContractID:   contractID,
		WalletID:     walletID,
		RegionID:     regionID,
		Kind:         "switch_refused",
		ActorKind:    "agent",
		ActorID:      agentID,
		AuditAgentID: agentID,
		FromOfferID:  fromOffer,
		ToOfferID:    toOffer,
		Before:       &afterPref,
		Code:         "choice_locked",
		Params:       map[string]string{"to": toName},
		Note:         note,
		At:           at,
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListRouteChanges returns the contract's trail, newest first, scoped to the
// contract's agent+wallet (cross-wallet/unknown = ErrContractNotFound). The
// wallet filter is applied in SQL as well as the ownership check.
func (s *Service) ListRouteChanges(ctx context.Context, in RouteChangesInput) (RouteChangesResult, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return RouteChangesResult{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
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
	row, c, _, err := loadOwnedTokenContract(ctx, q, in.ContractID, in.AgentID, in.WalletID, false)
	if err != nil {
		return RouteChangesResult{}, err
	}
	providers, err := offerProviders(ctx, q, row.RegionID, c.Workload.RecipeID)
	if err != nil {
		return RouteChangesResult{}, err
	}
	rows, err := q.ListRouteChanges(ctx, db.ListRouteChangesParams{
		WalletID:   in.WalletID,
		ContractID: row.ID,
		BeforeID:   in.Before,
		FetchLimit: int32(limit + 1),
	})
	if err != nil {
		return RouteChangesResult{}, err
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	out := RouteChangesResult{Changes: make([]RouteChangeView, 0, len(rows)), HasMore: hasMore}
	for _, r := range rows {
		view, err := routeChangeViewFromRow(r, providers)
		if err != nil {
			return RouteChangesResult{}, err
		}
		out.Changes = append(out.Changes, view)
	}
	if hasMore && len(out.Changes) > 0 {
		out.NextBefore = out.Changes[len(out.Changes)-1].ID
	}
	return out, nil
}

func routeChangeViewFromRow(r db.RouteChange, providers map[string]*RouteProviderView) (RouteChangeView, error) {
	view := RouteChangeView{
		ID:     r.ID,
		At:     timeFrom(r.CreatedAt),
		Kind:   r.Kind,
		Actor:  RouteActorView{Kind: r.ActorKind},
		Note:   r.Note.String,
		Reason: RouteReasonView{Code: r.ReasonCode, Text: r.ReasonText},
	}
	if r.ActorID.Valid {
		view.Actor.ID = r.ActorID.String
	}
	if r.FromOfferID.Valid && r.FromOfferID.String != "" {
		view.From = &RouteOfferRefView{OfferID: r.FromOfferID.String, Provider: providers[r.FromOfferID.String]}
	}
	if r.ToOfferID.Valid && r.ToOfferID.String != "" {
		view.To = &RouteOfferRefView{OfferID: r.ToOfferID.String, Provider: providers[r.ToOfferID.String]}
	}
	if len(r.Before) > 0 {
		var p routelog.Preference
		if err := json.Unmarshal(r.Before, &p); err != nil {
			return RouteChangeView{}, fmt.Errorf("%w: route change before: %v", ErrContractInvalid, err)
		}
		view.Before = &p
	}
	if len(r.After) > 0 {
		var p routelog.Preference
		if err := json.Unmarshal(r.After, &p); err != nil {
			return RouteChangeView{}, fmt.Errorf("%w: route change after: %v", ErrContractInvalid, err)
		}
		view.After = &p
	}
	if len(r.ReasonParams) > 0 {
		if err := json.Unmarshal(r.ReasonParams, &view.Reason.Params); err != nil {
			return RouteChangeView{}, fmt.Errorf("%w: route change reason params: %v", ErrContractInvalid, err)
		}
	}
	if view.Reason.Params == nil {
		view.Reason.Params = map[string]string{}
	}
	view.Reason.Untrusted = routeReasonUntrusted(r.Kind, r.ReasonCode)
	if r.SessionID.Valid {
		view.SessionID = r.SessionID.String
	}
	if r.BoardSnapshotID.Valid {
		view.SnapshotID = r.BoardSnapshotID.Int64
	}
	return view, nil
}

func routeReasonUntrusted(kind, code string) bool {
	switch kind {
	case "preference_changed":
		return code == "pinned_by_request"
	case "lock_changed":
		return false
	case "provider_selected", "provider_changed", "switch_refused":
		return true
	default:
		return true
	}
}

func offerProviders(ctx context.Context, q *db.Queries, region, recipe string) (map[string]*RouteProviderView, error) {
	rows, err := q.ListOfferProvidersForVariant(ctx, db.ListOfferProvidersForVariantParams{
		RegionID: region, RecipeID: recipe,
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]*RouteProviderView, len(rows))
	for _, r := range rows {
		owner := ""
		if r.OwnerID.Valid {
			owner = r.OwnerID.String
		}
		id := perf.OfferID(region, recipe, owner)
		if owner == "" {
			out[id] = &RouteProviderView{Text: "Platform", Untrusted: false}
			continue
		}
		name := strings.TrimSpace(r.DisplayName)
		if name == "" {
			// The offer exists even without a display name; keep a map entry
			// (nil provider view) so existence validation and trail reads see it.
			out[id] = nil
			continue
		}
		out[id] = &RouteProviderView{Text: name, Untrusted: true}
	}
	return out, nil
}

// offerRankText renders the {to_rank_text} phrase from the latest board
// snapshot body (perf.Board JSON) for one offer.
func offerRankText(body []byte, offerID string) string {
	if offerID == "" {
		return "not ranked"
	}
	var b perf.Board
	if err := json.Unmarshal(body, &b); err != nil {
		return "not ranked"
	}
	found := false
	rank := 0
	state := ""
	for _, o := range b.Offers {
		if o.OfferID == offerID {
			found = true
			state = o.State
			rank = o.Ranks["answer_time"]
			break
		}
	}
	if !found {
		return "not ranked"
	}
	if state == "measuring" {
		return "still being measured"
	}
	if state != "ranked" || rank <= 0 {
		return "not ranked"
	}
	total, ties := 0, 0
	for _, o := range b.Offers {
		if o.State != "ranked" {
			continue
		}
		r := o.Ranks["answer_time"]
		if r <= 0 {
			continue
		}
		total++
		if r == 1 {
			ties++
		}
	}
	if total == 0 {
		return "not ranked"
	}
	if rank == 1 && ties > 1 {
		return "tied for first with " + strconv.Itoa(ties-1) + " others"
	}
	return "ranked " + strconv.Itoa(rank) + " of " + strconv.Itoa(total)
}
