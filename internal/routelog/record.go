package routelog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
)

// MaxNoteChars is the maximum length of a caller's note in characters
// (route_changes.note CHECK char_length(note) <= 300).
const MaxNoteChars = 300

// Preference is one saved route choice snapshot (route_preferences minus
// bookkeeping columns). It is the JSON stored in route_changes.before/after.
type Preference struct {
	Mode        string `json:"mode"`
	OfferID     string `json:"offer_id,omitempty"`
	Fallback    string `json:"fallback"`
	RequestType string `json:"request_type"`
	OwnerLocked bool   `json:"owner_locked"`
}

// Entry is one route_changes row. Text is never passed in: it is built from
// Code and Params.
type Entry struct {
	ContractID, WalletID, RegionID string
	Kind, ActorKind, ActorID       string
	AuditAgentID                   string // agent for audit_log (agent/system)
	FromOfferID, ToOfferID         string
	Before, After                  *Preference
	Code                           string
	Params                         map[string]string
	Note, SessionID                string
	SnapshotID                     int64 // 0 = none
	At                             time.Time
}

// Record renders the reason and inserts one route_changes row plus its
// audit_log row in the caller's transaction. It never begins or commits.
func Record(ctx context.Context, q *db.Queries, e Entry) (int64, error) {
	if q == nil {
		return 0, errors.New("routelog: queries are required")
	}
	if e.ContractID == "" || e.WalletID == "" || e.RegionID == "" {
		return 0, errors.New("routelog: contract, wallet and region are required")
	}
	switch e.ActorKind {
	case "user", "agent", "system":
	default:
		return 0, errors.New("routelog: invalid actor kind")
	}
	if e.ActorKind != "system" && e.ActorID == "" {
		return 0, errors.New("routelog: actor_id is required")
	}
	if utf8.RuneCountInString(e.Note) > MaxNoteChars {
		return 0, fmt.Errorf("routelog: note exceeds %d characters", MaxNoteChars)
	}
	if e.At.IsZero() {
		return 0, errors.New("routelog: timestamp is required")
	}
	text, err := RenderReason(e.Kind, e.Code, e.Params)
	if err != nil {
		return 0, err
	}
	params := e.Params
	if params == nil {
		params = map[string]string{}
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return 0, fmt.Errorf("routelog: marshal reason_params: %w", err)
	}
	var beforeJSON, afterJSON []byte
	if e.Before != nil {
		beforeJSON, err = json.Marshal(e.Before)
		if err != nil {
			return 0, fmt.Errorf("routelog: marshal before: %w", err)
		}
	}
	if e.After != nil {
		afterJSON, err = json.Marshal(e.After)
		if err != nil {
			return 0, fmt.Errorf("routelog: marshal after: %w", err)
		}
	}
	snapshotID := pgtype.Int8{}
	if e.SnapshotID > 0 {
		snapshotID = pgtype.Int8{Int64: e.SnapshotID, Valid: true}
	}
	id, err := q.InsertRouteChange(ctx, db.InsertRouteChangeParams{
		ContractID:      e.ContractID,
		WalletID:        e.WalletID,
		RegionID:        e.RegionID,
		Kind:            e.Kind,
		ActorKind:       e.ActorKind,
		ActorID:         nullableText(e.ActorID),
		FromOfferID:     nullableText(e.FromOfferID),
		ToOfferID:       nullableText(e.ToOfferID),
		Before:          beforeJSON,
		After:           afterJSON,
		ReasonCode:      e.Code,
		ReasonText:      text,
		ReasonParams:    paramsJSON,
		Note:            nullableText(e.Note),
		SessionID:       nullableText(e.SessionID),
		BoardSnapshotID: snapshotID,
		CreatedAt:       ts(e.At),
	})
	if err != nil {
		return 0, err
	}
	var auditAgent, auditUser pgtype.Text
	switch e.ActorKind {
	case "user":
		auditUser = nullableText(e.ActorID)
	case "agent":
		auditAgent = nullableText(e.AuditAgentID)
		if !auditAgent.Valid {
			auditAgent = nullableText(e.ActorID)
		}
	case "system":
		auditAgent = nullableText(e.AuditAgentID)
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:   auditAgent,
		UserID:    auditUser,
		Action:    "route." + e.Kind,
		Result:    nullableText("rc_" + strconv.FormatInt(id, 10)),
		CreatedAt: ts(e.At),
	}); err != nil {
		return 0, err
	}
	return id, nil
}

// BoardEntry is one board_changes row to write.
type BoardEntry struct {
	RegionID, RecipeID, Model, RequestType string
	Kind                                   string
	OfferID, FromValue, ToValue            string
	Code                                   string
	Params                                 map[string]string
	SnapshotBefore, SnapshotAfter          int64
	At                                     time.Time
}

// RecordBoardChange renders the reason and inserts one board_changes row in
// the caller's transaction. It never begins or commits.
func RecordBoardChange(ctx context.Context, q *db.Queries, e BoardEntry) (int64, error) {
	if q == nil {
		return 0, errors.New("routelog: queries are required")
	}
	if len(e.Params) == 0 {
		return 0, errors.New("routelog: reason_params must not be empty")
	}
	text, err := RenderReason(e.Kind, e.Code, e.Params)
	if err != nil {
		return 0, err
	}
	paramsJSON, err := json.Marshal(e.Params)
	if err != nil {
		return 0, fmt.Errorf("routelog: marshal reason_params: %w", err)
	}
	before := pgtype.Int8{}
	if e.SnapshotBefore > 0 {
		before = pgtype.Int8{Int64: e.SnapshotBefore, Valid: true}
	}
	id, err := q.InsertBoardChange(ctx, db.InsertBoardChangeParams{
		RegionID:       e.RegionID,
		RecipeID:       e.RecipeID,
		Model:          e.Model,
		RequestType:    e.RequestType,
		Kind:           e.Kind,
		OfferID:        nullableText(e.OfferID),
		FromValue:      nullableText(e.FromValue),
		ToValue:        nullableText(e.ToValue),
		ReasonCode:     e.Code,
		ReasonText:     text,
		ReasonParams:   paramsJSON,
		SnapshotBefore: before,
		SnapshotAfter:  e.SnapshotAfter,
		CreatedAt:      ts(e.At),
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

func nullableText(s string) pgtype.Text {
	if s == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: s, Valid: true}
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}
