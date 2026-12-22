// Session resolution (v1.2 Tier 2, B1-07; IMPLEMENTATION.md §6.11/§6.18,
// DESIGN.md §3.5/§4.1/§4.2/§0.4): a signed flow or plan token contract's
// pool key (qlk_…) resolves to a short-lived session key (qls_…) plus the
// per-session node URL of an active pool deployment in the contract's
// region. The deployment is selected by the strategy router (B4-02, §6.18:
// ADMISSION FIRST — region/recipe/model, not retiring, the §6.15 calendar
// gate, the §9.3 confidential gate, plan serviceability — then the pinned
// strategy over exact decimals; the choice is session-sticky for the TTL,
// decision D2). Plan contracts add plan admission under the plan_quotas row
// lock (B2-04): lifetime (expired/refunded/throttled reject — the
// deliberate B4-02 change) and max_concurrency. The platform only ever picks
// the node — traffic is SNI-passthrough to the node gateway (hard rule 11
// unchanged). The plaintext session key exists in exactly one API response:
// the database stores the SHA-256 hash + last4, node desired state carries
// hashes only, and persisted idempotency responses redact session_key
// (RedactSessionResponse).
package tokenflow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/tokencontract"
)

const (
	// SessionKeyPrefix prefixes short-lived token session keys. It is
	// deliberately distinct from the endpoint key prefix (qlk_) so the node
	// gateway can reject pool keys at the node (401).
	SessionKeyPrefix = "qls_"
	// DefaultSessionTTL is the session lifetime when the request omits
	// ttl_seconds (DESIGN.md §3.5: default 1 hour).
	DefaultSessionTTL = time.Hour
	// MinSessionTTL is the shortest requestable session lifetime (60 s).
	MinSessionTTL = 60 * time.Second
	// MaxSessionTTL is the longest requestable session lifetime (86400 s).
	MaxSessionTTL = 24 * time.Hour

	// EventSessionCreated is the outbox event emitted on session resolution.
	// TTL expiry is NOT an event (DESIGN.md §6.3): sessions die naturally and
	// the gateway enforces expires_at/revoked_at.
	EventSessionCreated = "token_session.created"
	// EventRouteSelected is the outbox event emitted on session resolution
	// (B4-02): the routing evidence (which deployment, under which
	// strategy). The payload carries no key material (DESIGN.md §6.3) and
	// the session's score snapshot lives on the token_sessions row
	// (migration 0029), not in the event.
	EventRouteSelected = "route.selected"

	sessionKeyEntropyBytes = 32
)

var (
	// ErrNoCapacity is returned when no active pool deployment in the
	// contract's region matches the contract's recipe + model. No session is
	// created; the API maps it to 503 NO_CAPACITY.
	ErrNoCapacity = errors.New("tokenflow: no active pool deployment for the contract workload")
	// ErrCalendarNoCapacity is returned when deployments exist but NONE of
	// their nodes admits the session window (B3-04, B4-02): every candidate
	// node is self_use/drain/lead/no_capacity under the §6.15 sale-calendar
	// gate, is retiring/disabled, or (B4-02) the candidate node rows
	// vanished under the session transaction's locks. No session is created;
	// the API maps it to 409 NO_CAPACITY (a calendar rejection is never a
	// 503 capacity retry — DECISIONS B3-01 fix round 1, Q2).
	ErrCalendarNoCapacity = errors.New("tokenflow: no admitted node for the session window")
	// ErrSessionContractKind is returned for token contract kinds that do not
	// support token sessions (lease-kind ids only; flow and plan qualify).
	ErrSessionContractKind = errors.New("tokenflow: contract kind does not support token sessions")
	// ErrSessionNotConfigured is returned when the service is built without
	// the pool key lookup or deployment lister (misconfiguration, fails
	// closed with 500).
	ErrSessionNotConfigured = errors.New("tokenflow: session resolution is not configured")
)

// PoolKeyLookup resolves an active pool key by its SHA-256 hash together with
// its verified contract metadata. Satisfied by *endpointkeys.Service (the
// storage side of the show-once key rule); the session service accepts no
// other source because the lookup re-verifies the stored contract body hash.
type PoolKeyLookup interface {
	LookupActivePoolKeyByHash(ctx context.Context, keyHash []byte, now time.Time) (endpointkeys.PoolKeyLookup, error)
}

// PoolDeploymentRef is one active pool deployment admitted for session
// resolution. RecipeID/Model let the router re-verify the workload match;
// the adapter over *nodes.Service fills them from the deployment row. NodeID
// is the §6.15 calendar admission input (B3-04): the session gate locks the
// node row and evaluates the node's sale calendar before the session is
// created. NodeClass (B4-02) keys the router's benchmark lookup.
type PoolDeploymentRef struct {
	ID        string
	NodeID    string
	RegionID  string
	RecipeID  string
	Model     string
	NodeClass string
}

// DeploymentLister lists the active pool deployments of a region in
// deterministic order (ORDER BY id ASC). B4-02: the list is the strategy
// router's candidate SET — the router re-sorts by deployment id, locks all
// candidate node rows in that order and selects among the admitted ones
// (§6.18, decision D2). Satisfied by an adapter over *nodes.Service in the
// composition root.
type DeploymentLister interface {
	ListActivePoolDeployments(ctx context.Context, regionID, recipeID, model string) ([]PoolDeploymentRef, error)
}

// GeneratedSessionKey is freshly generated session key material. Plaintext
// exists only in the 201 response; Hash is what is stored in
// token_sessions.session_key_hash.
type GeneratedSessionKey struct {
	Plaintext string
	Hash      []byte
	Last4     string
}

// LogValue keeps slog from printing the plaintext session key.
func (g GeneratedSessionKey) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("last4", g.Last4),
		slog.Int("hash_bytes", len(g.Hash)),
	)
}

// GenerateSessionKey generates a session key for regionID in the format
// qls_<region>_<32 random bytes base64url>, returning the plaintext,
// SHA-256 hash and last4 (same construction as the endpoint key generator).
func GenerateSessionKey(regionID string) (GeneratedSessionKey, error) {
	if _, err := region.DefaultRegistry().Get(regionID); err != nil {
		return GeneratedSessionKey{}, fmt.Errorf("%w: unknown region %q", ErrInvalidInput, regionID)
	}
	raw := make([]byte, sessionKeyEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		return GeneratedSessionKey{}, fmt.Errorf("%w: generate session key: %v", ErrInvalidInput, err)
	}
	plaintext := SessionKeyPrefix + regionID + "_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plaintext))
	return GeneratedSessionKey{
		Plaintext: plaintext,
		Hash:      append([]byte(nil), sum[:]...),
		Last4:     plaintext[len(plaintext)-4:],
	}, nil
}

// SessionInput requests a token session for one pool key.
type SessionInput struct {
	AgentID  string
	WalletID string
	PoolKey  string
	// Strategy is the client's routing strategy (B4-02, §6.18):
	// "cheapest" (default), "best_value" or "strongest". Empty selects the
	// default; an unknown value is an input error (400), never a capacity
	// condition.
	Strategy string
	// TTL is optional; nil uses DefaultSessionTTL. Bounded MinSessionTTL..
	// MaxSessionTTL (60..86400 s).
	TTL *time.Duration
	// DeploymentID optionally aims the session at one deployment (B5-06
	// perf prober only, enforced at the API boundary). The list is filtered
	// to this deployment before admission/routing; admission still applies.
	DeploymentID string
}

// SessionResult is returned once from session resolution. SessionKey is the
// only copy of the plaintext and must never be persisted or logged.
type SessionResult struct {
	SessionID    string
	ContractID   string
	PoolKeyID    string
	DeploymentID string
	NodeURL      string
	SessionKey   string
	Last4        string
	Model        string
	Region       string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	TTLSeconds   int64
	// Strategy is the strategy that selected DeploymentID (B4-02): one of
	// cheapest / best_value / strongest — never empty (the default is
	// resolved to "cheapest" at parse time).
	Strategy string
	// ScoreComponents is the exact-decimal top-3 score snapshot of the
	// selection (rank order; migration 0029 stores it on the session row
	// for the B4-03 comparison reports).
	ScoreComponents []router.ScoreComponent
	// Reasons are the server-built notes on the winner's degradations
	// (hard rule 7: templates only; an agent-supplied lessor name carries
	// Untrusted).
	Reasons []router.Reason
}

// LogValue keeps slog from printing the plaintext session key.
func (r SessionResult) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("session_id", r.SessionID),
		slog.String("contract_id", r.ContractID),
		slog.String("deployment_id", r.DeploymentID),
		slog.String("last4", r.Last4),
	)
}

// CreateSession resolves an active pool key to a short-lived session on an
// active pool deployment. The pool key is hashed (SHA-256) and looked up
// through the endpoint key service; unknown, revoked, expired and foreign
// (cross-agent/cross-wallet) keys all fail with the generic
// ErrPoolKeyNotFound — no existence oracle. The candidate pool deployments
// (region + recipe + model, B1's lister query) are the strategy router's
// input (B4-02, §6.18, decision D2): the session transaction locks ALL
// candidate node rows in deployment-id order, the router admits (region /
// recipe / model, not retiring, node status, §9.3 confidential gate, §6.15
// calendar) and then ranks the admitted set with the client's strategy
// (default cheapest) over exact decimals, and the winner's deployment is
// session-sticky for the TTL. The session row (with the routing snapshot,
// migration 0029), the token_session.created + route.selected events and the
// audit row commit in one transaction; no event payload carries key
// material. Inside that transaction the contract, the plan quotas row (plan
// kind) and the pool key row are re-verified under row locks (contracts ->
// plan_quotas -> endpoint_keys -> node rows -> token_sessions, matching the
// revocation path's lock order), closing the lookup-to-insert TOCTOU: a key
// revoked or expired by a concurrent RevokePoolKey/rotation is seen under
// the lock and the session is rejected with the same generic error.
func (s *Service) CreateSession(ctx context.Context, in SessionInput) (SessionResult, error) {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	in.PoolKey = strings.TrimSpace(in.PoolKey)
	if in.AgentID == "" || in.WalletID == "" || in.PoolKey == "" {
		return SessionResult{}, fmt.Errorf("%w: agent_id, wallet_id and pool_key are required", ErrInvalidInput)
	}
	// Malformed pool keys fail with the same error as unknown ones (no
	// oracle) before any database access.
	if !strings.HasPrefix(in.PoolKey, endpointkeys.KeyPrefix) {
		return SessionResult{}, endpointkeys.ErrPoolKeyNotFound
	}
	// B4-02: the routing strategy is a client choice (default cheapest). It
	// is an INPUT error (400), never a capacity condition, so it is parsed
	// before any database access.
	strategy, err := router.ParseStrategy(in.Strategy)
	if err != nil {
		return SessionResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	ttl := DefaultSessionTTL
	if in.TTL != nil {
		ttl = *in.TTL
	}
	if ttl < MinSessionTTL || ttl > MaxSessionTTL {
		return SessionResult{}, fmt.Errorf("%w: ttl_seconds must be between %d and %d", ErrInvalidInput, int64(MinSessionTTL/time.Second), int64(MaxSessionTTL/time.Second))
	}
	if s.poolKeys == nil || s.deployments == nil || s.router == nil {
		return SessionResult{}, ErrSessionNotConfigured
	}
	now := s.now().UTC().Truncate(time.Microsecond)

	keyHash := sha256.Sum256([]byte(in.PoolKey))
	lookup, err := s.poolKeys.LookupActivePoolKeyByHash(ctx, keyHash[:], now)
	if err != nil {
		return SessionResult{}, err
	}
	// A pool key that belongs to another agent or wallet is indistinguishable
	// from an unknown key (no existence oracle).
	if lookup.AgentID != in.AgentID || lookup.WalletID != in.WalletID {
		return SessionResult{}, endpointkeys.ErrPoolKeyNotFound
	}
	// Token sessions serve flow and plan contracts (B2-04); the lookup
	// admits flow/plan rows, so this check stays fail-closed for any other
	// kind.
	if lookup.Kind != tokencontract.KindFlow && lookup.Kind != tokencontract.KindPlan {
		return SessionResult{}, ErrSessionContractKind
	}
	contract := lookup.Contract

	// Admission: active pool deployments in the contract's region matching
	// the signed recipe + model, deterministic (ORDER BY id ASC). The
	// calendar gate (B3-04, §6.15) selects the first node that admits the
	// session window INSIDE the session transaction, under each node row
	// lock (a concurrent calendar declare is observed before the decision).
	deployments, err := s.deployments.ListActivePoolDeployments(ctx, lookup.RegionID, contract.Workload.RecipeID, contract.Workload.Model)
	if err != nil {
		return SessionResult{}, err
	}
	if len(deployments) == 0 {
		return SessionResult{}, ErrNoCapacity
	}
	// Lister invariant (pre-transaction, before admission): every candidate
	// must sit in the contract's region (hard rule 10). A mismatch means the
	// lister query lied about its own region filter — an admission invariant
	// violation, NOT a capacity condition: fail closed as a contract
	// integrity error (500), never NO_CAPACITY (503/409). Deployment regions
	// are immutable, so the pre-transaction check is authoritative — a
	// violating candidate must surface as 500 even if no node would admit
	// it (the admission outcomes must not mask an invariant violation).
	for i := range deployments {
		if deployments[i].RegionID != lookup.RegionID {
			return SessionResult{}, fmt.Errorf("%w: deployment %q region %q does not match contract region %q",
				endpointkeys.ErrPoolContractInvalid, deployments[i].ID, deployments[i].RegionID, lookup.RegionID)
		}
	}
	// B5-06: an aimed session keeps only the requested deployment before
	// admission/routing. The target must still be an active deployment for
	// this workload; admission (calendar, health/retirement gates etc.)
	// still applies inside the transaction.
	if target := strings.TrimSpace(in.DeploymentID); target != "" {
		kept := deployments[:0]
		for _, d := range deployments {
			if d.ID == target {
				kept = append(kept, d)
			}
		}
		deployments = kept
		if len(deployments) == 0 {
			return SessionResult{}, ErrNoCapacity
		}
	}

	// B4-02: the router's TOU price term needs the contract region's IANA
	// zone (the same local-hour source the billing multiplier uses). An
	// unknown zone is a server configuration failure (500), never a
	// capacity condition.
	reg, err := region.DefaultRegistry().Get(lookup.RegionID)
	if err != nil {
		return SessionResult{}, fmt.Errorf("tokenflow: session region: %v", err)
	}
	regLoc, err := time.LoadLocation(reg.Timezone)
	if err != nil {
		return SessionResult{}, fmt.Errorf("tokenflow: region timezone %q: %v", reg.Timezone, err)
	}

	gen, err := GenerateSessionKey(lookup.RegionID)
	if err != nil {
		return SessionResult{}, err
	}
	sessionID, err := newID("ts", now)
	if err != nil {
		return SessionResult{}, err
	}
	expiresAt := now.Add(ttl)

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return SessionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Re-verify the pool key under row locks inside the session transaction.
	// The pre-transaction lookup is an unlocked snapshot: a concurrent
	// RevokePoolKey (or rotation expiry) could commit between the lookup and
	// the insert, leaving a live session for a revoked key (DESIGN.md §3.5:
	// no new sessions resolve once the key is revoked/expired). Lock order
	// matches the revocation path — the contracts row before the
	// endpoint_keys row (revocation also takes the agents row in between,
	// which this path never touches) — so the two cannot deadlock.
	ctr, err := q.LockTokenContractForSession(ctx, lookup.ContractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SessionResult{}, endpointkeys.ErrPoolKeyNotFound
		}
		return SessionResult{}, err
	}
	if ctr.Kind != tokencontract.KindFlow && ctr.Kind != tokencontract.KindPlan {
		return SessionResult{}, ErrSessionContractKind
	}
	if len(ctr.LesseeSig) == 0 || len(ctr.LessorSig) == 0 || !ctr.LedgerSeq.Valid {
		// Nothing in the platform clears a contract's signatures after
		// signing; a mismatch under the lock is a data integrity failure.
		return SessionResult{}, fmt.Errorf("%w: contract signed state changed under lock", endpointkeys.ErrPoolContractInvalid)
	}
	// Plan admission (B2-04, DESIGN.md §4.1): for plan contracts the
	// plan_quotas row is locked FOR UPDATE BETWEEN the contracts row lock
	// and the endpoint_keys row lock (lock order contracts -> plan_quotas
	// -> endpoint_keys -> node rows -> token_sessions) so concurrent
	// admissions of the same plan serialize on it, and the plan's own
	// limits apply: an expired (valid_until <= now), refunded OR THROTTLED
	// plan rejects new sessions — the throttle rejection is the deliberate
	// B4-02 behaviour change over B2 (a hard_stop-exhausted plan no longer
	// admits sessions and 429's them per request; it rejects creation with
	// 409 INVALID_STATE_TRANSITION. B2's gateway 429 CAP_REACHED stays for
	// the sessions created BEFORE the plan throttled). At/over the signed
	// max_concurrency the session is rejected with NO_CAPACITY (409).
	var planState router.PlanState
	if ctr.Kind == tokencontract.KindPlan {
		pq, err := q.GetPlanQuotasForUpdate(ctx, lookup.ContractID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// The sign transaction creates the row atomically with the
				// signatures; a signed plan without one is data corruption.
				return SessionResult{}, fmt.Errorf("%w: signed plan has no plan_quotas row", endpointkeys.ErrPoolContractInvalid)
			}
			return SessionResult{}, err
		}
		planState = router.PlanState{
			ExpiresAt: pq.ValidUntil.Time,
			Refunded:  pq.RefundedAt.Valid,
			Throttled: pq.Throttled,
		}
		if !planState.Serviceable(now) {
			return SessionResult{}, ErrPlanNotServiceable
		}
		active, err := q.CountActiveTokenSessionsForContract(ctx, db.CountActiveTokenSessionsForContractParams{
			ContractID: lookup.ContractID,
			Column2:    ts(now),
		})
		if err != nil {
			return SessionResult{}, err
		}
		if active >= int64(pq.MaxConcurrency) {
			return SessionResult{}, ErrPlanConcurrentLimitExceeded
		}
	}
	keyRow, err := q.LockPoolKeyForSession(ctx, db.LockPoolKeyForSessionParams{
		ID:         lookup.KeyID,
		ContractID: nullableText(lookup.ContractID),
		Column3:    ts(now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SessionResult{}, endpointkeys.ErrPoolKeyNotFound
		}
		return SessionResult{}, err
	}
	// Re-assert the predicates the query already enforces (fail closed if
	// the query shape ever changes).
	if keyRow.RevokedAt.Valid {
		return SessionResult{}, endpointkeys.ErrPoolKeyNotFound
	}
	if keyRow.ExpiresAt.Valid && !keyRow.ExpiresAt.Time.After(now) {
		return SessionResult{}, endpointkeys.ErrPoolKeyNotFound
	}

	// B4-02 (§6.18, over the B3-04 calendar gate): the strategy router.
	// EVERY candidate node row is locked FOR UPDATE before any selection
	// (deterministic deployment-id order, the same order the router's
	// tie-break uses), so the admission state — node status, retirement,
	// owner, trust and the §6.15 sale calendar — is authoritative at commit
	// time for the WHOLE candidate set: a concurrent calendar declare (which
	// holds the same node lock while inserting) is observed before the
	// routing decision. A candidate whose node row vanished under the lock
	// is dropped; if ALL vanished the session is rejected with
	// ErrCalendarNoCapacity (409) — like the none-admitted case below, and
	// distinct from ErrNoCapacity (503: no deployment at all).
	sort.Slice(deployments, func(i, j int) bool { return deployments[i].ID < deployments[j].ID })
	cands := make([]router.Candidate, 0, len(deployments))
	for i := range deployments {
		cand := &deployments[i]
		row, err := q.GetNodeAdmissionContextForUpdate(ctx, db.GetNodeAdmissionContextForUpdateParams{
			NodeID: cand.NodeID, Now: ts(now),
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				continue // the node row vanished under the lock: not a candidate
			}
			return SessionResult{}, err
		}
		windows, err := q.ListNodeCalendarWindows(ctx, cand.NodeID)
		if err != nil {
			return SessionResult{}, err
		}
		owner := ""
		if row.OwnerID.Valid {
			owner = row.OwnerID.String
		}
		cands = append(cands, router.Candidate{
			DeploymentID: cand.ID,
			NodeID:       cand.NodeID,
			NodeClass:    cand.NodeClass,
			RegionID:     cand.RegionID,
			RecipeID:     cand.RecipeID,
			Model:        cand.Model,
			Trust:        row.Trust,
			NodeStatus:   row.Status,
			Retiring:     row.Retiring,
			OwnerID:      owner,
			Timezone:     row.Timezone,
			Windows:      db.CalendarWindowsFromNodeRows(windows),
		})
	}
	if len(cands) == 0 {
		return SessionResult{}, ErrCalendarNoCapacity
	}
	selection, err := s.router.Select(ctx, router.SelectInput{
		Region:   lookup.RegionID,
		RecipeID: contract.Workload.RecipeID,
		Model:    contract.Workload.Model,
		Strategy: strategy,
		// The contract kind drives the plan serviceability mirror; the
		// locked plan_quotas row above is authoritative, this is the
		// router's defensive copy of the same predicate.
		ContractKind: ctr.Kind,
		PlanState:    planState,
		// Today's token contracts carry no data class term; the §9.3
		// confidential gate stays live and pinned (an empty class never
		// triggers it — SI-41).
		DataClass:      "",
		CtxIn:          contract.Workload.CtxIn,
		UsagePriceRef:  contract.Pricing.Usage.PriceRef,
		Now:            now,
		WindowEnd:      expiresAt,
		RegionLocation: regLoc,
		// One contract keeps the same provider among equal candidates.
		SpreadKey:  lookup.ContractID,
		Candidates: cands,
	})
	if err != nil {
		switch {
		case errors.Is(err, router.ErrPlanNotServiceable):
			// The locked-row check above is authoritative; this is the
			// router's defensive mirror.
			return SessionResult{}, ErrPlanNotServiceable
		case errors.Is(err, router.ErrNoCapacity):
			// Candidates existed before the transaction but none passed
			// admission (or all node rows vanished): a HARD 409, never the
			// 503 NO_CAPACITY of the empty pool.
			return SessionResult{}, ErrCalendarNoCapacity
		default:
			return SessionResult{}, err
		}
	}
	// The router selected by deployment id; recover the candidate's ref
	// (all candidates share the contract's region — the lister invariant
	// was enforced pre-transaction).
	var deployment PoolDeploymentRef
	for i := range deployments {
		if deployments[i].ID == selection.DeploymentID {
			deployment = deployments[i]
			break
		}
	}
	nodeURL, err := endpointkeys.EndpointURL(deployment.ID, deployment.RegionID, s.endpointDomain)
	if err != nil {
		return SessionResult{}, fmt.Errorf("tokenflow: node url: %v", err)
	}

	// The routing snapshot (migration 0029): exact decimal strings and
	// server-built notes only — no key material (hard rule 6). JSONB is
	// always valid JSON: "[]" when the router returns no components / no
	// reasons, never null.
	scoreComponents, err := json.Marshal(selection.ScoreComponents)
	if err != nil {
		return SessionResult{}, err
	}
	reasons, err := json.Marshal(selection.Reasons)
	if err != nil {
		return SessionResult{}, err
	}
	if err := q.InsertTokenSession(ctx, db.InsertTokenSessionParams{
		ID:              sessionID,
		ContractID:      lookup.ContractID,
		PoolKeyID:       lookup.KeyID,
		DeploymentID:    deployment.ID,
		SessionKeyHash:  gen.Hash,
		Last4:           gen.Last4,
		RegionID:        lookup.RegionID,
		CreatedAt:       ts(now),
		ExpiresAt:       ts(expiresAt),
		Strategy:        string(selection.Strategy),
		ScoreComponents: scoreComponents,
		Reasons:         reasons,
	}); err != nil {
		return SessionResult{}, err
	}
	// No key material in the event payload (DESIGN.md §6.3).
	eventPayload, err := json.Marshal(struct {
		ContractID   string    `json:"contract_id"`
		SessionID    string    `json:"session_id"`
		PoolKeyID    string    `json:"pool_key_id"`
		DeploymentID string    `json:"deployment_id"`
		Region       string    `json:"region"`
		ExpiresAt    time.Time `json:"expires_at"`
	}{
		ContractID: lookup.ContractID, SessionID: sessionID, PoolKeyID: lookup.KeyID,
		DeploymentID: deployment.ID, Region: lookup.RegionID, ExpiresAt: expiresAt,
	})
	if err != nil {
		return SessionResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  lookup.WalletID,
		AgentID:   nullableText(lookup.AgentID),
		Type:      EventSessionCreated,
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return SessionResult{}, err
	}
	// route.selected (B4-02): the routing evidence as a wallet-scoped
	// outbox event — deployment + strategy only, no key material
	// (DESIGN.md §6.3); the score snapshot lives on the session row.
	routePayload, err := json.Marshal(struct {
		SessionID    string `json:"session_id"`
		ContractID   string `json:"contract_id"`
		DeploymentID string `json:"deployment_id"`
		Strategy     string `json:"strategy"`
	}{
		SessionID:    sessionID,
		ContractID:   lookup.ContractID,
		DeploymentID: selection.DeploymentID,
		Strategy:     string(selection.Strategy),
	})
	if err != nil {
		return SessionResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  lookup.WalletID,
		AgentID:   nullableText(lookup.AgentID),
		Type:      EventRouteSelected,
		Payload:   routePayload,
		CreatedAt: ts(now),
	}); err != nil {
		return SessionResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(lookup.AgentID),
		UserID:       pgtype.Text{},
		Action:       EventSessionCreated,
		ParamsDigest: gen.Hash,
		Result:       nullableText(sessionID),
		CreatedAt:    ts(now),
	}); err != nil {
		return SessionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SessionResult{}, err
	}
	return SessionResult{
		SessionID:       sessionID,
		ContractID:      lookup.ContractID,
		PoolKeyID:       lookup.KeyID,
		DeploymentID:    deployment.ID,
		NodeURL:         nodeURL,
		SessionKey:      gen.Plaintext,
		Last4:           gen.Last4,
		Model:           contract.Workload.Model,
		Region:          lookup.RegionID,
		CreatedAt:       now,
		ExpiresAt:       expiresAt,
		TTLSeconds:      int64(ttl / time.Second),
		Strategy:        string(strategy),
		ScoreComponents: selection.ScoreComponents,
		Reasons:         selection.Reasons,
	}, nil
}

// sessionCreatePathRe matches the show-once session creation route.
var sessionCreatePathRe = regexp.MustCompile(`^/v1/token/sessions$`)

// RedactSessionResponse is an idempotency.Config.RedactResponse hook for the
// show-once session creation response. It replaces the plaintext session_key
// with "[REDACTED]" before the response is persisted, so replays and the
// idempotency table never hold the secret; the first client response is
// unchanged. If the body cannot be parsed it is dropped rather than risking
// persistence of the plaintext session key.
func RedactSessionResponse(r *http.Request, _ int, body []byte) []byte {
	if r == nil || r.Method != http.MethodPost || r.URL == nil ||
		!sessionCreatePathRe.MatchString(r.URL.Path) {
		return body
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if _, ok := doc["session_key"]; !ok {
		return body
	}
	doc["session_key"] = json.RawMessage(`"[REDACTED]"`)
	out, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return out
}
