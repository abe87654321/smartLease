package nodes

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// NodeStatusAvailable means the node is registered and ready to be assigned.
	NodeStatusAvailable = "available"
	// NodeStatusAssigned means the node has a lease in provisioning.
	NodeStatusAssigned = "assigned"
	// NodeStatusActive means the node is running a lease's inference workload.
	NodeStatusActive = "active"
	// NodeStatusOffline means the node missed heartbeats and is not schedulable.
	NodeStatusOffline = "offline"
	// NodeStatusDisabled means the node is retired and cannot authenticate.
	NodeStatusDisabled = "disabled"

	// SpecVersion is the node control-channel schema version.
	SpecVersion = "1.1"

	// MaxHeartbeatWait is the maximum long-poll wait accepted by the control
	// channel.
	MaxHeartbeatWait = 25 * time.Second
)

var (
	// ErrInvalidNode is returned for malformed node registration/control input.
	ErrInvalidNode = errors.New("nodes: invalid input")
	// ErrNodeNotFound is returned when a node identity does not exist.
	ErrNodeNotFound = errors.New("nodes: node not found")
	// ErrNodeDisabled is returned when a retired node tries to authenticate.
	ErrNodeDisabled = errors.New("nodes: node disabled")
	// ErrNodeConflict is returned for duplicate node ids or certificate
	// fingerprints.
	ErrNodeConflict = errors.New("nodes: node conflict")
	// ErrAssignmentNotFound is returned when no active lease assignment exists.
	ErrAssignmentNotFound = errors.New("nodes: assignment not found")
	// ErrNodeNotAssigned is returned when a node reports on a lease it does not
	// own.
	ErrNodeNotAssigned = errors.New("nodes: lease is not assigned to this node")
	// ErrInvalidStateTransition is returned when a control report does not match
	// the lease's current state.
	ErrInvalidStateTransition = errors.New("nodes: invalid state transition")
)

var (
	nodeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	certFpPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Node is a registered compute node and its current lifecycle status.
type Node struct {
	ID            string
	RegionID      string
	NodeClass     string
	LocationClass LocationClass
	Trust         Trust
	CertFp        string
	Status        string
	LastHeartbeat time.Time
}

// RegisterInput describes a node to register with the platform.
type RegisterInput struct {
	ID            string
	RegionID      string
	NodeClass     string
	LocationClass LocationClass
	Trust         Trust
	CertFp        string
}

// Validate checks the registration against the node catalog and region
// registry.
func (in RegisterInput) Validate(catalog *Catalog, regions *region.Registry) error {
	if !nodeIDPattern.MatchString(in.ID) {
		return fmt.Errorf("%w: bad node id %q", ErrInvalidNode, in.ID)
	}
	if catalog == nil {
		catalog = DefaultCatalog()
	}
	if regions == nil {
		regions = region.DefaultRegistry()
	}
	if _, err := regions.Get(in.RegionID); err != nil {
		return fmt.Errorf("%w: unknown region %q", ErrInvalidNode, in.RegionID)
	}
	if _, err := catalog.NodeClass(in.NodeClass); err != nil {
		return fmt.Errorf("%w: unknown node class %q", ErrInvalidNode, in.NodeClass)
	}
	if !in.LocationClass.Valid() {
		return fmt.Errorf("%w: invalid location class %q", ErrInvalidNode, in.LocationClass)
	}
	if !in.Trust.Valid() {
		return fmt.Errorf("%w: invalid node trust %q", ErrInvalidNode, in.Trust)
	}
	offered := false
	for _, m := range catalog.Machines(in.RegionID) {
		if m.NodeClass != in.NodeClass {
			continue
		}
		offered = true
		if m.LocationClass != in.LocationClass {
			return fmt.Errorf("%w: node class %q in region %q requires location_class %q",
				ErrInvalidNode, in.NodeClass, in.RegionID, m.LocationClass)
		}
		if m.NodeTrust != in.Trust {
			return fmt.Errorf("%w: node class %q in region %q requires node_trust %q",
				ErrInvalidNode, in.NodeClass, in.RegionID, m.NodeTrust)
		}
		break
	}
	if !offered {
		return fmt.Errorf("%w: node class %q is not offered in region %q", ErrInvalidNode, in.NodeClass, in.RegionID)
	}
	if !certFpPattern.MatchString(in.CertFp) {
		return fmt.Errorf("%w: cert_fp must be sha256:<64 lowercase hex>", ErrInvalidNode)
	}
	return nil
}

// CertFingerprint returns the canonical node certificate fingerprint:
// "sha256:" followed by the lowercase hex SHA-256 of the DER certificate.
func CertFingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Assignment is the desired state for a node's assigned lease.
type Assignment struct {
	LeaseID      string    `json:"lease_id"`
	NodeID       string    `json:"node_id"`
	ContractID   string    `json:"contract_id"`
	ContractHash string    `json:"contract_hash"`
	Region       string    `json:"region"`
	Currency     string    `json:"currency"`
	NodeClass    string    `json:"node_class"`
	NodeTrust    string    `json:"node_trust"`
	RecipeID     string    `json:"recipe_id"`
	Model        string    `json:"model"`
	Quant        string    `json:"quant"`
	Engine       string    `json:"engine"`
	CtxIn        int       `json:"ctx_in"`
	CtxOut       int       `json:"ctx_out"`
	PeriodStart  time.Time `json:"period_start"`
	PeriodEnd    time.Time `json:"period_end"`
	State        string    `json:"state"`
	// EndpointKeyHashes are the active endpoint API key SHA-256 hashes
	// (lowercase hex) for this lease. Plaintext keys never leave the control
	// plane; the node gateway compares against these hashes.
	EndpointKeyHashes []string `json:"endpoint_key_hashes,omitempty"`
	// UsageThrottled is the usage-cap throttle flag; when true the node
	// gateway must answer 429 CAP_REACHED for this lease.
	UsageThrottled bool `json:"usage_throttled,omitempty"`
	// Suspended is set when the lease is in the suspended state (v1.2 C-1).
	// The node agent stops the inference runtime in place (keeping weights)
	// and the gateway answers 503 LEASE_SUSPENDED until the lease is resumed
	// or released.
	Suspended bool `json:"suspended,omitempty"`
}

// DrainState is the self-use drain the node gateway must enforce (B3-04,
// §6.15): while set, the gateway answers 503 NODE_DRAINING for every
// authenticated request (no upstream, no metering) until the window ends.
// In-flight requests finish; the node agent reports drain-complete when it
// stops serving.
type DrainState struct {
	// WindowID is the self_use window driving the drain (na_...).
	WindowID string `json:"window_id"`
	// Deadline is the window's ends_at: after it the worker cancels the
	// window and the node returns to sale.
	Deadline time.Time `json:"deadline"`
}

// NodeState is the desired-state response returned to a node agent.
// Assignment (lease) and Pool (platform pool deployment) are mutually
// exclusive: a dedicated pool node never carries a lease assignment and
// vice versa. Drain applies at the NodeState level (a self-use drain can
// overlap an in-flight lease or pool deployment — it gates the gateway,
// not the state machine).
type NodeState struct {
	SpecVersion string          `json:"spec_version"`
	NodeID      string          `json:"node_id"`
	Status      string          `json:"status"`
	Assignment  *Assignment     `json:"assignment,omitempty"`
	Pool        *PoolAssignment `json:"pool,omitempty"`
	Drain       *DrainState     `json:"drain,omitempty"`
}

// HealthcheckResult reports the outcome of a node healthcheck report.
type HealthcheckResult struct {
	SpecVersion string `json:"spec_version,omitempty"`
	LeaseID     string `json:"lease_id"`
	State       string `json:"state"`
	Version     int    `json:"version"`
	LedgerSeq   int64  `json:"ledger_seq,omitempty"`
	Idempotent  bool   `json:"idempotent,omitempty"`
}

// DeployStageResult reports the outcome of a deploy.stage report.
type DeployStageResult struct {
	SpecVersion string `json:"spec_version,omitempty"`
	LeaseID     string `json:"lease_id"`
	Stage       string `json:"stage"`
	State       string `json:"state"`
	Version     int    `json:"version"`
	LedgerSeq   int64  `json:"ledger_seq,omitempty"`
	Idempotent  bool   `json:"idempotent,omitempty"`
}

// ValidDeployStage reports whether stage is one of the DESIGN.md §6.3
// deploy.stage values.
func ValidDeployStage(stage string) bool {
	switch stage {
	case "scheduling", "pulling", "healthcheck", "ready":
		return true
	default:
		return false
	}
}

// Config configures the node registry service. Zero Now uses time.Now.
type Config struct {
	Now func() time.Time
	// RecipeResolver resolves recipe ids to catalog specs for pool
	// deployment validation (DESIGN.md §4.1: pool deployments are pinned to
	// a recipe/model from the catalog). Required for CreatePoolDeployment;
	// wired to internal/pricing by the composition root.
	RecipeResolver RecipeResolver
	// SettleProvisioningFail releases the full prepay hold of a provisioning
	// lease inside tx before it transitions to failed (wired to
	// billing.SettleProvisioningFailInTx by the composition root; returns nil
	// when the lease has no open hold). Required for ReportHealthcheck fail.
	SettleProvisioningFail func(ctx context.Context, tx pgx.Tx, leaseID string, now time.Time) error
}

// TxBeginner starts a database transaction (satisfied by *pgxpool.Pool).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Service implements the node registry and control-channel state transitions.
type Service struct {
	db                     TxBeginner
	catalog                *Catalog
	regions                *region.Registry
	recipes                RecipeResolver
	settleProvisioningFail func(ctx context.Context, tx pgx.Tx, leaseID string, now time.Time) error
	now                    func() time.Time
}

// NewService validates dependencies and builds the node service.
func NewService(beginner TxBeginner, catalog *Catalog, cfg Config) (*Service, error) {
	if beginner == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidNode)
	}
	if catalog == nil {
		catalog = DefaultCatalog()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{
		db:                     beginner,
		catalog:                catalog,
		regions:                region.DefaultRegistry(),
		recipes:                cfg.RecipeResolver,
		settleProvisioningFail: cfg.SettleProvisioningFail,
		now:                    cfg.Now,
	}, nil
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func timeFrom(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func nullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

func nodeFromRow(row db.Node) Node {
	return Node{
		ID:            row.ID,
		RegionID:      row.RegionID,
		NodeClass:     row.NodeClass,
		LocationClass: LocationClass(row.LocationClass),
		Trust:         Trust(row.Trust),
		CertFp:        row.CertFp,
		Status:        row.Status,
		LastHeartbeat: timeFrom(row.LastHeartbeat),
	}
}

// Register adds a node in the available state. Duplicate ids or certificate
// fingerprints return ErrNodeConflict.
func (s *Service) Register(ctx context.Context, in RegisterInput) (Node, error) {
	if err := in.Validate(s.catalog, s.regions); err != nil {
		return Node{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Node{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	if err := q.InsertNode(ctx, db.InsertNodeParams{
		ID:            in.ID,
		RegionID:      in.RegionID,
		NodeClass:     in.NodeClass,
		LocationClass: string(in.LocationClass),
		Trust:         string(in.Trust),
		CertFp:        in.CertFp,
	}); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Node{}, fmt.Errorf("%w: node id or cert_fp already registered", ErrNodeConflict)
		}
		return Node{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Node{}, err
	}
	return Node{
		ID: in.ID, RegionID: in.RegionID, NodeClass: in.NodeClass,
		LocationClass: in.LocationClass, Trust: in.Trust, CertFp: in.CertFp,
		Status: NodeStatusAvailable,
	}, nil
}

// Authenticate resolves a verified client certificate fingerprint to its node.
// Unknown and disabled nodes are rejected.
func (s *Service) Authenticate(ctx context.Context, certFp string) (Node, error) {
	if !certFpPattern.MatchString(certFp) {
		return Node{}, ErrNodeNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Node{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	row, err := db.New(tx).GetNodeByCertFp(ctx, certFp)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Node{}, ErrNodeNotFound
		}
		return Node{}, err
	}
	node := nodeFromRow(row)
	if node.Status == NodeStatusDisabled {
		return Node{}, ErrNodeDisabled
	}
	return node, nil
}

func (s *Service) heartbeatOnce(ctx context.Context, nodeID string, now time.Time) (NodeState, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return NodeState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	nodeRow, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return NodeState{}, ErrNodeNotFound
		}
		return NodeState{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return NodeState{}, ErrNodeDisabled
	}
	// The self-use drain (B3-04) rides the NodeState level on every path:
	// a draining owner node may still carry an in-flight lease or pool
	// deployment — the drain gates the gateway, not the state machine.
	drain, err := loadDrain(ctx, q, node.ID)
	if err != nil {
		return NodeState{}, err
	}
	if _, err := q.UpdateNodeHeartbeat(ctx, db.UpdateNodeHeartbeatParams{
		ID:            node.ID,
		LastHeartbeat: ts(now),
	}); err != nil {
		return NodeState{}, err
	}
	assignment, err := loadAssignment(ctx, q, node.ID, now)
	if err != nil && !errors.Is(err, ErrAssignmentNotFound) {
		return NodeState{}, err
	}
	var poolAssignment *PoolAssignment
	if assignment == nil {
		// A node without a lease assignment may serve a pool deployment
		// (dedicated pool nodes are mutually exclusive with leases).
		poolAssignment, err = loadPoolAssignment(ctx, s, q, node, now)
		if err != nil && !errors.Is(err, ErrPoolNotFound) {
			return NodeState{}, err
		}
	}
	if node.Status == NodeStatusOffline {
		// A node that recovers while still holding an assignment or pool
		// deployment must restore its status (active/assigned), never become
		// schedulable as "available" while work is still attached.
		target := NodeStatusAvailable
		if assignment != nil {
			target = NodeStatusActive
			if assignment.State == "provisioning" {
				target = NodeStatusAssigned
			}
		} else if poolAssignment != nil {
			target = NodeStatusActive
			if poolAssignment.State == PoolStatusProvisioning {
				target = NodeStatusAssigned
			}
		}
		rows, err := q.SetNodeStatus(ctx, db.SetNodeStatusParams{
			ID: node.ID, Status: NodeStatusOffline, Status_2: target,
		})
		if err != nil {
			return NodeState{}, err
		}
		if rows != 1 {
			return NodeState{}, ErrNodeConflict
		}
		node.Status = target
	}
	if assignment != nil {
		if err := tx.Commit(ctx); err != nil {
			return NodeState{}, err
		}
		return NodeState{
			SpecVersion: SpecVersion, NodeID: node.ID, Status: node.Status, Assignment: assignment, Drain: drain,
		}, nil
	}
	if poolAssignment != nil {
		if err := tx.Commit(ctx); err != nil {
			return NodeState{}, err
		}
		return NodeState{
			SpecVersion: SpecVersion, NodeID: node.ID, Status: node.Status, Pool: poolAssignment, Drain: drain,
		}, nil
	}

	if node.Status != NodeStatusAvailable {
		if err := tx.Commit(ctx); err != nil {
			return NodeState{}, err
		}
		return NodeState{SpecVersion: SpecVersion, NodeID: node.ID, Status: node.Status, Drain: drain}, nil
	}

	// Lease pickup with the §6.15 calendar admission gate (B3-04). The node
	// row is locked by this transaction, so the admission state read here is
	// consistent with concurrent calendar declares (they block on this same
	// lock). A signed lease whose period the node's calendar rejects stays
	// 'signed' and is skipped deterministically (its id joins the exclusion
	// set and the query re-runs); it is never a client error on this path —
	// the renter-facing 409 NO_CAPACITY surfaces at renewal and session
	// creation. Platform nodes (no owner) skip the gate entirely (today's
	// behaviour is unchanged).
	var excluded []string
	var leaseRow db.FindSignedLeaseExcludingForUpdateRow
	for skipped := 0; ; skipped++ {
		if skipped >= maxCalendarSkipLeases {
			// Pathological tick: more calendar-blocked candidates than can
			// exist under bounded wallets (every signed lease holds a
			// hold). Stop and retry on the next heartbeat — fail closed,
			// no unbounded loop.
			if err := tx.Commit(ctx); err != nil {
				return NodeState{}, err
			}
			return NodeState{SpecVersion: SpecVersion, NodeID: node.ID, Status: node.Status, Drain: drain}, nil
		}
		leaseRow, err = q.FindSignedLeaseExcludingForUpdate(ctx, db.FindSignedLeaseExcludingForUpdateParams{
			RegionID:      node.RegionID,
			NodeClass:     node.NodeClass,
			NodeTrust:     string(node.Trust),
			LocationClass: string(node.LocationClass),
			Now:           ts(now),
			ExcludeIds:    excluded,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if err := tx.Commit(ctx); err != nil {
					return NodeState{}, err
				}
				return NodeState{SpecVersion: SpecVersion, NodeID: node.ID, Status: node.Status, Drain: drain}, nil
			}
			return NodeState{}, err
		}
		if nodeRow.OwnerID.Valid {
			in, err := admissionContextForTx(ctx, q, node.ID, now)
			if err != nil {
				return NodeState{}, err
			}
			periodStart := timeFrom(leaseRow.PeriodStart)
			periodEnd := timeFrom(leaseRow.PeriodEnd)
			if lessor.EvaluateAdmission(in, periodStart, periodEnd, now) != lessor.AdmissionAllowed {
				excluded = append(excluded, leaseRow.ID)
				continue
			}
			// B3-05 short slot (OWNED nodes only — platform nodes and
			// day-based leases keep the byte-identical path above): the
			// slot window must not have already partly elapsed, and the
			// node must hold no lease overlapping it. This transaction
			// holds the node row lock, so both checks are consistent with
			// concurrent scheduling (no partial booking, no double-booking
			// of the same window). A skipped slot stays 'signed' and is
			// excluded deterministically (B3-04 pickup semantics).
			if leaseRow.PeriodHours.Valid && leaseRow.PeriodHours.Int32 > 0 {
				if !now.Before(periodStart) {
					excluded = append(excluded, leaseRow.ID)
					continue
				}
				overlapping, err := q.NodeHasOverlappingLease(ctx, db.NodeHasOverlappingLeaseParams{
					NodeID: node.ID, WindowStart: ts(periodStart), WindowEnd: ts(periodEnd),
				})
				if err != nil {
					return NodeState{}, err
				}
				if overlapping {
					excluded = append(excluded, leaseRow.ID)
					continue
				}
			}
		}
		if leaseRow.RegionID != node.RegionID {
			return NodeState{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leaseRow.RegionID}
		}
		break
	}
	rows, err := q.ScheduleLeaseToNode(ctx, db.ScheduleLeaseToNodeParams{
		ID:      leaseRow.ID,
		NodeID:  nullableText(node.ID),
		Version: leaseRow.Version,
	})
	if err != nil {
		return NodeState{}, err
	}
	if rows != 1 {
		return NodeState{}, ErrNodeConflict
	}
	rows, err = q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: node.ID, Status: NodeStatusAvailable, Status_2: NodeStatusAssigned,
	})
	if err != nil {
		return NodeState{}, err
	}
	if rows != 1 {
		return NodeState{}, ErrNodeConflict
	}
	nextVersion := int(leaseRow.Version) + 1
	payload, err := json.Marshal(struct {
		LeaseID string `json:"lease_id"`
		From    string `json:"from"`
		To      string `json:"to"`
		Trigger string `json:"trigger"`
		Version int    `json:"version"`
		NodeID  string `json:"node_id"`
	}{LeaseID: leaseRow.ID, From: "signed", To: "provisioning", Trigger: "scheduling_ok", Version: nextVersion, NodeID: node.ID})
	if err != nil {
		return NodeState{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      "lease.provisioning",
		RefID:     leaseRow.ID,
		Body:      payload,
		CreatedAt: now,
	})
	if err != nil {
		return NodeState{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  leaseRow.WalletID,
		AgentID:   nullableText(leaseRow.AgentID),
		Type:      "lease.provisioning",
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return NodeState{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(leaseRow.AgentID),
		UserID:       pgtype.Text{},
		Action:       "lease.provisioning",
		ParamsDigest: entry.Hash[:],
		Result:       nullableText("provisioning"),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return NodeState{}, err
	}
	assignment, err = loadAssignment(ctx, q, node.ID, now)
	if err != nil {
		return NodeState{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return NodeState{}, err
	}
	return NodeState{
		SpecVersion: SpecVersion, NodeID: node.ID, Status: NodeStatusAssigned, Assignment: assignment, Drain: drain,
	}, nil
}

// maxCalendarSkipLeases bounds the §6.15 admission skip loop in
// heartbeatOnce (one tick must stay bounded even if a region is flooded with
// calendar-blocked signed leases — every signed lease holds a wallet hold,
// so the bound is far above any real queue).
const maxCalendarSkipLeases = 64

// loadDrain returns the node's active self-use drain (a self_use window in
// draining/drained/active status — the whole pre-sale/owner-use span) for
// the desired state, or nil when no drain is in flight. At most one exists
// (ad-hoc windows never overlap).
func loadDrain(ctx context.Context, q *db.Queries, nodeID string) (*DrainState, error) {
	row, err := q.GetNodeActiveDrainWindow(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &DrainState{WindowID: row.ID, Deadline: timeFrom(row.EndsAt)}, nil
}

// admissionContextForTx loads the B3-04 §6.15 admission state for a node
// inside a transaction. Callers that already hold the node row lock (the
// heartbeat) read lock-free here: a concurrent calendar declare blocks on
// the same node lock, so the window snapshot is consistent with it. A
// missing node yields the NodeExists=false input (admission: no_capacity).
func admissionContextForTx(ctx context.Context, q *db.Queries, nodeID string, now time.Time) (lessor.AdmissionInput, error) {
	row, err := q.GetNodeAdmissionContext(ctx, db.GetNodeAdmissionContextParams{NodeID: nodeID, Now: ts(now)})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.AdmissionInput{}, nil
		}
		return lessor.AdmissionInput{}, err
	}
	windows, err := q.ListNodeCalendarWindows(ctx, nodeID)
	if err != nil {
		return lessor.AdmissionInput{}, err
	}
	owner := ""
	if row.OwnerID.Valid {
		owner = row.OwnerID.String
	}
	return lessor.AdmissionInputFromNodeRow(true, row.Status, owner, row.Timezone, row.Retiring, db.CalendarWindowsFromNodeRows(windows)), nil
}

// Heartbeat records liveness, assigns a matching signed lease when the node is
// available, and optionally long-polls up to wait for an assignment.
func (s *Service) Heartbeat(ctx context.Context, nodeID string, wait time.Duration) (NodeState, error) {
	if strings.TrimSpace(nodeID) == "" {
		return NodeState{}, fmt.Errorf("%w: node_id is required", ErrInvalidNode)
	}
	if wait < 0 || wait > MaxHeartbeatWait {
		return NodeState{}, fmt.Errorf("%w: wait must be between 0 and %s", ErrInvalidNode, MaxHeartbeatWait)
	}
	state, err := s.heartbeatOnce(ctx, nodeID, s.now().UTC())
	if err != nil || state.Assignment != nil || state.Pool != nil || wait == 0 {
		return state, err
	}
	deadline := time.Now().Add(wait)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return NodeState{}, ctx.Err()
		case <-ticker.C:
			state, err = s.heartbeatOnce(ctx, nodeID, s.now().UTC())
			if err != nil || state.Assignment != nil || state.Pool != nil {
				return state, err
			}
			if !time.Now().Before(deadline) {
				return state, nil
			}
		}
	}
}

// DesiredState returns the node's current status and lease assignment (or
// pool deployment, which is mutually exclusive with a lease assignment)
// without mutating state.
func (s *Service) DesiredState(ctx context.Context, nodeID string) (NodeState, error) {
	if strings.TrimSpace(nodeID) == "" {
		return NodeState{}, fmt.Errorf("%w: node_id is required", ErrInvalidNode)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return NodeState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, err := q.GetNodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return NodeState{}, ErrNodeNotFound
		}
		return NodeState{}, err
	}
	node := nodeFromRow(row)
	if node.Status == NodeStatusDisabled {
		return NodeState{}, ErrNodeDisabled
	}
	assignment, err := loadAssignment(ctx, q, node.ID, now)
	if err != nil && !errors.Is(err, ErrAssignmentNotFound) {
		return NodeState{}, err
	}
	var poolAssignment *PoolAssignment
	if assignment == nil {
		poolAssignment, err = loadPoolAssignment(ctx, s, q, node, now)
		if err != nil && !errors.Is(err, ErrPoolNotFound) {
			return NodeState{}, err
		}
	}
	drain, err := loadDrain(ctx, q, node.ID)
	if err != nil {
		return NodeState{}, err
	}
	return NodeState{SpecVersion: SpecVersion, NodeID: node.ID, Status: node.Status, Assignment: assignment, Pool: poolAssignment, Drain: drain}, nil
}

// ReportHealthcheck applies a node's healthcheck result: pass transitions the
// assigned lease provisioning -> active; fail transitions it provisioning ->
// failed and releases the node. A repeated pass for an already-active lease is
// idempotent and writes no additional ledger entry.
func (s *Service) ReportHealthcheck(ctx context.Context, nodeID, leaseID string, passed bool) (HealthcheckResult, error) {
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(leaseID) == "" {
		return HealthcheckResult{}, fmt.Errorf("%w: node_id and lease_id are required", ErrInvalidNode)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return HealthcheckResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	nodeRow, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return HealthcheckResult{}, ErrNodeNotFound
		}
		return HealthcheckResult{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return HealthcheckResult{}, ErrNodeDisabled
	}

	if passed {
		leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return HealthcheckResult{}, ErrAssignmentNotFound
			}
			return HealthcheckResult{}, err
		}
		if !leaseRow.NodeID.Valid || leaseRow.NodeID.String != node.ID {
			return HealthcheckResult{}, ErrNodeNotAssigned
		}
		if leaseRow.RegionID != node.RegionID {
			return HealthcheckResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leaseRow.RegionID}
		}
		if leaseRow.State == "active" {
			return HealthcheckResult{
				SpecVersion: SpecVersion, LeaseID: leaseRow.ID, State: leaseRow.State,
				Version: int(leaseRow.Version), Idempotent: true,
			}, nil
		}
		if leaseRow.State != "provisioning" {
			return HealthcheckResult{}, ErrInvalidStateTransition
		}
		res, err := activateLeaseLocked(ctx, tx, q, node, leaseRow, now)
		if err != nil {
			return HealthcheckResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return HealthcheckResult{}, err
		}
		return res, nil
	}

	// Fail path: a provisioning lease that never passed its healthcheck
	// releases the full prepay hold (NO charge: the lease never became active)
	// in the SAME transaction as the provisioning -> failed transition. Lock
	// order is node (already locked) -> wallet -> lease -> contract -> holds,
	// compatible with heartbeat/healthcheck node->lease and billing
	// wallet->lease. The pre-read only supplies the wallet id/basic target
	// checks; the settlement re-locks and re-validates the lease, and the
	// state guard below re-checks under the lease lock.
	leasePre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return HealthcheckResult{}, ErrAssignmentNotFound
		}
		return HealthcheckResult{}, err
	}
	if !leasePre.NodeID.Valid || leasePre.NodeID.String != node.ID {
		return HealthcheckResult{}, ErrNodeNotAssigned
	}
	if leasePre.RegionID != node.RegionID {
		return HealthcheckResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leasePre.RegionID}
	}
	if leasePre.State != "provisioning" {
		return HealthcheckResult{}, ErrInvalidStateTransition
	}
	if s.settleProvisioningFail == nil {
		return HealthcheckResult{}, errors.New("nodes: provisioning failure settlement is not configured")
	}
	if err := s.settleProvisioningFail(ctx, tx, leaseID, now); err != nil {
		return HealthcheckResult{}, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return HealthcheckResult{}, ErrAssignmentNotFound
		}
		return HealthcheckResult{}, err
	}
	if !leaseRow.NodeID.Valid || leaseRow.NodeID.String != node.ID {
		return HealthcheckResult{}, ErrNodeNotAssigned
	}
	if leaseRow.RegionID != node.RegionID {
		return HealthcheckResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leaseRow.RegionID}
	}
	if leaseRow.State != "provisioning" {
		return HealthcheckResult{}, ErrInvalidStateTransition
	}

	rows, err := q.TransitionLeaseState(ctx, db.TransitionLeaseStateParams{
		ID: leaseRow.ID, State: "failed", State_2: "provisioning", Version: leaseRow.Version,
	})
	if err != nil {
		return HealthcheckResult{}, err
	}
	if rows != 1 {
		return HealthcheckResult{}, ErrInvalidStateTransition
	}
	if _, err := q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: node.ID, Status: NodeStatusAssigned, Status_2: NodeStatusAvailable,
	}); err != nil {
		return HealthcheckResult{}, err
	}
	// If the outage sweeper marked the node offline while the lease was
	// provisioning, the guarded assigned->available update affects 0 rows:
	// leave the node status to heartbeat recovery (same asymmetry as the
	// lease.timers provisioning timeout, DECISIONS PROV-TIMEOUT(3)) — the
	// lease failure and full hold release must still commit.
	nextVersion := int(leaseRow.Version) + 1
	payload, err := json.Marshal(struct {
		LeaseID     string   `json:"lease_id"`
		From        string   `json:"from"`
		To          string   `json:"to"`
		Trigger     string   `json:"trigger"`
		Version     int      `json:"version"`
		NodeID      string   `json:"node_id"`
		Reason      string   `json:"reason"`
		Remediation []string `json:"remediation"`
	}{
		LeaseID: leaseRow.ID, From: "provisioning", To: "failed", Trigger: "weights_pull_fail",
		Version: nextVersion, NodeID: node.ID, Reason: "HEALTHCHECK_FAILED",
		Remediation: []string{"create a new lease", "try another node class"},
	})
	if err != nil {
		return HealthcheckResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      "lease.failed",
		RefID:     leaseRow.ID,
		Body:      payload,
		CreatedAt: now,
	})
	if err != nil {
		return HealthcheckResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  leaseRow.WalletID,
		AgentID:   nullableText(leaseRow.AgentID),
		Type:      "lease.failed",
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return HealthcheckResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(leaseRow.AgentID),
		UserID:       pgtype.Text{},
		Action:       "lease.failed",
		ParamsDigest: entry.Hash[:],
		Result:       nullableText("failed"),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return HealthcheckResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return HealthcheckResult{}, err
	}
	return HealthcheckResult{
		SpecVersion: SpecVersion, LeaseID: leaseRow.ID, State: "failed",
		Version: nextVersion, LedgerSeq: entry.Seq,
	}, nil
}

// activateLeaseLocked transitions a provisioning lease to active, marks the
// node active and writes lease.ready ledger/event/audit rows inside tx.
func activateLeaseLocked(ctx context.Context, tx pgx.Tx, q *db.Queries, node Node, leaseRow db.Lease, now time.Time) (HealthcheckResult, error) {
	rows, err := q.TransitionLeaseState(ctx, db.TransitionLeaseStateParams{
		ID: leaseRow.ID, State: "active", State_2: "provisioning", Version: leaseRow.Version,
	})
	if err != nil {
		return HealthcheckResult{}, err
	}
	if rows != 1 {
		return HealthcheckResult{}, ErrInvalidStateTransition
	}
	rows, err = q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: node.ID, Status: NodeStatusAssigned, Status_2: NodeStatusActive,
	})
	if err != nil {
		return HealthcheckResult{}, err
	}
	if rows != 1 {
		return HealthcheckResult{}, ErrNodeConflict
	}
	nextVersion := int(leaseRow.Version) + 1
	payload, err := json.Marshal(struct {
		LeaseID string `json:"lease_id"`
		From    string `json:"from"`
		To      string `json:"to"`
		Trigger string `json:"trigger"`
		Version int    `json:"version"`
		NodeID  string `json:"node_id"`
	}{LeaseID: leaseRow.ID, From: "provisioning", To: "active", Trigger: "healthcheck_pass", Version: nextVersion, NodeID: node.ID})
	if err != nil {
		return HealthcheckResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      "lease.ready",
		RefID:     leaseRow.ID,
		Body:      payload,
		CreatedAt: now,
	})
	if err != nil {
		return HealthcheckResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  leaseRow.WalletID,
		AgentID:   nullableText(leaseRow.AgentID),
		Type:      "lease.ready",
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return HealthcheckResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(leaseRow.AgentID),
		UserID:       pgtype.Text{},
		Action:       "lease.ready",
		ParamsDigest: entry.Hash[:],
		Result:       nullableText("active"),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return HealthcheckResult{}, err
	}
	return HealthcheckResult{
		SpecVersion: SpecVersion, LeaseID: leaseRow.ID, State: "active",
		Version: nextVersion, LedgerSeq: entry.Seq,
	}, nil
}

// ReportDeployStage records a node's deploy.stage progress as a server-built
// event. The ready stage also activates the lease (provisioning -> active)
// atomically; repeating an already-recorded stage or ready on an active lease
// is idempotent.
func (s *Service) ReportDeployStage(ctx context.Context, nodeID, leaseID, stage string) (DeployStageResult, error) {
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(leaseID) == "" {
		return DeployStageResult{}, fmt.Errorf("%w: node_id and lease_id are required", ErrInvalidNode)
	}
	if !ValidDeployStage(stage) {
		return DeployStageResult{}, fmt.Errorf("%w: unknown deploy stage %q", ErrInvalidNode, stage)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return DeployStageResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	nodeRow, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DeployStageResult{}, ErrNodeNotFound
		}
		return DeployStageResult{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return DeployStageResult{}, ErrNodeDisabled
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DeployStageResult{}, ErrAssignmentNotFound
		}
		return DeployStageResult{}, err
	}
	if !leaseRow.NodeID.Valid || leaseRow.NodeID.String != node.ID {
		return DeployStageResult{}, ErrNodeNotAssigned
	}
	if leaseRow.RegionID != node.RegionID {
		return DeployStageResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leaseRow.RegionID}
	}

	result := DeployStageResult{
		SpecVersion: SpecVersion, LeaseID: leaseRow.ID, Stage: stage,
		State: leaseRow.State, Version: int(leaseRow.Version),
	}
	if stage == "ready" {
		switch leaseRow.State {
		case "provisioning":
			activated, err := activateLeaseLocked(ctx, tx, q, node, leaseRow, now)
			if err != nil {
				return DeployStageResult{}, err
			}
			result.State = activated.State
			result.Version = activated.Version
			result.LedgerSeq = activated.LedgerSeq
		case "active":
			result.Idempotent = true
		default:
			return DeployStageResult{}, ErrInvalidStateTransition
		}
	} else if leaseRow.State != "provisioning" && leaseRow.State != "active" {
		return DeployStageResult{}, ErrInvalidStateTransition
	}

	seen, err := q.HasDeployStageEvent(ctx, db.HasDeployStageEventParams{LeaseID: leaseRow.ID, Stage: stage})
	if err != nil {
		return DeployStageResult{}, err
	}
	if seen {
		result.Idempotent = true
	} else {
		payload, err := json.Marshal(struct {
			LeaseID string `json:"lease_id"`
			NodeID  string `json:"node_id"`
			Stage   string `json:"stage"`
		}{LeaseID: leaseRow.ID, NodeID: node.ID, Stage: stage})
		if err != nil {
			return DeployStageResult{}, err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID:  leaseRow.WalletID,
			AgentID:   nullableText(leaseRow.AgentID),
			Type:      "deploy.stage",
			Payload:   payload,
			CreatedAt: ts(now),
		}); err != nil {
			return DeployStageResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return DeployStageResult{}, err
	}
	return result, nil
}

// FreeCountKey builds the map key used by FreeCounts.
func FreeCountKey(regionID, nodeClass string) string {
	return regionID + "\x00" + nodeClass
}

// FreeCounts returns available node counts keyed by FreeCountKey.
func (s *Service) FreeCounts(ctx context.Context) (map[string]int, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := db.New(tx).CountAvailableNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(rows))
	for _, row := range rows {
		out[FreeCountKey(row.RegionID, row.NodeClass)] = int(row.Count)
	}
	return out, nil
}

func loadAssignment(ctx context.Context, q *db.Queries, nodeID string, now time.Time) (*Assignment, error) {
	row, err := q.GetAssignmentForNode(ctx, nullableText(nodeID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAssignmentNotFound
		}
		return nil, err
	}
	if len(row.BodyHash) != sha256.Size {
		return nil, fmt.Errorf("%w: stored contract body hash is invalid", ErrInvalidNode)
	}
	hashRows, err := q.ListActiveEndpointKeyHashesForLease(ctx, db.ListActiveEndpointKeyHashesForLeaseParams{
		LeaseID: nullableText(row.LeaseID),
		Column2: ts(now),
	})
	if err != nil {
		return nil, err
	}
	keyHashes := make([]string, 0, len(hashRows))
	for _, h := range hashRows {
		if len(h) != sha256.Size {
			return nil, fmt.Errorf("%w: stored endpoint key hash is invalid", ErrInvalidNode)
		}
		keyHashes = append(keyHashes, hex.EncodeToString(h))
	}
	return &Assignment{
		LeaseID:           row.LeaseID,
		NodeID:            nodeID,
		ContractID:        row.ContractID,
		ContractHash:      "sha256:" + hex.EncodeToString(row.BodyHash),
		Region:            row.RegionID,
		Currency:          row.Currency,
		NodeClass:         row.NodeClass,
		NodeTrust:         row.NodeTrust,
		RecipeID:          row.RecipeID,
		Model:             row.Model,
		Quant:             row.Quant,
		Engine:            row.Engine,
		CtxIn:             int(row.CtxIn),
		CtxOut:            int(row.CtxOut),
		PeriodStart:       timeFrom(row.PeriodStart),
		PeriodEnd:         timeFrom(row.PeriodEnd),
		State:             row.State,
		EndpointKeyHashes: keyHashes,
		UsageThrottled:    row.UsageThrottled,
		Suspended:         row.State == "suspended",
	}, nil
}
