// Pool deployments (v1.2 Tier 2, B1-06): dedicated platform nodes pinned to
// a catalog recipe/model that serve pool session keys (DESIGN.md §2.3/§4.1/
// §4.2, IMPLEMENTATION.md §6.11). A node with a lease assignment never serves
// a pool deployment and vice versa, so lease scheduling (FreeCounts,
// heartbeat lease pickup) excludes pool nodes by node status alone.
//
// Pool traffic is session-key based: the platform mints short-lived `qls_`
// session keys (B1-07) and pushes only their SHA-256 hashes to the node via
// PoolAssignment.SessionKeys. The plaintext session key exists in exactly one
// API response; nothing here ever carries it.
package nodes

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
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
	"github.com/ql/compute-lease/internal/region"
)

const (
	// PoolDeploymentIDPrefix prefixes pool deployment ids ('pd_…').
	PoolDeploymentIDPrefix = "pd_"
	// PoolStatusProvisioning means the node is deploying the recipe.
	PoolStatusProvisioning = "provisioning"
	// PoolStatusActive means the deployment passed the node healthcheck and
	// serves pool session keys.
	PoolStatusActive = "active"
	// PoolStatusDisabled means the deployment failed or was retired; the
	// node is released back to the lease pool.
	PoolStatusDisabled = "disabled"
)

var (
	// ErrPoolNotFound is returned when a pool deployment does not exist (or
	// is not live) for the node/deployment referenced.
	ErrPoolNotFound = errors.New("nodes: pool deployment not found")
	// ErrPoolNotAssigned is returned when a report references a deployment
	// owned by another node.
	ErrPoolNotAssigned = errors.New("nodes: pool deployment is not assigned to this node")
	// ErrPoolConflict is returned when a node cannot take a pool deployment
	// (lease assignment, existing deployment, non-free status, trust or
	// class mismatch).
	ErrPoolConflict = errors.New("nodes: pool deployment conflict")
	// ErrPoolRecipeUnresolved is returned when the recipe/model pair does not
	// match a catalog recipe.
	ErrPoolRecipeUnresolved = errors.New("nodes: recipe does not match the catalog")
)

var (
	// poolDeploymentIDPattern validates caller-supplied pool deployment ids.
	// The id maps to the per-deployment SNI label via the tunnel's LeaseLabel
	// (lowercase, '_' -> '-', label capped at 63 chars) and is reused in the
	// supervisor's Docker container name ("ql-"+id, Docker limit 128), so the
	// total length is capped at 63 and the body is DNS-label safe by
	// construction: lowercase/digits/hyphens, alphanumeric first and last
	// (generated ids are 29 chars, lowercase base32).
	poolDeploymentIDPattern = regexp.MustCompile(`^pd_[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])?$`)
	// poolIDBase32 is the lowercase RFC 4648 base32 variant, used by
	// newPoolDeploymentID so generated ids are DNS-label safe as emitted.
	poolIDBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
)

// RecipeSpec is the deployment-relevant subset of a catalog recipe.
type RecipeSpec struct {
	Model         string
	Quant         string
	Engine        string
	EngineImage   string
	EngineVersion string
	CtxIn         int
	CtxOut        int
}

// RecipeResolver resolves recipe ids to catalog recipe specs. The nodes
// package cannot import internal/pricing (pricing imports nodes for node
// classes), so the composition root (cmd/api) wires the pricing catalog
// behind this interface.
type RecipeResolver interface {
	Recipe(id string) (RecipeSpec, error)
}

// PoolDeployment is a platform pool deployment on one dedicated node.
type PoolDeployment struct {
	ID        string
	NodeID    string
	RegionID  string
	NodeClass string
	RecipeID  string
	Model     string
	Status    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func poolDeploymentFromRow(row db.PoolDeployment) PoolDeployment {
	return PoolDeployment{
		ID:        row.ID,
		NodeID:    row.NodeID,
		RegionID:  row.RegionID,
		NodeClass: row.NodeClass,
		RecipeID:  row.RecipeID,
		Model:     row.Model,
		Status:    row.Status,
		CreatedAt: timeFrom(row.CreatedAt),
		UpdatedAt: timeFrom(row.UpdatedAt),
	}
}

// CreatePoolDeploymentInput describes a pool deployment to create.
type CreatePoolDeploymentInput struct {
	// ID is optional; when empty a 'pd_…' id is generated.
	ID        string
	NodeID    string
	RegionID  string // must exist and match the node's region
	NodeClass string // must match the node's class
	RecipeID  string
	Model     string
}

// PoolKeyBinding is one active session-key binding of a pool deployment.
// KeyHashHex is the lowercase hex SHA-256 of the `qls_` session key; the
// plaintext key never appears in desired state, logs, events or the DB.
type PoolKeyBinding struct {
	KeyHashHex string    `json:"key_hash_hex"`
	ContractID string    `json:"contract_id"`
	SessionID  string    `json:"session_id"`
	ExpiresAt  time.Time `json:"expires_at"`
	// Throttled carries the plan's hard-stop exhaustion flag (B2-05,
	// plan_quotas.throttled): the gateway answers 429 CAP_REACHED to this
	// session before upstream, metering or slot acquisition (no usage
	// batch). Always false for flow sessions (no plan_quotas row). The flag
	// is pushed on every desired-state poll and does not clear in B2 (no
	// top-up; the expiry settlement resets it, B2-06).
	Throttled bool `json:"throttled"`
}

// PoolAssignment is the desired state for a node's pool deployment. It is
// served to the node agent only while the node has no lease assignment
// (mutually exclusive by construction). Recipe deploy fields (quant/engine/
// ctx) are resolved by the node agent from its pricing catalog view; only the
// recipe id and model are carried here.
type PoolAssignment struct {
	DeploymentID string           `json:"deployment_id"`
	NodeID       string           `json:"node_id"`
	Region       string           `json:"region"`
	Currency     string           `json:"currency"`
	NodeClass    string           `json:"node_class"`
	NodeTrust    string           `json:"node_trust"`
	RecipeID     string           `json:"recipe_id"`
	Model        string           `json:"model"`
	State        string           `json:"state"`
	SessionKeys  []PoolKeyBinding `json:"session_keys,omitempty"`
}

// PoolHealthcheckResult reports the outcome of a node pool-healthcheck.
type PoolHealthcheckResult struct {
	SpecVersion  string `json:"spec_version,omitempty"`
	DeploymentID string `json:"deployment_id"`
	State        string `json:"state"`
	Idempotent   bool   `json:"idempotent,omitempty"`
}

// newPoolDeploymentID generates a 'pd_…' id: the lease-id time+random
// scheme with lowercase base32 (instead of the lease-id uppercase form) so
// the id is DNS-label safe as emitted and satisfies poolDeploymentIDPattern.
func newPoolDeploymentID(now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("nodes: generate pool deployment id: %w", err)
	}
	enc := poolIDBase32.EncodeToString(raw[:])
	return PoolDeploymentIDPrefix + enc, nil
}

// CreatePoolDeployment creates a pool deployment on a dedicated platform
// node. The node must exist, not be disabled, have no lease assignment and
// no pool deployment; the region and node class must match the node and the
// recipe/model must match a catalog recipe. The node flips to 'assigned' so
// lease scheduling (heartbeat pickup and FreeCounts) excludes it.
func (s *Service) CreatePoolDeployment(ctx context.Context, in CreatePoolDeploymentInput) (PoolDeployment, error) {
	in.NodeID = strings.TrimSpace(in.NodeID)
	in.RegionID = strings.TrimSpace(in.RegionID)
	in.NodeClass = strings.TrimSpace(in.NodeClass)
	in.RecipeID = strings.TrimSpace(in.RecipeID)
	in.Model = strings.TrimSpace(in.Model)
	in.ID = strings.TrimSpace(in.ID)
	if in.NodeID == "" || in.RegionID == "" || in.NodeClass == "" || in.RecipeID == "" || in.Model == "" {
		return PoolDeployment{}, fmt.Errorf("%w: node_id, region_id, node_class, recipe_id and model are required", ErrInvalidNode)
	}
	if in.ID != "" && !poolDeploymentIDPattern.MatchString(in.ID) {
		return PoolDeployment{}, fmt.Errorf("%w: bad pool deployment id %q", ErrInvalidNode, in.ID)
	}
	if _, err := s.regions.Get(in.RegionID); err != nil {
		return PoolDeployment{}, fmt.Errorf("%w: unknown region %q", ErrInvalidNode, in.RegionID)
	}
	if s.recipes == nil {
		return PoolDeployment{}, fmt.Errorf("%w: recipe catalog is required", ErrInvalidNode)
	}
	spec, err := s.recipes.Recipe(in.RecipeID)
	if err != nil {
		return PoolDeployment{}, fmt.Errorf("%w: recipe %q", ErrPoolRecipeUnresolved, in.RecipeID)
	}
	if spec.Model != in.Model {
		return PoolDeployment{}, fmt.Errorf("%w: recipe %q serves model %q, not %q", ErrPoolRecipeUnresolved, in.RecipeID, spec.Model, in.Model)
	}
	if in.ID == "" {
		in.ID, err = newPoolDeploymentID(s.now().UTC())
		if err != nil {
			return PoolDeployment{}, err
		}
	}

	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolDeployment{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	nodeRow, err := q.GetNodeByIDForUpdate(ctx, in.NodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolDeployment{}, ErrNodeNotFound
		}
		return PoolDeployment{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return PoolDeployment{}, ErrNodeDisabled
	}
	switch node.Status {
	case NodeStatusAvailable, NodeStatusOffline:
	default:
		return PoolDeployment{}, fmt.Errorf("%w: node %s is not free for a pool deployment (status %q)", ErrPoolConflict, node.ID, node.Status)
	}
	// B3-07: no pool deployment on a retiring node (notice/retiring with
	// effective_at > now — the same predicate the §6.15 admission paths
	// use). Owned nodes cannot reach this (the trust gate below), so this
	// is defense in depth for the platform-node case.
	retiring, err := q.NodeIsRetiring(ctx, db.NodeIsRetiringParams{
		NodeID: node.ID, EffectiveAt: ts(now),
	})
	if err != nil {
		return PoolDeployment{}, err
	}
	if retiring {
		return PoolDeployment{}, fmt.Errorf("%w: node %s is retiring", ErrPoolConflict, node.ID)
	}
	if node.Trust != TrustPlatform {
		return PoolDeployment{}, fmt.Errorf("%w: pool deployments require platform node trust (node is %q)", ErrPoolConflict, node.Trust)
	}
	if node.RegionID != in.RegionID {
		return PoolDeployment{}, &region.RegionMismatchError{Expected: node.RegionID, Got: in.RegionID}
	}
	if node.NodeClass != in.NodeClass {
		return PoolDeployment{}, fmt.Errorf("%w: node class is %q, not %q", ErrPoolConflict, node.NodeClass, in.NodeClass)
	}
	if _, err := q.GetAssignmentForNode(ctx, nullableText(node.ID)); err == nil {
		return PoolDeployment{}, fmt.Errorf("%w: node %s has a current lease assignment", ErrPoolConflict, node.ID)
	} else if !errors.Is(err, ErrAssignmentNotFound) {
		return PoolDeployment{}, err
	}
	if _, err := q.GetAnyPoolDeploymentByNode(ctx, node.ID); err == nil {
		return PoolDeployment{}, fmt.Errorf("%w: node %s already has a pool deployment", ErrPoolConflict, node.ID)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return PoolDeployment{}, err
	}
	if err := q.InsertPoolDeployment(ctx, db.InsertPoolDeploymentParams{
		ID: in.ID, NodeID: node.ID, RegionID: in.RegionID, NodeClass: in.NodeClass,
		RecipeID: in.RecipeID, Model: in.Model, CreatedAt: ts(now),
	}); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return PoolDeployment{}, fmt.Errorf("%w: node %s already has a pool deployment", ErrPoolConflict, node.ID)
		}
		return PoolDeployment{}, err
	}
	rows, err := q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: node.ID, Status: node.Status, Status_2: NodeStatusAssigned,
	})
	if err != nil {
		return PoolDeployment{}, err
	}
	if rows != 1 {
		return PoolDeployment{}, ErrPoolConflict
	}
	if err := tx.Commit(ctx); err != nil {
		return PoolDeployment{}, err
	}
	return PoolDeployment{
		ID: in.ID, NodeID: node.ID, RegionID: in.RegionID, NodeClass: in.NodeClass,
		RecipeID: in.RecipeID, Model: in.Model, Status: PoolStatusProvisioning,
		CreatedAt: now, UpdatedAt: now,
	}, nil
}

// GetPoolDeploymentForNode returns the node's live (provisioning/active)
// pool deployment, if any.
func (s *Service) GetPoolDeploymentForNode(ctx context.Context, nodeID string) (PoolDeployment, error) {
	if strings.TrimSpace(nodeID) == "" {
		return PoolDeployment{}, fmt.Errorf("%w: node_id is required", ErrInvalidNode)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolDeployment{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	row, err := db.New(tx).GetPoolDeploymentByNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolDeployment{}, ErrPoolNotFound
		}
		return PoolDeployment{}, err
	}
	return poolDeploymentFromRow(row), nil
}

// ListActivePoolDeployments returns active deployments for the session
// router (B1-07), ordered deterministically by id. RecipeID/Model are
// optional filters; empty means "any".
func (s *Service) ListActivePoolDeployments(ctx context.Context, regionID, recipeID, model string) ([]PoolDeployment, error) {
	if strings.TrimSpace(regionID) == "" {
		return nil, fmt.Errorf("%w: region_id is required", ErrInvalidNode)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := db.New(tx).ListActivePoolDeployments(ctx, db.ListActivePoolDeploymentsParams{
		RegionID: regionID, RecipeID: nullableText(recipeID), Model: nullableText(model),
		// B3-07: the retirement predicate evaluates on the service clock.
		Now: ts(s.now().UTC()),
	})
	if err != nil {
		return nil, err
	}
	out := make([]PoolDeployment, 0, len(rows))
	for _, row := range rows {
		out = append(out, poolDeploymentFromRow(row))
	}
	return out, nil
}

// loadPoolAssignment builds the node's PoolAssignment inside an open
// transaction (q). It returns ErrPoolNotFound when the node has no live
// deployment. Session keys are active (unrevoked, unexpired) only, hashes
// only — the plaintext session key is never read into memory here (the query
// selects the hash column exclusively for the binding payload).
func loadPoolAssignment(ctx context.Context, s *Service, q *db.Queries, node Node, now time.Time) (*PoolAssignment, error) {
	row, err := q.GetPoolDeploymentByNode(ctx, node.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrPoolNotFound
		}
		return nil, err
	}
	regionInfo, err := s.regions.Get(row.RegionID)
	if err != nil {
		return nil, fmt.Errorf("%w: pool deployment region %q", ErrPoolNotFound, row.RegionID)
	}
	sessionRows, err := q.ListActiveTokenSessionsForDeployment(ctx, db.ListActiveTokenSessionsForDeploymentParams{
		DeploymentID: row.ID,
		Column2:      ts(now),
	})
	if err != nil {
		return nil, err
	}
	keys := make([]PoolKeyBinding, 0, len(sessionRows))
	for _, sess := range sessionRows {
		if len(sess.SessionKeyHash) != sha256.Size {
			return nil, fmt.Errorf("%w: stored session key hash is invalid", ErrInvalidNode)
		}
		keys = append(keys, PoolKeyBinding{
			KeyHashHex: hex.EncodeToString(sess.SessionKeyHash),
			ContractID: sess.ContractID,
			SessionID:  sess.ID,
			ExpiresAt:  timeFrom(sess.ExpiresAt),
			Throttled:  sess.Throttled,
		})
	}
	return &PoolAssignment{
		DeploymentID: row.ID,
		NodeID:       node.ID,
		Region:       row.RegionID,
		Currency:     regionInfo.Currency.String(),
		NodeClass:    row.NodeClass,
		NodeTrust:    string(node.Trust),
		RecipeID:     row.RecipeID,
		Model:        row.Model,
		State:        row.Status,
		SessionKeys:  keys,
	}, nil
}

// ReportPoolHealthcheck applies a node's pool deployment healthcheck: pass
// transitions the deployment provisioning -> active and the node to active;
// fail transitions it provisioning -> disabled and releases the node to
// available. A repeated pass for an active deployment is idempotent and
// writes no additional event/audit row. Pool deployments open no lease and
// hold, so no ledger entry is written (the ledger is lease money, not
// platform node state).
func (s *Service) ReportPoolHealthcheck(ctx context.Context, nodeID, deploymentID string, passed bool) (PoolHealthcheckResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	deploymentID = strings.TrimSpace(deploymentID)
	if nodeID == "" || deploymentID == "" {
		return PoolHealthcheckResult{}, fmt.Errorf("%w: node_id and deployment_id are required", ErrInvalidNode)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	nodeRow, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolHealthcheckResult{}, ErrNodeNotFound
		}
		return PoolHealthcheckResult{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return PoolHealthcheckResult{}, ErrNodeDisabled
	}
	depRow, err := q.GetPoolDeploymentByIDForUpdate(ctx, deploymentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolHealthcheckResult{}, ErrPoolNotFound
		}
		return PoolHealthcheckResult{}, err
	}
	if depRow.NodeID != node.ID {
		return PoolHealthcheckResult{}, ErrPoolNotAssigned
	}
	if depRow.RegionID != node.RegionID {
		return PoolHealthcheckResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: depRow.RegionID}
	}

	if passed && depRow.Status == PoolStatusActive {
		return PoolHealthcheckResult{
			SpecVersion: SpecVersion, DeploymentID: depRow.ID, State: depRow.Status, Idempotent: true,
		}, nil
	}
	if depRow.Status != PoolStatusProvisioning {
		return PoolHealthcheckResult{}, ErrInvalidStateTransition
	}

	if passed {
		res, err := activatePoolDeploymentLocked(ctx, tx, q, node, depRow, now)
		if err != nil {
			return PoolHealthcheckResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return PoolHealthcheckResult{}, err
		}
		return res, nil
	}

	rows, err := q.SetPoolDeploymentStatus(ctx, db.SetPoolDeploymentStatusParams{
		ID: depRow.ID, Status: PoolStatusProvisioning, Status_2: PoolStatusDisabled, UpdatedAt: ts(now),
	})
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	if rows != 1 {
		return PoolHealthcheckResult{}, ErrInvalidStateTransition
	}
	rows, err = q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: node.ID, Status: NodeStatusAssigned, Status_2: NodeStatusAvailable,
	})
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	if rows != 1 {
		return PoolHealthcheckResult{}, ErrPoolConflict
	}
	payload, err := json.Marshal(struct {
		DeploymentID string `json:"deployment_id"`
		NodeID       string `json:"node_id"`
		RegionID     string `json:"region_id"`
		RecipeID     string `json:"recipe_id"`
		Model        string `json:"model"`
		Reason       string `json:"reason"`
	}{
		DeploymentID: depRow.ID, NodeID: node.ID, RegionID: depRow.RegionID,
		RecipeID: depRow.RecipeID, Model: depRow.Model, Reason: "HEALTHCHECK_FAILED",
	})
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	if err := writePoolDeploymentEvent(ctx, q, "pool_deployment.failed", payload, now); err != nil {
		return PoolHealthcheckResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PoolHealthcheckResult{}, err
	}
	return PoolHealthcheckResult{
		SpecVersion: SpecVersion, DeploymentID: depRow.ID, State: PoolStatusDisabled,
	}, nil
}

// activatePoolDeploymentLocked transitions a provisioning deployment to
// active, marks the node active and writes the pool_deployment.ready
// event/audit rows inside tx.
func activatePoolDeploymentLocked(ctx context.Context, tx pgx.Tx, q *db.Queries, node Node, depRow db.PoolDeployment, now time.Time) (PoolHealthcheckResult, error) {
	rows, err := q.SetPoolDeploymentStatus(ctx, db.SetPoolDeploymentStatusParams{
		ID: depRow.ID, Status: PoolStatusProvisioning, Status_2: PoolStatusActive, UpdatedAt: ts(now),
	})
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	if rows != 1 {
		return PoolHealthcheckResult{}, ErrInvalidStateTransition
	}
	rows, err = q.SetNodeStatus(ctx, db.SetNodeStatusParams{
		ID: node.ID, Status: NodeStatusAssigned, Status_2: NodeStatusActive,
	})
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	if rows != 1 {
		return PoolHealthcheckResult{}, ErrPoolConflict
	}
	payload, err := json.Marshal(struct {
		DeploymentID string `json:"deployment_id"`
		NodeID       string `json:"node_id"`
		RegionID     string `json:"region_id"`
		RecipeID     string `json:"recipe_id"`
		Model        string `json:"model"`
	}{
		DeploymentID: depRow.ID, NodeID: node.ID, RegionID: depRow.RegionID,
		RecipeID: depRow.RecipeID, Model: depRow.Model,
	})
	if err != nil {
		return PoolHealthcheckResult{}, err
	}
	if err := writePoolDeploymentEvent(ctx, q, "pool_deployment.ready", payload, now); err != nil {
		return PoolHealthcheckResult{}, err
	}
	return PoolHealthcheckResult{
		SpecVersion: SpecVersion, DeploymentID: depRow.ID, State: PoolStatusActive,
	}, nil
}

// writePoolDeploymentEvent records a platform-scoped pool deployment event
// plus an audit row. Pool deployments are platform operations (no agent, no
// wallet, no lease), so the event carries the empty wallet id — it is
// invisible to every wallet-scoped event stream — and the audit row has a
// NULL agent id.
func writePoolDeploymentEvent(ctx context.Context, q *db.Queries, eventType string, payload []byte, now time.Time) error {
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  "",
		AgentID:   pgtype.Text{},
		Type:      eventType,
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       pgtype.Text{},
		Action:       eventType,
		ParamsDigest: payload,
		Result:       nullableText(eventType),
		LedgerSeq:    pgtype.Int8{},
		CreatedAt:    ts(now),
	})
}
