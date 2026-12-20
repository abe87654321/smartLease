// Package tokenflow implements flow token contract creation, two-party
// signing and reads (IMPLEMENTATION.md §6.11, DESIGN.md §4.1/§4.2). A flow
// contract is pay-per-token: it never opens a prepay hold and has no lease
// state machine. The lifecycle is draft -> agent signs (lessee_sig) +
// platform signs (lessor) -> signed; every transition is one ledger record +
// one outbox event (token_contract.created / token_contract.signed).
package tokenflow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

// Contract states and event types from DESIGN.md §4.2.
const (
	// StateDraft is a token contract whose agent signature is missing.
	StateDraft = "draft"
	// StateSigned is a token contract signed by both the agent (lessee) and
	// the platform (lessor) and anchored in the region ledger.
	StateSigned = "signed"

	// EventCreated is the outbox event emitted when a draft is created.
	EventCreated = "token_contract.created"
	// EventSigned is the outbox event emitted when both signatures are in.
	EventSigned = "token_contract.signed"
)

var (
	// ErrInvalidInput is returned for malformed inputs or inconsistent rows.
	ErrInvalidInput = errors.New("tokenflow: invalid input")
	// ErrAgentNotActive is returned when the agent is frozen or revoked.
	ErrAgentNotActive = errors.New("tokenflow: agent is not active")
	// ErrContractNotFound is returned when a contract does not exist for the
	// calling agent/wallet (cross-agent reads are indistinguishable from
	// unknown ids — no existence oracle).
	ErrContractNotFound = errors.New("tokenflow: contract not found")
	// ErrContractInvalid is returned when a stored contract body/hash is
	// corrupt (server integrity failure, fails closed).
	ErrContractInvalid = errors.New("tokenflow: stored contract invalid")
	// ErrInvalidStateTransition is returned when the contract is not in the
	// state the operation requires (e.g. already signed).
	ErrInvalidStateTransition = errors.New("tokenflow: invalid state transition")
	// ErrInvalidSignature is returned when the lessee signature does not
	// verify over the stored contract hash.
	ErrInvalidSignature = errors.New("tokenflow: contract signature invalid")
)

// TxBeginner starts a database transaction (satisfied by *pgxpool.Pool).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Config configures the tokenflow service.
type Config struct {
	Now func() time.Time
	// PoolKeys resolves active pool keys for session resolution (B1-07);
	// satisfied by *endpointkeys.Service. CreateSession fails closed when nil.
	PoolKeys PoolKeyLookup
	// Deployments lists active pool deployments for session admission
	// (B1-07); satisfied by an adapter over *nodes.Service in the
	// composition root. CreateSession fails closed when nil.
	Deployments DeploymentLister
	// EndpointDomain is the endpoint DNS suffix for session node URLs
	// (defaults to the standard endpoint domain).
	EndpointDomain string
}

// Service implements flow token contract lifecycle.
type Service struct {
	db             TxBeginner
	catalog        *pricing.Catalog
	signer         contract.Signer
	now            func() time.Time
	poolKeys       PoolKeyLookup
	deployments    DeploymentLister
	endpointDomain string
}

// NewService validates dependencies and builds the tokenflow service. The
// platform signer signs as lessor during Sign; it is always required.
func NewService(beginner TxBeginner, catalog *pricing.Catalog, signer contract.Signer, cfg Config) (*Service, error) {
	if beginner == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidInput)
	}
	if catalog == nil {
		return nil, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if signer == nil {
		return nil, fmt.Errorf("%w: platform signer is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	domain := strings.TrimSpace(cfg.EndpointDomain)
	if domain == "" {
		domain = tunnel.DefaultEndpointDomain
	}
	if _, err := endpointkeys.EndpointURL("ts_check", "cn-gd", domain); err != nil {
		return nil, fmt.Errorf("%w: endpoint domain: %v", ErrInvalidInput, err)
	}
	return &Service{
		db: beginner, catalog: catalog, signer: signer, now: cfg.Now,
		poolKeys: cfg.PoolKeys, deployments: cfg.Deployments, endpointDomain: domain,
	}, nil
}

// CreateInput is the input to Service.CreateFlow.
type CreateInput struct {
	AgentID  string
	WalletID string
	Region   string
	RecipeID string
	Model    string
}

// CreateResult is a draft flow token contract.
type CreateResult struct {
	ContractID   string
	State        string
	Contract     tokencontract.TokenContract
	ContractHash string
}

// SignInput is the input to Service.Sign.
type SignInput struct {
	ContractID string
	AgentID    string
	WalletID   string
	LesseeSig  string
}

// SignResult is the signed flow token contract and its ledger anchor.
type SignResult struct {
	ContractID   string
	State        string
	Contract     tokencontract.TokenContract
	ContractHash string
	LedgerSeq    int64
}

// GetInput is the input to Service.Get.
type GetInput struct {
	ContractID string
	AgentID    string
	WalletID   string
}

// Detail is a token contract with its reconstructed signatures.
type Detail struct {
	ContractID   string
	Kind         string
	State        string
	Contract     tokencontract.TokenContract
	ContractHash string
	LedgerSeq    int64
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

func newID(prefix string, now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("tokenflow: generate id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}

type agentContext struct {
	ID       string
	WalletID string
	KeyFP    string
	Pubkey   []byte
	Status   string
	UserID   string
	RegionID string
	Currency string
}

func agentContextFromRow(row db.GetLeaseAgentContextForUpdateRow) agentContext {
	return agentContext{
		ID: row.ID, WalletID: row.WalletID, KeyFP: row.KeyFp,
		Pubkey: append([]byte(nil), row.Pubkey...), Status: row.Status,
		UserID: row.UserID, RegionID: row.RegionID, Currency: row.Currency,
	}
}

func (s *Service) regionFor(id string) (region.Region, error) {
	for _, reg := range s.catalog.Regions() {
		if reg.ID == id {
			return reg, nil
		}
	}
	return region.Region{}, fmt.Errorf("%w: %q", region.ErrUnknownRegion, id)
}

// CreateFlow builds a draft flow token contract: it validates the agent,
// wallet, policy, recipe and benchmark, pins the workload and a versioned
// usage price into the signed body, and inserts the contract row with the
// token_contract.created event and audit entry in one transaction. No hold
// is opened and no wallet balance moves (flow contracts pay per token,
// DESIGN.md §4.1/§6.11).
func (s *Service) CreateFlow(ctx context.Context, in CreateInput) (CreateResult, error) {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	in.Region = strings.TrimSpace(in.Region)
	in.RecipeID = strings.TrimSpace(in.RecipeID)
	in.Model = strings.TrimSpace(in.Model)
	if in.AgentID == "" || in.WalletID == "" || in.Region == "" || in.RecipeID == "" {
		return CreateResult{}, fmt.Errorf("%w: agent_id, wallet_id, region and recipe_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return CreateResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Lock order (must match internal/lease): the wallet row is locked
	// before the agent row, so concurrent lease and token flow operations
	// on the same agent/wallet cannot form a lock-wait cycle (deadlock).
	walletRow, err := q.GetWalletByIDForUpdate(ctx, in.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: wallet not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: agent not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	agent := agentContextFromRow(agentRow)
	if agent.WalletID != in.WalletID {
		return CreateResult{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	if agent.Status != "active" {
		return CreateResult{}, ErrAgentNotActive
	}
	// Region isolation (hard rule 10): the wallet, the contract and the
	// region's currency share one region.
	if walletRow.RegionID != in.Region {
		return CreateResult{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: in.Region}
	}

	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: no approved policy for agent", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	if len(policyRow.BodyHash) != 32 {
		return CreateResult{}, fmt.Errorf("%w: policy body hash must be 32 bytes", ErrInvalidInput)
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: stored policy invalid: %v", ErrInvalidInput, err)
	}
	if pol.Currency != walletRow.Currency {
		return CreateResult{}, &money.CurrencyMismatchError{Expected: money.Currency(walletRow.Currency), Got: money.Currency(pol.Currency)}
	}

	workload, err := s.catalog.ValidateFlowWorkload(in.Region, in.RecipeID, in.Model, 0, 0)
	if err != nil {
		return CreateResult{}, err
	}
	usageRef, err := s.catalog.FlowUsagePriceRef(in.Region, workload.Model, now)
	if err != nil {
		return CreateResult{}, err
	}

	reg, err := s.regionFor(in.Region)
	if err != nil {
		return CreateResult{}, err
	}
	loc, err := reg.Location()
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	keyFP := auth.KeyFingerprint(agent.Pubkey)
	if agent.KeyFP != "" && agent.KeyFP != keyFP {
		return CreateResult{}, fmt.Errorf("%w: agent key fingerprint mismatch", ErrInvalidInput)
	}
	approvedAt := timeFrom(policyRow.ApprovedAt)
	if approvedAt.IsZero() {
		return CreateResult{}, fmt.Errorf("%w: policy approved_at is required", ErrInvalidInput)
	}
	approvedBy := "human_token (passkey) " + approvedAt.In(loc).Format(time.RFC3339)

	contractID, err := newID("ct", now)
	if err != nil {
		return CreateResult{}, err
	}
	c, err := tokencontract.Build(tokencontract.BuildInput{
		ContractID: contractID,
		Region:     in.Region,
		Parties: tokencontract.Parties{
			Wallet:     agent.WalletID,
			Agent:      agent.ID,
			AgentKeyFP: keyFP,
			Platform:   contract.Platform,
		},
		Authorization: tokencontract.Authorization{
			PolicyRef:     policyRow.ID,
			PolicyVersion: int(policyRow.Version),
			PolicyHash:    "sha256:" + hex.EncodeToString(policyRow.BodyHash),
			ApprovedBy:    approvedBy,
		},
		Workload: tokencontract.Workload{
			Model:         workload.Model,
			Quant:         workload.Quant,
			Engine:        workload.Engine,
			RecipeID:      workload.RecipeID,
			EngineImage:   workload.EngineImage,
			EngineVersion: workload.EngineVersion,
			CtxIn:         workload.CtxIn,
			CtxOut:        workload.CtxOut,
			BenchmarkID:   workload.BenchmarkID,
		},
		UsagePriceRef: usageRef,
	})
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	contractHash, err := tokencontract.Hash(c)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	contractHashStr := "sha256:" + hex.EncodeToString(contractHash[:])
	bodyBytes, err := tokencontract.CanonicalBody(c)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := q.InsertFlowContract(ctx, db.InsertFlowContractParams{
		ID:       contractID,
		WalletID: agent.WalletID,
		AgentID:  agent.ID,
		RegionID: in.Region,
		Body:     string(bodyBytes),
		BodyHash: contractHash[:],
	}); err != nil {
		return CreateResult{}, err
	}
	eventPayload, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		State        string `json:"state"`
	}{ContractID: contractID, ContractHash: contractHashStr, Kind: tokencontract.KindFlow, State: StateDraft})
	if err != nil {
		return CreateResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(agent.ID),
		Type:      EventCreated,
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return CreateResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(agent.UserID),
		Action:       EventCreated,
		ParamsDigest: contractHash[:],
		Result:       nullableText(StateDraft),
		CreatedAt:    ts(now),
	}); err != nil {
		return CreateResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		ContractID:   contractID,
		State:        StateDraft,
		Contract:     c,
		ContractHash: contractHashStr,
	}, nil
}

// tokenContractRow is the shape of a token contract row as returned by both
// GetTokenContract and GetTokenContractForUpdate (identical columns).
type tokenContractRow struct {
	ID        string
	Kind      string
	WalletID  string
	AgentID   string
	RegionID  string
	Body      []byte
	BodyHash  []byte
	LesseeSig []byte
	LessorSig []byte
	LedgerSeq pgtype.Int8
}

func tokenContractRowFrom(row any) (tokenContractRow, error) {
	switch r := row.(type) {
	case db.GetTokenContractRow:
		return tokenContractRow{
			ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, AgentID: r.AgentID,
			RegionID: r.RegionID, Body: r.Body, BodyHash: r.BodyHash,
			LesseeSig: r.LesseeSig, LessorSig: r.LessorSig, LedgerSeq: r.LedgerSeq,
		}, nil
	case db.GetTokenContractForUpdateRow:
		return tokenContractRow{
			ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, AgentID: r.AgentID,
			RegionID: r.RegionID, Body: r.Body, BodyHash: r.BodyHash,
			LesseeSig: r.LesseeSig, LessorSig: r.LessorSig, LedgerSeq: r.LedgerSeq,
		}, nil
	}
	return tokenContractRow{}, fmt.Errorf("%w: unknown token contract row type %T", ErrInvalidInput, row)
}

// verifyTokenContractBody decodes the stored body, validates it and checks
// the stored body_hash against the recomputed JCS hash (constant time). The
// returned contract carries no signatures; callers reconstruct them from
// the signature columns and the ledger anchor.
func verifyTokenContractBody(row tokenContractRow) (tokencontract.TokenContract, [32]byte, error) {
	var c tokencontract.TokenContract
	if err := json.Unmarshal(row.Body, &c); err != nil {
		return tokencontract.TokenContract{}, [32]byte{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return tokencontract.TokenContract{}, [32]byte{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != row.ID {
		return tokencontract.TokenContract{}, [32]byte{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputedHash, err := tokencontract.Hash(c)
	if err != nil {
		return tokencontract.TokenContract{}, [32]byte{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(row.BodyHash) != 32 || subtle.ConstantTimeCompare(recomputedHash[:], row.BodyHash) != 1 {
		return tokencontract.TokenContract{}, [32]byte{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	return c, recomputedHash, nil
}

// loadOwnedTokenContract loads a token contract row the caller already owns
// and verifies its stored body hash. Cross-agent lookups fail with
// ErrContractNotFound (no existence oracle).
func loadOwnedTokenContract(ctx context.Context, q *db.Queries, contractID, agentID, walletID string, forUpdate bool) (tokenContractRow, tokencontract.TokenContract, [32]byte, error) {
	var raw any
	var err error
	if forUpdate {
		raw, err = q.GetTokenContractForUpdate(ctx, contractID)
	} else {
		raw, err = q.GetTokenContract(ctx, contractID)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, ErrContractNotFound
		}
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, err
	}
	row, err := tokenContractRowFrom(raw)
	if err != nil {
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, err
	}
	if row.AgentID != agentID || row.WalletID != walletID {
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, ErrContractNotFound
	}
	c, recomputedHash, err := verifyTokenContractBody(row)
	if err != nil {
		return tokenContractRow{}, tokencontract.TokenContract{}, [32]byte{}, err
	}
	return row, c, recomputedHash, nil
}

// Sign verifies the agent's lessee signature over the stored contract hash,
// signs as lessor through the platform key, appends token_contract.signed to
// the region ledger and records both signatures and the ledger anchor on the
// contract row — atomically. No hold is opened: flow contracts never reserve
// wallet balance (DESIGN.md §4.2/§6.11).
func (s *Service) Sign(ctx context.Context, in SignInput) (SignResult, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	in.LesseeSig = strings.TrimSpace(in.LesseeSig)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return SignResult{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	if in.LesseeSig == "" {
		return SignResult{}, fmt.Errorf("%w: lessee_sig is required", ErrInvalidInput)
	}
	if s.signer == nil {
		return SignResult{}, fmt.Errorf("%w: platform signer is required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return SignResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	var lockedRaw any
	lockedRaw, err = q.GetTokenContractForUpdate(ctx, in.ContractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrContractNotFound
		}
		return SignResult{}, err
	}
	row, err := tokenContractRowFrom(lockedRaw)
	if err != nil {
		return SignResult{}, err
	}
	if row.AgentID != in.AgentID || row.WalletID != in.WalletID {
		return SignResult{}, ErrContractNotFound
	}
	if len(row.LesseeSig) > 0 || len(row.LessorSig) > 0 || row.LedgerSeq.Valid {
		return SignResult{}, ErrInvalidStateTransition
	}

	// Lock order (must match internal/lease): the wallet row is locked
	// before the agent row (the contract row is locked first), so
	// concurrent lease and token flow operations on the same agent/wallet
	// cannot form a lock-wait cycle (deadlock).
	walletRow, err := q.GetWalletByIDForUpdate(ctx, in.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrContractNotFound
		}
		return SignResult{}, err
	}
	if walletRow.RegionID != row.RegionID {
		return SignResult{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: row.RegionID}
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrContractNotFound
		}
		return SignResult{}, err
	}
	agent := agentContextFromRow(agentRow)
	if agent.WalletID != in.WalletID {
		return SignResult{}, ErrContractNotFound
	}
	if agent.Status != "active" {
		return SignResult{}, ErrAgentNotActive
	}

	c, recomputedHash, err := verifyTokenContractBody(row)
	if err != nil {
		return SignResult{}, err
	}
	contractHashStr := "sha256:" + hex.EncodeToString(recomputedHash[:])

	c.Signatures = &tokencontract.Signatures{
		LesseeAgent: contract.Signature{
			Alg: "ed25519",
			Sig: in.LesseeSig,
			Ts:  now.Format(time.RFC3339),
		},
	}
	if err := tokencontract.VerifyLessee(c, ed25519.PublicKey(agent.Pubkey)); err != nil {
		return SignResult{}, ErrInvalidSignature
	}
	if err := tokencontract.SignAsLessor(ctx, &c, s.signer, now); err != nil {
		return SignResult{}, fmt.Errorf("tokenflow: platform sign: %w", err)
	}
	ledgerBody, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		Region       string `json:"region"`
	}{ContractID: row.ID, ContractHash: contractHashStr, Kind: row.Kind, Region: row.RegionID})
	if err != nil {
		return SignResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  row.RegionID,
		Kind:      EventSigned,
		RefID:     row.ID,
		Body:      ledgerBody,
		CreatedAt: now,
	})
	if err != nil {
		return SignResult{}, err
	}
	if err := tokencontract.AttachLedger(&c, entry.Hash, entry.Seq); err != nil {
		return SignResult{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	lesseeRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.LesseeAgent.Sig)
	if err != nil {
		return SignResult{}, ErrInvalidSignature
	}
	lessorRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.Lessor.Sig)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: platform signature encoding", ErrContractInvalid)
	}
	rows, err := q.UpdateTokenContractSigned(ctx, db.UpdateTokenContractSignedParams{
		ID:        row.ID,
		LesseeSig: lesseeRaw,
		LessorSig: lessorRaw,
		LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true},
	})
	if err != nil {
		return SignResult{}, err
	}
	if rows != 1 {
		return SignResult{}, ErrInvalidStateTransition
	}
	eventPayload, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		Region       string `json:"region"`
		LedgerSeq    int64  `json:"ledger_seq"`
	}{ContractID: row.ID, ContractHash: contractHashStr, Kind: row.Kind, Region: row.RegionID, LedgerSeq: entry.Seq})
	if err != nil {
		return SignResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(agent.ID),
		Type:      EventSigned,
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(agent.UserID),
		Action:       EventSigned,
		ParamsDigest: recomputedHash[:],
		Result:       nullableText(StateSigned),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SignResult{}, err
	}
	return SignResult{
		ContractID:   row.ID,
		State:        StateSigned,
		Contract:     c,
		ContractHash: contractHashStr,
		LedgerSeq:    entry.Seq,
	}, nil
}

// Get returns one token contract scoped to the calling agent and wallet,
// with the stored body hash re-verified and the signatures reconstructed from
// the signature columns plus the ledger anchor. Cross-agent reads return
// ErrContractNotFound (no existence oracle).
func (s *Service) Get(ctx context.Context, in GetInput) (Detail, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return Detail{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Detail{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	row, c, recomputedHash, err := loadOwnedTokenContract(ctx, q, in.ContractID, in.AgentID, in.WalletID, false)
	if err != nil {
		return Detail{}, err
	}
	contractHashStr := "sha256:" + hex.EncodeToString(recomputedHash[:])
	state := StateDraft
	ledgerSeq := int64(0)
	if row.LedgerSeq.Valid || len(row.LesseeSig) > 0 || len(row.LessorSig) > 0 {
		if !row.LedgerSeq.Valid || len(row.LesseeSig) == 0 || len(row.LessorSig) == 0 {
			return Detail{}, fmt.Errorf("%w: incomplete signatures", ErrContractInvalid)
		}
		entry, err := q.GetLedgerEntryBySeq(ctx, db.GetLedgerEntryBySeqParams{
			RegionID: row.RegionID, Seq: row.LedgerSeq.Int64,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return Detail{}, fmt.Errorf("%w: ledger entry missing", ErrContractInvalid)
			}
			return Detail{}, err
		}
		// The anchor must resolve to this contract's own signed event
		// (B1-10 closes the B1-04 deferred low): a ledger_seq pointing at a
		// different ref_id or kind is data corruption; fail closed. The
		// happy path is pinned by TestInt_TokenFlowCreateSignGetLifecycle.
		if entry.RefID != row.ID || entry.Kind != EventSigned {
			return Detail{}, fmt.Errorf("%w: ledger anchor ref_id/kind mismatch", ErrContractInvalid)
		}
		tsStr := entry.CreatedAt.Time.UTC().Format(time.RFC3339)
		c.Signatures = &tokencontract.Signatures{
			LesseeAgent: contract.Signature{
				Alg: "ed25519",
				Sig: base64.RawURLEncoding.EncodeToString(row.LesseeSig),
				Ts:  tsStr,
			},
			Lessor: contract.Signature{
				Alg: "ed25519",
				Sig: base64.RawURLEncoding.EncodeToString(row.LessorSig),
				Ts:  tsStr,
			},
			Ledger: &contract.LedgerSignature{
				Hash: "sha256:" + hex.EncodeToString(entry.Hash[:]),
				Seq:  entry.Seq,
			},
		}
		state = StateSigned
		ledgerSeq = entry.Seq
	}
	return Detail{
		ContractID:   row.ID,
		Kind:         row.Kind,
		State:        state,
		Contract:     c,
		ContractHash: contractHashStr,
		LedgerSeq:    ledgerSeq,
	}, nil
}
