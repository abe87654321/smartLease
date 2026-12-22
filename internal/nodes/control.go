package nodes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/region"
)

const maxControlBodyBytes = 8 << 10

// ControlBackend is the control-channel contract implemented by Service.
type ControlBackend interface {
	Authenticate(ctx context.Context, certFp string) (Node, error)
	Heartbeat(ctx context.Context, nodeID string, wait time.Duration) (NodeState, error)
	DesiredState(ctx context.Context, nodeID string) (NodeState, error)
	ReportHealthcheck(ctx context.Context, nodeID, leaseID string, passed bool) (HealthcheckResult, error)
	ReportDeployStage(ctx context.Context, nodeID, leaseID, stage string) (DeployStageResult, error)
	ReportPoolHealthcheck(ctx context.Context, nodeID, deploymentID string, passed bool) (PoolHealthcheckResult, error)
	ReportUsageBatch(ctx context.Context, nodeID string, batch UsageBatchInput) (UsageBatchResult, error)
	ReportRequestOutcomes(ctx context.Context, nodeID string, batch RequestOutcomeInput) (RequestOutcomeResult, error)
	ReportDrainComplete(ctx context.Context, nodeID string) (DrainCompleteResult, error)
	IssueClaimCode(ctx context.Context, nodeID string) (ClaimCodeResult, error)
	IssueTunnelCredential(ctx context.Context, nodeID string) (TunnelCredentialResult, error)
}

type nodeContextKey struct{}

// NodeFromContext returns the node authenticated from the mTLS client
// certificate.
func NodeFromContext(ctx context.Context) (Node, bool) {
	n, ok := ctx.Value(nodeContextKey{}).(Node)
	return n, ok
}

// NewControlHandler builds the mTLS-authenticated /node/v1/* control channel
// handler. The node identity always comes from the verified client certificate,
// never from request bodies.
func NewControlHandler(backend ControlBackend) (http.Handler, error) {
	if backend == nil {
		return nil, errors.New("nodes: control backend is required")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /node/v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		var req struct {
			WaitSeconds int `json:"wait_seconds"`
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := decodeControlJSON(raw, &req); err != nil {
				writeControlError(w, badControlRequest("invalid JSON request body"))
				return
			}
		}
		if req.WaitSeconds < 0 || time.Duration(req.WaitSeconds)*time.Second > MaxHeartbeatWait {
			writeControlError(w, badControlRequest("wait_seconds must be between 0 and 25"))
			return
		}
		state, err := backend.Heartbeat(r.Context(), node.ID, time.Duration(req.WaitSeconds)*time.Second)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, state)
	})
	mux.HandleFunc("GET /node/v1/desired-state", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		state, err := backend.DesiredState(r.Context(), node.ID)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, state)
	})
	mux.HandleFunc("POST /node/v1/usage-batches", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		var req UsageBatchInput
		if err := decodeControlJSON(raw, &req); err != nil {
			writeControlError(w, badControlRequest("invalid JSON request body"))
			return
		}
		res, err := backend.ReportUsageBatch(r.Context(), node.ID, req)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /node/v1/request-outcomes", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		var req RequestOutcomeInput
		if err := decodeControlJSON(raw, &req); err != nil {
			writeControlError(w, badControlRequest("invalid JSON request body"))
			return
		}
		res, err := backend.ReportRequestOutcomes(r.Context(), node.ID, req)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /node/v1/deploy-stage", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		var req struct {
			LeaseID string `json:"lease_id"`
			Stage   string `json:"stage"`
		}
		if err := decodeControlJSON(raw, &req); err != nil {
			writeControlError(w, badControlRequest("invalid JSON request body"))
			return
		}
		req.LeaseID = strings.TrimSpace(req.LeaseID)
		req.Stage = strings.TrimSpace(req.Stage)
		if req.LeaseID == "" || !ValidDeployStage(req.Stage) {
			writeControlError(w, badControlRequest("lease_id and a valid stage are required"))
			return
		}
		res, err := backend.ReportDeployStage(r.Context(), node.ID, req.LeaseID, req.Stage)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /node/v1/healthcheck", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		var req struct {
			LeaseID string `json:"lease_id"`
			Passed  bool   `json:"passed"`
		}
		if err := decodeControlJSON(raw, &req); err != nil {
			writeControlError(w, badControlRequest("invalid JSON request body"))
			return
		}
		req.LeaseID = strings.TrimSpace(req.LeaseID)
		if req.LeaseID == "" {
			writeControlError(w, badControlRequest("lease_id is required"))
			return
		}
		res, err := backend.ReportHealthcheck(r.Context(), node.ID, req.LeaseID, req.Passed)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /node/v1/pool-healthcheck", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		var req struct {
			DeploymentID string `json:"deployment_id"`
			Passed       bool   `json:"passed"`
		}
		if err := decodeControlJSON(raw, &req); err != nil {
			writeControlError(w, badControlRequest("invalid JSON request body"))
			return
		}
		req.DeploymentID = strings.TrimSpace(req.DeploymentID)
		if req.DeploymentID == "" {
			writeControlError(w, badControlRequest("deployment_id is required"))
			return
		}
		res, err := backend.ReportPoolHealthcheck(r.Context(), node.ID, req.DeploymentID, req.Passed)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /node/v1/drain-complete", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		// Strict JSON (B3-04, §6.15): the body carries NO fields — the node
		// identity is the verified mTLS client certificate and the window is
		// resolved server-side from the node's active drain. Any body is
		// rejected, so a node can never steer the report to another window
		// or node.
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := decodeControlJSON(raw, &struct{}{}); err != nil {
				writeControlError(w, badControlRequest("drain-complete takes no body fields"))
				return
			}
		}
		res, err := backend.ReportDrainComplete(r.Context(), node.ID)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /node/v1/claim-code", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		// Like drain-complete: the body carries no fields, so a node can never
		// ask for a code for another node.
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := decodeControlJSON(raw, &struct{}{}); err != nil {
				writeControlError(w, badControlRequest("claim-code takes no body fields"))
				return
			}
		}
		res, err := backend.IssueClaimCode(r.Context(), node.ID)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusCreated, res)
	})
	mux.HandleFunc("POST /node/v1/tunnel-credential", func(w http.ResponseWriter, r *http.Request) {
		node, ok := NodeFromContext(r.Context())
		if !ok {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate required"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeControlError(w, badControlRequest("invalid request body"))
			return
		}
		// No body fields: the node identity comes from the verified client
		// certificate, so a node can never request another node's credential.
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := decodeControlJSON(raw, &struct{}{}); err != nil {
				writeControlError(w, badControlRequest("tunnel-credential takes no body fields"))
				return
			}
		}
		res, err := backend.IssueTunnelCredential(r.Context(), node.ID)
		if err != nil {
			writeControlError(w, mapControlError(err))
			return
		}
		res.SpecVersion = SpecVersion
		w.Header().Set("Cache-Control", "no-store")
		writeControlJSON(w, http.StatusCreated, res)
	})
	return requireNodeCert(backend, mux), nil
}

func requireNodeCert(backend ControlBackend, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "verified node client certificate required"))
			return
		}
		peer := r.TLS.PeerCertificates[0]
		chain := r.TLS.VerifiedChains[0]
		if len(chain) == 0 || !chain[0].Equal(peer) {
			writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "verified node client certificate required"))
			return
		}
		fp := CertFingerprint(peer)
		node, err := backend.Authenticate(r.Context(), fp)
		if err != nil {
			if errors.Is(err, ErrNodeNotFound) || errors.Is(err, ErrNodeDisabled) {
				writeControlError(w, apierr.New(apierr.CodeUnauthenticated, "node certificate not recognized"))
				return
			}
			writeControlError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
			return
		}
		ctx := context.WithValue(r.Context(), nodeContextKey{}, node)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func decodeControlJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func badControlRequest(detail string) apierr.Error {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = http.StatusBadRequest
	return e
}

func mapControlError(err error) apierr.Error {
	switch {
	case errors.Is(err, ErrNodeNotFound), errors.Is(err, ErrNodeDisabled):
		return apierr.New(apierr.CodeUnauthenticated, "node certificate not recognized")
	case errors.Is(err, ErrAssignmentNotFound), errors.Is(err, ErrNodeNotAssigned),
		errors.Is(err, ErrPoolNotFound), errors.Is(err, ErrPoolNotAssigned):
		e := apierr.New(apierr.CodeInternal, "node assignment not found")
		e.HTTP = http.StatusNotFound
		return e
	case errors.Is(err, ErrInvalidStateTransition):
		return apierr.New(apierr.CodeInvalidStateTransition, "lease is not in the required state")
	case errors.Is(err, ErrNodeOwned):
		return apierr.New(apierr.CodeInvalidStateTransition, "node already has an owner")
	case errors.Is(err, region.ErrRegionMismatch):
		return apierr.New(apierr.CodeRegionMismatch, "node and lease regions do not match")
	case errors.Is(err, ErrInvalidNode), errors.Is(err, ErrNodeConflict):
		return badControlRequest("invalid node request")
	default:
		return apierr.New(apierr.CodeInternal, apierr.InternalDetail)
	}
}

func writeControlError(w http.ResponseWriter, e apierr.Error) {
	apierr.Write(w, e)
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
