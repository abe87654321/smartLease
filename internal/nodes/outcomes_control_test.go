package nodes_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

func TestControlRequestOutcomesTakesNodeFromCertAndRejectsUnknownFields(t *testing.T) {
	ca := newTestCA(t)
	cert := ca.issue(t, "outcomes-node", true)
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp == nodes.CertFingerprint(cert) {
				return nodes.Node{ID: "nd_out", CertFp: fp, Status: nodes.NodeStatusActive}, nil
			}
			return nodes.Node{}, nodes.ErrNodeNotFound
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	body := []byte(`{"batch_id":"ro_1","deployment_id":"pd_1","window_start":"2026-12-21T10:00:00Z","window_end":"2026-12-21T10:01:00Z","ok_count":3,"http_5xx_count":1,"timeout_count":0,"broken_count":2,"too_busy_count":4}`)
	req := verifiedTLSRequest(http.MethodPost, "/node/v1/request-outcomes", body, cert, true)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s, want 200", rec.Code, rec.Body.String())
	}
	if backend.lastNodeID != "nd_out" {
		t.Fatalf("backend node = %q, want nd_out from the verified cert", backend.lastNodeID)
	}
	if backend.outcomeCalls != 1 {
		t.Fatalf("outcome calls = %d, want 1", backend.outcomeCalls)
	}
	got := backend.lastOutcome
	if got.BatchID != "ro_1" || got.DeploymentID != "pd_1" ||
		got.OKCount != 3 || got.HTTP5xxCount != 1 || got.BrokenCount != 2 || got.TooBusyCount != 4 ||
		!got.WindowStart.Equal(start) || !got.WindowEnd.Equal(start.Add(time.Minute)) {
		t.Fatalf("outcome input = %+v", got)
	}

	// The control plane rejects unknown JSON fields (deployment order: control
	// plane first, node agents after).
	bad := verifiedTLSRequest(http.MethodPost, "/node/v1/request-outcomes",
		[]byte(`{"batch_id":"ro_1","deployment_id":"pd_1","unknown_field":true}`), cert, true)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bad)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown-field status = %d body = %s, want 400", rec.Code, rec.Body.String())
	}
	if backend.outcomeCalls != 1 {
		t.Fatalf("unknown field reached backend: calls = %d", backend.outcomeCalls)
	}

	// A request without a verified client certificate is rejected before the
	// backend sees it.
	unauth := verifiedTLSRequest(http.MethodPost, "/node/v1/request-outcomes", body, cert, false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, unauth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unverified cert status = %d, want 401", rec.Code)
	}
	if backend.outcomeCalls != 1 {
		t.Fatalf("unauthenticated request reached backend: calls = %d", backend.outcomeCalls)
	}

	// An unknown but CA-signed certificate (authenticate returns the same
	// no-oracle error as an unverified one) gets 401 and never reaches the
	// backend.
	unknown := ca.issue(t, "unknown-outcomes-node", true)
	unknownReq := verifiedTLSRequest(http.MethodPost, "/node/v1/request-outcomes", body, unknown, true)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, unknownReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown cert status = %d body = %s, want 401", rec.Code, rec.Body.String())
	}
	if backend.outcomeCalls != 1 {
		t.Fatalf("unknown cert reached backend: calls = %d", backend.outcomeCalls)
	}

	// An unknown deployment (ErrPoolNotFound) is mapped to the 404 no-oracle
	// assignment-not-found response.
	backend.requestOutcome = func(string, nodes.RequestOutcomeInput) (nodes.RequestOutcomeResult, error) {
		return nodes.RequestOutcomeResult{}, nodes.ErrPoolNotFound
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/request-outcomes", body, cert, true))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown deployment status = %d body = %s, want 404", rec.Code, rec.Body.String())
	}
}
