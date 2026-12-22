package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/tokenflow"
)

func TestRoutePreferenceGetAndPutHandlers(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	clock := env.now

	// GET default when no row exists (fake returns the service default).
	env.svc.prefGetResult = tokenflow.PreferenceView{
		ContractID: "ct_route", Mode: "default", Fallback: "next_best",
		RequestType: "chat", Version: 0,
	}
	status, body := env.do(t, http.MethodGet, "/v1/token-contracts/ct_route/route-preference", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET preference status=%d body=%s", status, body)
	}
	var got api.RoutePreferenceResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != "default" || got.Version != 0 || got.ContractId != "ct_route" || got.OwnerLocked || got.OfferId != nil {
		t.Fatalf("default preference = %+v", got)
	}
	if len(env.svc.prefGetInputs) != 1 || env.svc.prefGetInputs[0].ContractID != "ct_route" ||
		env.svc.prefGetInputs[0].AgentID != "ag_tokenflow" || env.svc.prefGetInputs[0].WalletID != "w_tokenflow" {
		t.Fatalf("GET input = %+v", env.svc.prefGetInputs)
	}

	// PUT gates: missing Idempotency-Key before any service call; unknown lock
	// fields rejected with 400 before any service call.
	raw := []byte(`{"mode":"pinned","offer_id":"of_x","fallback":"stop","request_type":"chat","note":"why","expected_version":0}`)
	status, body = env.do(t, http.MethodPut, "/v1/token-contracts/ct_route/route-preference", raw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("PUT without key status=%d body=%s", status, body)
	}
	if len(env.svc.prefSetInputs) != 0 {
		t.Fatalf("service called without Idempotency-Key: %+v", env.svc.prefSetInputs)
	}
	for _, field := range []string{`"owner_locked":true`, `"locked":true`} {
		withLock := []byte(`{"mode":"auto","expected_version":0,` + field + `}`)
		status, body = env.do(t, http.MethodPut, "/v1/token-contracts/ct_route/route-preference", withLock,
			map[string]string{"Idempotency-Key": "ag_tokenflow:lock-" + field})
		if status != http.StatusBadRequest {
			t.Fatalf("PUT with lock field %s status=%d body=%s, want 400", field, status, body)
		}
	}
	if len(env.svc.prefSetInputs) != 0 {
		t.Fatalf("service called with lock field: %+v", env.svc.prefSetInputs)
	}

	// PUT success maps every input field and returns the saved view.
	env.svc.prefSetResult = tokenflow.PreferenceView{
		ContractID: "ct_route", Mode: "pinned", OfferID: "of_x", Fallback: "stop",
		RequestType: "chat", OwnerLocked: false, Version: 1, SetByKind: "agent",
		SetByID: "ag_tokenflow", UpdatedAt: clock,
	}
	headers := map[string]string{"Idempotency-Key": "ag_tokenflow:put-1"}
	status, body = env.do(t, http.MethodPut, "/v1/token-contracts/ct_route/route-preference", raw, headers)
	if status != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", status, body)
	}
	if len(env.svc.prefSetInputs) != 1 {
		t.Fatalf("set calls = %d", len(env.svc.prefSetInputs))
	}
	in := env.svc.prefSetInputs[0]
	if in.ContractID != "ct_route" || in.AgentID != "ag_tokenflow" || in.WalletID != "w_tokenflow" ||
		in.Mode != "pinned" || in.OfferID != "of_x" || in.Fallback != "stop" ||
		in.RequestType != "chat" || in.Note != "why" || in.ExpectedVersion != 0 {
		t.Fatalf("set input = %+v", in)
	}
	var pref api.RoutePreferenceResponse
	if err := json.Unmarshal(body, &pref); err != nil {
		t.Fatal(err)
	}
	if pref.Mode != "pinned" || pref.OfferId == nil || *pref.OfferId != "of_x" ||
		pref.Fallback != "stop" || pref.Version != 1 || pref.SetByKind == nil || *pref.SetByKind != "agent" || pref.UpdatedAt == nil {
		t.Fatalf("PUT response = %+v", pref)
	}
	// Same Idempotency-Key + same body replays without a second service call.
	status, replay := env.do(t, http.MethodPut, "/v1/token-contracts/ct_route/route-preference", raw, headers)
	if status != http.StatusOK || !bytes.Equal(replay, body) {
		t.Fatalf("replay status=%d body=%s want byte-identical %s", status, replay, body)
	}
	if len(env.svc.prefSetInputs) != 1 {
		t.Fatalf("replay re-executed service: calls=%d", len(env.svc.prefSetInputs))
	}

	// Error mapping: locked 403 HUMAN_APPROVAL_REQUIRED, version conflict 409
	// INVALID_STATE_TRANSITION, offer for another variant 400 with new-contract
	// message, cross-wallet/unknown 404.
	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
		wantBody string
	}{
		{"locked", tokenflow.ErrPreferenceLocked, http.StatusForbidden, apierr.CodeHumanApprovalRequired, "locked"},
		{"version", tokenflow.ErrPreferenceVersionConflict, http.StatusConflict, apierr.CodeInvalidStateTransition, "version"},
		{"offer", tokenflow.ErrOfferNotForContract, http.StatusBadRequest, apierr.CodeInternal, "new contract"},
		{"notfound", tokenflow.ErrContractNotFound, http.StatusNotFound, apierr.CodeInternal, "not found"},
		{"invalid", tokenflow.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal, "invalid route preference"},
		{"internal", tokenflow.ErrContractInvalid, http.StatusInternalServerError, apierr.CodeInternal, ""},
		{"generic", errors.New("refusal trail write failed"), http.StatusInternalServerError, apierr.CodeInternal, ""},
	}
	for _, tc := range cases {
		env.svc.prefSetErr = tc.err
		status, body = env.do(t, http.MethodPut, "/v1/token-contracts/ct_route/route-preference", raw,
			map[string]string{"Idempotency-Key": "ag_tokenflow:put-" + tc.name})
		if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
			t.Fatalf("%s: status=%d code=%s body=%s, want %d/%s", tc.name, status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
		}
		if tc.wantBody != "" && !strings.Contains(string(body), tc.wantBody) {
			t.Fatalf("%s body=%s, want %q", tc.name, body, tc.wantBody)
		}
	}
	env.svc.prefSetErr = nil
}

func TestRoutePreferenceScopeAndTrailMapping(t *testing.T) {
	env := newTokenFlowTestEnv(t, "read")
	status, body := env.do(t, http.MethodGet, "/v1/token-contracts/ct_route/route-preference", nil, nil)
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("GET without lease scope status=%d body=%s", status, body)
	}
	status, body = env.do(t, http.MethodPut, "/v1/token-contracts/ct_route/route-preference",
		[]byte(`{"mode":"auto","expected_version":0}`), map[string]string{"Idempotency-Key": "ag_tokenflow:noscope"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("PUT without lease scope status=%d body=%s", status, body)
	}
	// GET route-changes also requires the lease scope.
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_route/route-changes", nil, nil)
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("list without lease scope status=%d body=%s", status, body)
	}

	env = newTokenFlowTestEnv(t)
	env.svc.changesResult = tokenflow.RouteChangesResult{
		HasMore:    true,
		NextBefore: 7,
		Changes: []tokenflow.RouteChangeView{{
			ID: 8, At: time.Date(2026, 12, 22, 6, 5, 12, 0, time.UTC),
			Kind:   "provider_changed",
			Actor:  tokenflow.RouteActorView{Kind: "system"},
			From:   &tokenflow.RouteOfferRefView{OfferID: "of_a", Provider: &tokenflow.RouteProviderView{Text: "Lessor A", Untrusted: true}},
			To:     &tokenflow.RouteOfferRefView{OfferID: "of_b", Provider: &tokenflow.RouteProviderView{Text: "Lessor B", Untrusted: true}},
			Before: &routelog.Preference{Mode: "pinned", OfferID: "of_a", Fallback: "next_best", RequestType: "chat", OwnerLocked: false},
			After:  &routelog.Preference{Mode: "pinned", OfferID: "of_b", Fallback: "stop", RequestType: "coding", OwnerLocked: false},
			Reason: tokenflow.RouteReasonView{
				Code: "previous_down", Text: "Changed from Lessor A to Lessor B because Lessor A was down since 06:04 UTC.",
				Params: map[string]string{"from": "Lessor A", "to": "Lessor B", "since": "06:04 UTC"}, Untrusted: true,
			},
			Note: "my own words", SessionID: "ts_1", SnapshotID: 88120,
		}},
	}
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_route/route-changes?before=99&limit=10", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("list status=%d body=%s", status, body)
	}
	if len(env.svc.changesInputs) != 1 || env.svc.changesInputs[0].ContractID != "ct_route" ||
		env.svc.changesInputs[0].Before != 99 || env.svc.changesInputs[0].Limit != 10 ||
		env.svc.changesInputs[0].AgentID != "ag_tokenflow" || env.svc.changesInputs[0].WalletID != "w_tokenflow" {
		t.Fatalf("list input = %+v", env.svc.changesInputs)
	}
	var got api.RouteChangesResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.ContractId != "ct_route" || !got.HasMore || got.NextBefore != 7 || len(got.Changes) != 1 {
		t.Fatalf("list response = %+v", got)
	}
	ch := got.Changes[0]
	if ch.Id != "rc_8" || ch.Kind != "provider_changed" || ch.Actor.Kind != "system" ||
		ch.From == nil || ch.From.Provider == nil || !ch.From.Provider.Untrusted || ch.From.Provider.Text != "Lessor A" ||
		ch.To == nil || ch.To.OfferId != "of_b" || !ch.To.Provider.Untrusted ||
		ch.Before == nil || ch.Before.Mode != "pinned" || ch.After == nil || ch.After.RequestType != "coding" ||
		!ch.Reason.Untrusted || ch.Reason.Params["since"] != "06:04 UTC" ||
		ch.Note == nil || !ch.Note.Untrusted || ch.Note.Text != "my own words" ||
		ch.SessionId == nil || *ch.SessionId != "ts_1" || ch.BoardSnapshotId == nil || *ch.BoardSnapshotId != 88120 {
		t.Fatalf("trail entry = %+v", ch)
	}
	// A nil note must be emitted as JSON null (not omitted) and reason params
	// must be an empty object, never null.
	env.svc.changesResult = tokenflow.RouteChangesResult{Changes: []tokenflow.RouteChangeView{{
		ID: 9, At: time.Now().UTC(), Kind: "preference_changed",
		Actor:  tokenflow.RouteActorView{Kind: "agent", ID: "ag_tokenflow"},
		Reason: tokenflow.RouteReasonView{Code: "auto_by_request", Text: "Choice changed.", Untrusted: false},
	}}}
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_route/route-changes", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("list2 status=%d body=%s", status, body)
	}
	if !bytes.Contains(body, []byte(`"note":null`)) || !bytes.Contains(body, []byte(`"params":{}`)) ||
		bytes.Contains(body, []byte(`"params":null`)) {
		t.Fatalf("trail JSON framing = %s, want note:null and params:{}", body)
	}

	// Cross-wallet/unknown is the same 404.
	env.svc.changesErr = tokenflow.ErrContractNotFound
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_other/route-changes", nil, nil)
	if status != http.StatusNotFound || decodeAPIErrorCode(t, body) != apierr.CodeInternal || !strings.Contains(string(body), "not found") {
		t.Fatalf("unknown contract status=%d body=%s, want generic 404", status, body)
	}
}

func TestRoutePreferenceUnsignedRejected(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/token-contracts/ct_route/route-preference", nil)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned GET status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
}
