package apierr

import "net/http"

// Code is a machine-readable API error code. Every value here is also listed
// in the ApiError.code enum in api/openapi.yaml (IMPLEMENTATION.md §8).
type Code string

const (
	CodeUnauthenticated          Code = "UNAUTHENTICATED"
	CodeInvalidSignature         Code = "INVALID_SIGNATURE"
	CodeReplayedRequest          Code = "REPLAYED_REQUEST"
	CodeClockSkew                Code = "CLOCK_SKEW"
	CodeTokenExpired             Code = "TOKEN_EXPIRED"
	CodeAgentFrozen              Code = "AGENT_FROZEN"
	CodeAgentRevoked             Code = "AGENT_REVOKED"
	CodeForbiddenScope           Code = "FORBIDDEN_SCOPE"
	CodeHumanApprovalRequired    Code = "HUMAN_APPROVAL_REQUIRED"
	CodeConfirmationExpired      Code = "CONFIRMATION_EXPIRED"
	CodeConfirmationMismatch     Code = "CONFIRMATION_MISMATCH"
	CodeIdempotencyKeyRequired   Code = "IDEMPOTENCY_KEY_REQUIRED"
	CodeIdempotencyKeyReused     Code = "IDEMPOTENCY_KEY_REUSED"
	CodeInsufficientBalance      Code = "INSUFFICIENT_BALANCE"
	CodeOverPerLeaseCap          Code = "OVER_PER_LEASE_CAP"
	CodeOverMonthlyCap           Code = "OVER_MONTHLY_CAP"
	CodeMaxConcurrentLeases      Code = "MAX_CONCURRENT_LEASES"
	CodeCapReached               Code = "CAP_REACHED"
	CodeLeaseSuspended           Code = "LEASE_SUSPENDED"
	CodeRegionMismatch           Code = "REGION_MISMATCH"
	CodeRegionDisabled           Code = "REGION_DISABLED"
	CodeWorkloadDoesNotFit       Code = "WORKLOAD_DOES_NOT_FIT"
	CodeNoCapacity               Code = "NO_CAPACITY"
	CodeInvalidStateTransition   Code = "INVALID_STATE_TRANSITION"
	CodeContractSignatureInvalid Code = "CONTRACT_SIGNATURE_INVALID"
	CodeDraftExpired             Code = "DRAFT_EXPIRED"
	CodeWebhookURLRejected       Code = "WEBHOOK_URL_REJECTED"
	CodeRateLimited              Code = "RATE_LIMITED"
	// CodeNodeDraining: the node gateway refuses new requests for the
	// duration of a declared self-use drain (§6.15) — the node is being
	// returned to its owner, in-flight requests finish, none is metered.
	CodeNodeDraining Code = "NODE_DRAINING"
	CodeInternal     Code = "INTERNAL"
)

// codeOrder is the canonical order from IMPLEMENTATION.md §8 and the OpenAPI
// ApiError.code enum.
var codeOrder = []Code{
	CodeUnauthenticated,
	CodeInvalidSignature,
	CodeReplayedRequest,
	CodeClockSkew,
	CodeTokenExpired,
	CodeAgentFrozen,
	CodeAgentRevoked,
	CodeForbiddenScope,
	CodeHumanApprovalRequired,
	CodeConfirmationExpired,
	CodeConfirmationMismatch,
	CodeIdempotencyKeyRequired,
	CodeIdempotencyKeyReused,
	CodeInsufficientBalance,
	CodeOverPerLeaseCap,
	CodeOverMonthlyCap,
	CodeMaxConcurrentLeases,
	CodeCapReached,
	CodeLeaseSuspended,
	CodeRegionMismatch,
	CodeRegionDisabled,
	CodeWorkloadDoesNotFit,
	CodeNoCapacity,
	CodeInvalidStateTransition,
	CodeContractSignatureInvalid,
	CodeDraftExpired,
	CodeWebhookURLRejected,
	CodeRateLimited,
	CodeNodeDraining,
	CodeInternal,
}

// codeHTTP maps each code to its default HTTP status.
var codeHTTP = map[Code]int{
	CodeUnauthenticated:          http.StatusUnauthorized,
	CodeInvalidSignature:         http.StatusUnauthorized,
	CodeReplayedRequest:          http.StatusUnauthorized,
	CodeClockSkew:                http.StatusUnauthorized,
	CodeTokenExpired:             http.StatusUnauthorized,
	CodeAgentFrozen:              http.StatusForbidden,
	CodeAgentRevoked:             http.StatusUnauthorized,
	CodeForbiddenScope:           http.StatusForbidden,
	CodeHumanApprovalRequired:    http.StatusForbidden,
	CodeConfirmationExpired:      http.StatusGone,
	CodeConfirmationMismatch:     http.StatusConflict,
	CodeIdempotencyKeyRequired:   http.StatusBadRequest,
	CodeIdempotencyKeyReused:     http.StatusConflict,
	CodeInsufficientBalance:      http.StatusPaymentRequired,
	CodeOverPerLeaseCap:          http.StatusForbidden,
	CodeOverMonthlyCap:           http.StatusForbidden,
	CodeMaxConcurrentLeases:      http.StatusConflict,
	CodeCapReached:               http.StatusTooManyRequests,
	CodeLeaseSuspended:           http.StatusServiceUnavailable,
	CodeRegionMismatch:           http.StatusUnprocessableEntity,
	CodeRegionDisabled:           http.StatusUnprocessableEntity,
	CodeWorkloadDoesNotFit:       http.StatusUnprocessableEntity,
	CodeNoCapacity:               http.StatusServiceUnavailable,
	CodeInvalidStateTransition:   http.StatusConflict,
	CodeContractSignatureInvalid: http.StatusUnprocessableEntity,
	CodeDraftExpired:             http.StatusGone,
	CodeWebhookURLRejected:       http.StatusBadRequest,
	CodeRateLimited:              http.StatusTooManyRequests,
	CodeNodeDraining:             http.StatusServiceUnavailable,
	CodeInternal:                 http.StatusInternalServerError,
}

// AllCodes returns every known error code in canonical order.
func AllCodes() []Code {
	return append([]Code(nil), codeOrder...)
}

// Known reports whether code is part of the published error-code list.
func Known(code Code) bool {
	_, ok := codeHTTP[code]
	return ok
}

// DefaultHTTP returns the HTTP status associated with code, or 0 if unknown.
func DefaultHTTP(code Code) int {
	return codeHTTP[code]
}
