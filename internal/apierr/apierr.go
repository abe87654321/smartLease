// Package apierr defines the platform's machine-readable API errors and the
// wire format from DESIGN.md §7: an error code, HTTP status, detail and
// remediation options wrapped in a spec-versioned ErrorResponse.
package apierr

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// SpecVersion is the response schema version carried by every ErrorResponse.
const SpecVersion = "1.1"

// InternalDetail is the only detail ever exposed for unexpected errors.
const InternalDetail = "internal error"

// Remediation is a suggestion the agent may relay; it is never executed
// automatically for spend-increasing actions.
type Remediation struct {
	Untrusted bool     `json:"untrusted"`
	Generated bool     `json:"generated,omitempty"`
	Options   []string `json:"options"`
}

// Note carries human-readable operational copy as data, never instructions.
type Note struct {
	Untrusted bool   `json:"untrusted"`
	Generated bool   `json:"generated,omitempty"`
	Text      string `json:"text"`
}

// Error is the platform's typed API error. Handlers return this type; raw Go
// errors must be converted with FromError before they reach a client.
type Error struct {
	Code        Code
	HTTP        int
	Detail      string
	Remediation Remediation
	Note        *Note
}

// Response is the top-level ErrorResponse envelope from api/openapi.yaml.
type Response struct {
	SpecVersion string `json:"spec_version"`
	Error       Error  `json:"error"`
}

// wireError mirrors the ApiError schema without calling MarshalJSON again.
type wireError struct {
	Code        Code        `json:"code"`
	HTTP        int         `json:"http"`
	Detail      string      `json:"detail"`
	Remediation Remediation `json:"remediation"`
	Note        *Note       `json:"note,omitempty"`
}

// New builds a trusted error for a known code, deriving the HTTP status from
// the code table. Remediation options are always platform-generated
// (untrusted=false) and serialize as an array even when empty.
func New(code Code, detail string, options ...string) Error {
	opts := make([]string, len(options))
	copy(opts, options)
	e := Error{
		Code:   code,
		HTTP:   DefaultHTTP(code),
		Detail: detail,
		Remediation: Remediation{
			Untrusted: false,
			Options:   opts,
		},
	}
	return e.normalize()
}

// Error implements the standard error interface.
func (e Error) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("%s (%d)", e.Code, e.status())
	}
	return fmt.Sprintf("%s (%d): %s", e.Code, e.status(), e.Detail)
}

// WithNote attaches a note object and returns the updated error.
func (e Error) WithNote(note Note) Error {
	e.Note = &note
	return e
}

func (e Error) status() int {
	if e.HTTP >= 400 && e.HTTP <= 599 {
		return e.HTTP
	}
	if known := DefaultHTTP(e.Code); known != 0 {
		return known
	}
	return http.StatusInternalServerError
}

// normalize replaces unknown codes with INTERNAL and fills schema defaults so
// no unchecked struct literal can leak an unknown code or null options.
func (e Error) normalize() Error {
	if !Known(e.Code) {
		return Error{
			Code:   CodeInternal,
			HTTP:   http.StatusInternalServerError,
			Detail: InternalDetail,
			Remediation: Remediation{
				Untrusted: false,
				Options:   []string{},
			},
		}
	}
	if e.HTTP < 400 || e.HTTP > 599 {
		e.HTTP = DefaultHTTP(e.Code)
	}
	if e.Remediation.Options == nil {
		e.Remediation.Options = []string{}
	}
	// DESIGN.md §7 rule 3: generated content is always untrusted. Enforce it
	// here as the last gate so a struct literal or forgetful caller cannot
	// mark LLM output as trusted.
	if e.Remediation.Generated {
		e.Remediation.Untrusted = true
	}
	if e.Note != nil && e.Note.Generated && !e.Note.Untrusted {
		note := *e.Note
		note.Untrusted = true
		e.Note = &note
	}
	return e
}

// MarshalJSON encodes the ApiError object (not the outer ErrorResponse).
func (e Error) MarshalJSON() ([]byte, error) {
	e = e.normalize()
	return json.Marshal(wireError(e))
}

// Write writes err as an ErrorResponse with the matching HTTP status.
func Write(w http.ResponseWriter, e Error) {
	e = e.normalize()
	body, err := json.Marshal(Response{SpecVersion: SpecVersion, Error: e})
	if err != nil {
		// Our types are always JSON-marshalable; keep a static fallback so a
		// future field cannot produce an empty 500 response.
		body = []byte(`{"spec_version":"1.1","error":{"code":"INTERNAL","http":500,"detail":"internal error","remediation":{"untrusted":false,"options":[]}}}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(e.HTTP)
	_, _ = w.Write(body)
}

// WriteError converts any error to a safe API error and writes it.
func WriteError(w http.ResponseWriter, err error) {
	Write(w, FromError(err))
}

// FromError returns err if it is an *apierr.Error (possibly wrapped); every
// other error becomes a generic INTERNAL error so raw Go errors and secrets
// never reach a client.
func FromError(err error) Error {
	if err == nil {
		return New(CodeInternal, InternalDetail)
	}
	var ptr *Error
	if errors.As(err, &ptr) && ptr != nil {
		return ptr.normalize()
	}
	var val Error
	if errors.As(err, &val) {
		return val.normalize()
	}
	return New(CodeInternal, InternalDetail)
}
