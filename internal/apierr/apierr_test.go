package apierr

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewFillsDefaults(t *testing.T) {
	e := New(CodeInsufficientBalance, "need 69, have 51 after holds", "butler wallet topup 100")
	if e.Code != CodeInsufficientBalance {
		t.Errorf("Code = %q", e.Code)
	}
	if e.HTTP != http.StatusPaymentRequired {
		t.Errorf("HTTP = %d, want %d", e.HTTP, http.StatusPaymentRequired)
	}
	if e.Detail != "need 69, have 51 after holds" {
		t.Errorf("Detail = %q", e.Detail)
	}
	if e.Remediation.Untrusted {
		t.Error("remediation must be marked trusted (untrusted=false)")
	}
	if len(e.Remediation.Options) != 1 || e.Remediation.Options[0] != "butler wallet topup 100" {
		t.Errorf("Remediation.Options = %v", e.Remediation.Options)
	}
	if got := e.Error(); !strings.Contains(got, "INSUFFICIENT_BALANCE") || !strings.Contains(got, "need 69") {
		t.Errorf("Error() = %q", got)
	}

	// Options must serialize as an empty array, never null.
	empty := New(CodeRateLimited, "slow down")
	if empty.HTTP != http.StatusTooManyRequests {
		t.Errorf("RATE_LIMITED HTTP = %d, want 429", empty.HTTP)
	}
	if empty.Remediation.Options == nil || len(empty.Remediation.Options) != 0 {
		t.Errorf("empty remediation options = %#v, want non-nil empty slice", empty.Remediation.Options)
	}
}

func TestErrorWireShapeMatchesOpenAPI(t *testing.T) {
	rec := httptest.NewRecorder()
	Write(rec, New(CodeRateLimited, "rate limit exceeded", "retry after 1 s"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}

	raw := rec.Body.String()
	if strings.Contains(raw, `"options":null`) {
		t.Errorf("body contains null options: %s", raw)
	}
	var doc struct {
		SpecVersion string `json:"spec_version"`
		Error       struct {
			Code        string `json:"code"`
			HTTP        int    `json:"http"`
			Detail      string `json:"detail"`
			Remediation struct {
				Untrusted bool     `json:"untrusted"`
				Options   []string `json:"options"`
				Generated bool     `json:"generated"`
			} `json:"remediation"`
			Note *struct {
				Untrusted bool   `json:"untrusted"`
				Generated bool   `json:"generated"`
				Text      string `json:"text"`
			} `json:"note"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal response: %v\n%s", err, raw)
	}
	if doc.SpecVersion != SpecVersion {
		t.Errorf("spec_version = %q, want %q", doc.SpecVersion, SpecVersion)
	}
	if doc.Error.Code != string(CodeRateLimited) || doc.Error.HTTP != 429 {
		t.Errorf("error = %+v", doc.Error)
	}
	if doc.Error.Detail != "rate limit exceeded" {
		t.Errorf("detail = %q", doc.Error.Detail)
	}
	if doc.Error.Remediation.Untrusted {
		t.Error("remediation.untrusted = true, want false")
	}
	if doc.Error.Remediation.Generated {
		t.Error("remediation.generated should be omitted/false")
	}
	if len(doc.Error.Remediation.Options) != 1 || doc.Error.Remediation.Options[0] != "retry after 1 s" {
		t.Errorf("options = %v", doc.Error.Remediation.Options)
	}
	if doc.Error.Note != nil {
		t.Errorf("note = %+v, want omitted", doc.Error.Note)
	}
}

func TestErrorNoteSerialization(t *testing.T) {
	e := New(CodeRateLimited, "slow down").WithNote(Note{
		Untrusted: true,
		Generated: true,
		Text:      "generated text",
	})
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	note, ok := obj["note"].(map[string]any)
	if !ok {
		t.Fatalf("note missing or wrong type: %s", b)
	}
	if note["untrusted"] != true || note["generated"] != true || note["text"] != "generated text" {
		t.Errorf("note = %v", note)
	}
}

func TestWriteNormalizesUnknownCode(t *testing.T) {
	bad := Error{
		Code:   Code("RAW_GO_ERROR"),
		Detail: "pq: password authentication failed for secret",
	}
	rec := httptest.NewRecorder()
	Write(rec, bad)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "RAW_GO_ERROR") || strings.Contains(body, "password") || strings.Contains(body, "secret") {
		t.Errorf("internal detail leaked in body: %s", body)
	}
	var doc struct {
		SpecVersion string `json:"spec_version"`
		Error       struct {
			Code   string `json:"code"`
			HTTP   int    `json:"http"`
			Detail string `json:"detail"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Error.Code != string(CodeInternal) || doc.Error.HTTP != 500 {
		t.Errorf("normalized error = %+v", doc.Error)
	}
}

func TestGeneratedContentIsForcedUntrusted(t *testing.T) {
	// Note: generated => untrusted, even if a caller forgets Untrusted.
	e := New(CodeRateLimited, "slow down").WithNote(Note{Generated: true, Text: "llm text"})
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var doc struct {
		Note *struct {
			Untrusted bool   `json:"untrusted"`
			Generated bool   `json:"generated"`
			Text      string `json:"text"`
		} `json:"note"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Note == nil || !doc.Note.Generated || !doc.Note.Untrusted {
		t.Errorf("generated note must be marked untrusted=true: %s", b)
	}

	// Struct-literal errors pass through the same gate.
	lit := Error{
		Code:        CodeRateLimited,
		HTTP:        429,
		Detail:      "slow down",
		Remediation: Remediation{Generated: true, Options: []string{"llm remediation"}},
		Note:        &Note{Generated: true, Text: "llm note"},
	}
	rec := httptest.NewRecorder()
	Write(rec, lit)
	var wire struct {
		Error struct {
			Remediation struct {
				Untrusted bool `json:"untrusted"`
				Generated bool `json:"generated"`
			} `json:"remediation"`
			Note struct {
				Untrusted bool `json:"untrusted"`
				Generated bool `json:"generated"`
			} `json:"note"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !wire.Error.Note.Untrusted || !wire.Error.Remediation.Untrusted {
		t.Errorf("generated note/remediation not forced untrusted: %s", rec.Body.String())
	}
}

func TestFromError(t *testing.T) {
	app := New(CodeRateLimited, "slow down", "wait")
	if got := FromError(app); got.Code != CodeRateLimited || got.HTTP != 429 {
		t.Errorf("FromError(value) = %+v", got)
	}
	if got := FromError(&app); got.Code != CodeRateLimited || got.HTTP != 429 {
		t.Errorf("FromError(pointer) = %+v", got)
	}

	raw := errors.New("dial tcp: password=supersecret qla_ACCESS_SECRET")
	got := FromError(raw)
	if got.Code != CodeInternal || got.HTTP != http.StatusInternalServerError {
		t.Errorf("FromError(raw) = %+v", got)
	}
	if strings.Contains(got.Detail, "supersecret") || strings.Contains(got.Detail, "qla_") {
		t.Errorf("FromError(raw) leaked raw error detail: %q", got.Detail)
	}
	if got.Remediation.Untrusted || got.Remediation.Options == nil {
		t.Errorf("FromError(raw) remediation = %+v", got.Remediation)
	}
}
