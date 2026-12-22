package security

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/ratelimit"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/requestid"
)

var (
	si10TokenPattern     = regexp.MustCompile(`\b(?:qla_|qlr_|qlk_|qls_|qht_|qnc_|qft_|whsec_)[A-Za-z0-9_-]{4,}`)
	si10HumanTokenPat    = regexp.MustCompile(`(?i)human_token["'\s:=]+[A-Za-z0-9._~+/=-]{8,}`)
	si10KeySecretPat     = regexp.MustCompile(`(?i)(?:[a-z0-9]+[_-])*(?:token|password|passwd|secret|cookie|sig|apikey)["']?\s*[:=]\s*["']?[A-Za-z0-9._~+/=-]{8,}`)
	si10PEMPattern       = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	si10ClientDataPat    = regexp.MustCompile(`(?i)(?:client_data_json|clientDataJSON)["'\s:=]+[A-Za-z0-9+/=_-]{8,}`)
	si10AttestationPat   = regexp.MustCompile(`(?i)(?:attestation_object|attestationObject)["'\s:=]+[A-Za-z0-9+/=_-]{8,}`)
	si10AuthenticatorPat = regexp.MustCompile(`(?i)(?:authenticator_data|authenticatorData)["'\s:=]+[A-Za-z0-9+/=_-]{8,}`)
	// B5-06 prober: a logged generated prompt (or chat messages payload)
	// would let a provider or log reader correlate probe traffic.
	si10PromptPat = regexp.MustCompile(`(?i)(?:^|[\s{,])(?:prompt|messages)["']?\s*[:=]\s*["'\[]?[A-Za-z0-9]`)
)

// SI-10 (scaffold): logs produced by the request pipeline and the redacting
// logger must never contain access/refresh/endpoint tokens, private-key PEM
// blocks, or passkey data. The full e2e version extends this scan to the
// service's captured logs.
func TestSec_SI10_NoSecretsInLogs(t *testing.T) {
	var buf bytes.Buffer
	logger := redact.NewLogger(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})

	limiter, err := ratelimit.New(1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	const (
		accessSecret       = "qla_ACCESS_SECRET_123456"
		refreshSecret      = "qlr_REFRESH_SECRET_123456"
		endpointSecret     = "qlk_cn-gd_ENDPOINT_SECRET_123456"
		msgTokenSecret     = "qla_MSG_SECRET_123456"
		headerTokenSecret  = "qla_HEADER_SECRET_123456"
		queryTokenSecret   = "qlr_QUERY_SECRET_123456"
		pemBodySecret      = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
		passkeyClientData  = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0"
		passkeyAttestation = "o2NmbXRkbm9uZ2F0dFN0bXQ"
		passkeyAuthData    = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2M"
		humanTokenSecret   = "RAWHUMANTOKEN123456"
		humanTokenBare     = "qht_BAREHUMANTOKEN456789"
		webhookSecret      = "whsec_WEBHOOK_SECRET_123456"
		dbPasswordSecret   = "DBPASSWORD_SECRET_123456"
		sessionKeySecret   = "qls_cn-gd_SESSION_SECRET_123456"
		tunnelCredSecret   = "qft_TUNNEL_CREDENTIAL_SECRET_123456"
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.InfoContext(r.Context(), "handler s "+msgTokenSecret+" bare "+humanTokenBare+" hook "+webhookSecret+" session "+sessionKeySecret+" tunnel "+tunnelCredSecret,
			"authorization", "Bearer "+headerTokenSecret,
			"access_token", accessSecret,
			"refresh_token", refreshSecret,
			"human_token", humanTokenSecret,
			"endpoint_key", endpointSecret,
			"session_key", sessionKeySecret,
			"cfg", struct{ DBPassword string }{DBPassword: dbPasswordSecret},
			"private_key", "-----BEGIN PRIVATE KEY-----\n"+pemBodySecret+"\n-----END PRIVATE KEY-----",
			"client_data_json", passkeyClientData,
			"attestation_object", passkeyAttestation,
			"authenticator_data", passkeyAuthData,
		)
		w.WriteHeader(http.StatusOK)
	})

	// Middleware order from IMPLEMENTATION.md §4.1 (rate limit after logger).
	chain := requestid.Middleware(redact.Middleware(logger)(limiter.Middleware(handler)))

	req := httptest.NewRequest(http.MethodPost, "/v1/oauth/token?refresh_token="+queryTokenSecret, nil)
	req.RemoteAddr = "203.0.113.10:5555"
	req.Header.Set("Authorization", "Bearer "+headerTokenSecret)
	req.Header.Set("Cookie", "session=passkey-cookie-secret")
	rec := httptest.NewRecorder()
	chain.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", rec.Code)
	}

	// Second request hits the limiter and produces a 429 log/body.
	rec2 := httptest.NewRecorder()
	chain.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429", rec2.Code)
	}

	logs := buf.String()
	if logs == "" {
		t.Fatal("no logs captured; SI-10 scan would pass vacuously")
	}
	if !strings.Contains(logs, "http_request") {
		t.Fatalf("request logger output missing / captured wrong stream:\n%s", logs)
	}

	if findings := scanLogsForSecrets(logs); len(findings) > 0 {
		t.Errorf("SI-10 secret leak in logs: %v\nlogs:\n%s", findings, logs)
	}
	for _, raw := range []string{
		accessSecret, refreshSecret, endpointSecret, msgTokenSecret, headerTokenSecret,
		queryTokenSecret, pemBodySecret, passkeyClientData, passkeyAttestation, passkeyAuthData,
		"passkey-cookie-secret", humanTokenSecret, humanTokenBare, webhookSecret, dbPasswordSecret,
		sessionKeySecret, tunnelCredSecret,
	} {
		if strings.Contains(logs, raw) {
			t.Errorf("SI-10 raw secret %q present in logs", raw)
		}
	}
}

// Meta-test: prove the scanner flags every secret class and accepts redacted
// logs, so the SI-10 guard cannot pass vacuously.
func TestSec_SI10_ScannerDetectsSecrets(t *testing.T) {
	bad := strings.Join([]string{
		"Bearer qla_ABCDEFGH12345678",
		"refresh qlr_ABCDEFGH12345678",
		"endpoint qlk_cn-gd_ABCDEFGH12345678",
		"session qls_cn-gd_ABCDEFGH12345678",
		"human qht_ABCDEFGH1234567890",
		"claim qnc_ABCDEFGH1234567890",
		"tunnel qft_ABCDEFGH1234567890",
		"human_token=RAWHUMANTOKEN123456",
		"db_password=hunter2secret",
		"session_cookie=abcsecret123",
		`{"my_token":"SECRETVALUE123"}`,
		"-----BEGIN PRIVATE KEY-----",
		`{"client_data_json":"` + "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0" + `"}`,
		`{"attestation_object":"` + "o2NmbXRkbm9uZ2F0dFN0bXQ" + `"}`,
		`{"authenticator_data":"` + "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2M" + `"}`,
		`{"prompt":"GENERATED_PROMPT_SENTINEL"}`,
	}, "\n")
	findings := scanLogsForSecrets(bad)
	if len(findings) < 16 {
		t.Fatalf("scanner findings = %v, want at least 16 (one per secret class + prompt)", findings)
	}

	clean := `{"msg":"http_request","method":"POST","path":"/v1/oauth/token","status":200,"request_id":"abc"}` +
		"\n" + `{"msg":"handler","authorization":"[REDACTED]","refresh_token":"[REDACTED]"}` +
		"\n" + `{"msg":"tokens_in":42}`
	if findings := scanLogsForSecrets(clean); len(findings) != 0 {
		t.Fatalf("clean log flagged: %v", findings)
	}
}

func scanLogsForSecrets(logs string) []string {
	var findings []string
	for _, check := range []struct {
		name string
		re   *regexp.Regexp
	}{
		{"token prefix", si10TokenPattern},
		{"human token", si10HumanTokenPat},
		{"prefixed key secret", si10KeySecretPat},
		{"private key PEM", si10PEMPattern},
		{"passkey client_data_json", si10ClientDataPat},
		{"passkey attestation_object", si10AttestationPat},
		{"passkey authenticator_data", si10AuthenticatorPat},
		{"probe prompt payload", si10PromptPat},
	} {
		for _, loc := range check.re.FindAllString(logs, -1) {
			findings = append(findings, check.name+": "+loc)
		}
	}
	return findings
}
