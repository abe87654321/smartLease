package redact

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestRedactPatterns(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "token prefixes",
			in:   "token qla_ACCESS_SECRET_123 and qlr_REFRESH_SECRET_456 and qlk_cn-gd_ENDPOINT_SECRET_789 and qht_HUMAN_SECRET_012 and whsec_WEBHOOK_SECRET_345 and qls_SESSION_SECRET_678 and qnc_CLAIM_SECRET_901 and qft_TUNNEL_SECRET_234",
			want: "token qla_[REDACTED] and qlr_[REDACTED] and qlk_[REDACTED] and qht_[REDACTED] and whsec_[REDACTED] and qls_[REDACTED] and qnc_[REDACTED] and qft_[REDACTED]",
		},
		{
			name: "private key pem block",
			in:   "before -----BEGIN PRIVATE KEY-----\nPEMBODY_SECRET\n-----END PRIVATE KEY----- after",
			want: "before [REDACTED PRIVATE KEY] after",
		},
		{
			name: "pkcs8 private key pem block",
			in:   "-----BEGIN PRIVATE KEY-----\nAAASECRET\n-----END PRIVATE KEY-----",
			want: "[REDACTED PRIVATE KEY]",
		},
		{
			name: "unterminated private key pem",
			in:   "prefix -----BEGIN RSA PRIVATE KEY-----\nMIIESECRETDATA",
			want: "prefix [REDACTED PRIVATE KEY]",
		},
		{
			name: "authorization bearer",
			in:   "Authorization: Bearer qla_BEARER_SECRET",
			want: "Authorization: [REDACTED]",
		},
		{
			name: "json refresh token",
			in:   `{"refresh_token":"qlr_abc","model":"qwen"}`,
			want: `{"refresh_token":"[REDACTED]","model":"qwen"}`,
		},
		{
			name: "query style password",
			in:   "password=hunter2&user=bob",
			want: "password=[REDACTED]&user=bob",
		},
		{
			name: "passkey client data",
			in:   "client_data_json=ABC123base64==",
			want: "client_data_json=[REDACTED]",
		},
		{
			name: "non secret token counters untouched",
			in:   `{"tokens_in":42,"tokens_out":7,"report_type":"usage"}`,
			want: `{"tokens_in":42,"tokens_out":7,"report_type":"usage"}`,
		},
		{
			name: "idempotency key and key fingerprint untouched",
			in:   `{"idempotency_key":"abcdefgh1234","key_fp":"SHA256:fp123456"}`,
			want: `{"idempotency_key":"abcdefgh1234","key_fp":"SHA256:fp123456"}`,
		},
		{
			name: "plain text untouched",
			in:   "GET /v1/wallet 200",
			want: "GET /v1/wallet 200",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Redact(tt.in); got != tt.want {
				t.Errorf("Redact(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestRedactIsIdempotent(t *testing.T) {
	in := "Authorization: Bearer qla_X refresh_token=qlr_Y endpoint=qlk_cn-gd_Z password=abc " +
		"-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----"
	once := Redact(in)
	twice := Redact(once)
	if once != twice {
		t.Errorf("Redact not idempotent:\nonce:  %q\ntwice: %q", once, twice)
	}
}

func TestRedactSecretBearingDumps(t *testing.T) {
	tests := []struct {
		name string
		in   string
		leak string
	}{
		{
			name: "go header dump basic",
			in:   fmt.Sprintf("%+v", http.Header{"Authorization": {"Basic dXNlcjpwYXNzd29yZA=="}}),
			leak: "dXNlcjpwYXNzd29yZA==",
		},
		{
			name: "digest authorization",
			in:   `Authorization: Digest username="u", response="abc123secret"`,
			leak: "abc123secret",
		},
		{
			name: "struct literal bare key",
			in:   "&{Key:rawkeyvalue123}",
			leak: "rawkeyvalue123",
		},
		{
			name: "camel endpoint key",
			in:   "&{EndpointKey:rawendpointsecret}",
			leak: "rawendpointsecret",
		},
		{
			name: "api key assignment",
			in:   "api_key=rawapisecret123",
			leak: "rawapisecret123",
		},
		{
			name: "endpoint key assignment",
			in:   "endpoint_key=rawendpointsecret123",
			leak: "rawendpointsecret123",
		},
		{
			name: "bare human token",
			in:   "human_token=rawhumantokensecret123",
			leak: "rawhumantokensecret123",
		},
		{
			name: "json prefixed token key",
			in:   `{"my_token":"SECRETVALUE123"}`,
			leak: "SECRETVALUE123",
		},
		{
			name: "text prefixed password key",
			in:   "db_password=hunter2secret",
			leak: "hunter2secret",
		},
		{
			name: "text prefixed cookie key",
			in:   "session_cookie=abcsecret123",
			leak: "abcsecret123",
		},
		{
			name: "struct camel DBPassword",
			in:   "&{DBPassword:hunter2secret}",
			leak: "hunter2secret",
		},
		{
			name: "struct camel UserToken",
			in:   "&{UserToken:abcsecret123}",
			leak: "abcsecret123",
		},
		{
			name: "struct camel AgentSig",
			in:   "&{AgentSig:abcsecret123}",
			leak: "abcsecret123",
		},
		{
			name: "struct camel MyApiKey",
			in:   "&{MyApiKey:secretvalue123}",
			leak: "secretvalue123",
		},
		{
			name: "suffixed secret key",
			in:   "client_secret_value=secretvalue123",
			leak: "secretvalue123",
		},
		{
			name: "bare pool session key",
			in:   "authorized session qls_cn-gd_REAL_POOL_SESSION_KEY_0123456789",
			leak: "qls_cn-gd_REAL_POOL_SESSION_KEY_0123456789",
		},
		{
			name: "struct dump session key",
			in:   "&{SessionKey:qls_abcdef0123456789abcdef}",
			leak: "qls_abcdef0123456789abcdef",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Redact(tt.in)
			if strings.Contains(got, tt.leak) {
				t.Errorf("Redact(%q) = %q, leaked %q", tt.in, got, tt.leak)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Errorf("Redact(%q) = %q, want redaction marker", tt.in, got)
			}
		})
	}
}

func TestRedactPreservesFollowingFields(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "json authorization not last",
			in:   `{"authorization":"Bearer qla_ABC","model":"qwen","status":200}`,
			want: `{"authorization":"[REDACTED]","model":"qwen","status":200}`,
		},
		{
			name: "struct dump multiple credentials",
			in:   "&{AccessToken:qla_SECRET RefreshToken:qlr_SECRET Region:cn-gd}",
			want: "&{AccessToken:[REDACTED] RefreshToken:[REDACTED] Region:cn-gd}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Redact(tt.in); got != tt.want {
				t.Errorf("Redact(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	m := Redact("map[Cookie:[a=COOKIESECRET; token=TOKENSECRET]]")
	if strings.Contains(m, "COOKIESECRET") || strings.Contains(m, "TOKENSECRET") {
		t.Errorf("map dump leaked secret: %q", m)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	sensitive := []string{
		"authorization", "Authorization", "X-QL-Agent-Sig", "refresh_token", "access_token",
		"private_key", "public_key", "agent_pubkey", "passkey", "credential_id",
		"client_data_json", "attestation_object", "authenticator_data", "cookie",
		"Set-Cookie", "password", "secret", "device_code", "user_code", "human_token",
		"endpoint_key", "endpointKey", "api_key", "APIKey", "secret_key", "key",
		"my_token", "db_password", "session_cookie", "DBPassword", "UserToken",
		"AgentSig", "MyApiKey", "client_secret_value",
	}
	for _, key := range sensitive {
		if !IsSensitiveKey(key) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", key)
		}
	}
	safe := []string{
		"tokens_in", "tokens_out", "model", "request_id", "key_fp",
		"idempotency_key", "path", "status", "duration_ms", "region_id", "",
	}
	for _, key := range safe {
		if IsSensitiveKey(key) {
			t.Errorf("IsSensitiveKey(%q) = true, want false", key)
		}
	}
}
