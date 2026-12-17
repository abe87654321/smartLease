package redact

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestHandlerRedactsMessageAttrsGroupsAndDerivedLoggers(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil)))

	logger.Info("hello qla_MSG_SECRET",
		"authorization", "Bearer qla_BEARER_SECRET",
		"refresh_token", "qlr_REFRESH_SECRET",
		"count", 3,
		"tokens_in", 42,
		slog.Group("creds",
			"private_key", "-----BEGIN PRIVATE KEY-----\nPEMBODY_SECRET\n-----END PRIVATE KEY-----",
			"client_data_json", "PASSKEY_CLIENT_DATA",
		),
		"err", errors.New("failed with qlk_cn-gd_ENDPOINT_SECRET"),
		"human_token", "rawhumantokensecret123",
		"api_key", "rawapikeysecret123",
		"headers", http.Header{"Authorization": {"Basic dXNlcjpwYXNzd29yZA=="}},
		"creds", struct{ Key string }{Key: "rawkeysecret123"},
	)
	logger.With("endpoint_key", "qlk_cn-gd_WITHATTR_SECRET").Info("with attrs")
	logger.WithGroup("authorization").Info("grouped", "value", "Bearer qla_GROUP_SECRET")

	out := buf.String()
	for _, raw := range []string{
		"qla_MSG_SECRET", "qla_BEARER_SECRET", "qlr_REFRESH_SECRET", "PEMBODY_SECRET",
		"PASSKEY_CLIENT_DATA", "qlk_cn-gd_ENDPOINT_SECRET", "qlk_cn-gd_WITHATTR_SECRET",
		"qla_GROUP_SECRET", "rawhumantokensecret123", "rawapikeysecret123",
		"dXNlcjpwYXNzd29yZA==", "rawkeysecret123",
	} {
		if strings.Contains(out, raw) {
			t.Errorf("log output leaked %q:\n%s", raw, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("log output has no redaction marker:\n%s", out)
	}
	if !strings.Contains(out, `"tokens_in":42`) || !strings.Contains(out, `"count":3`) {
		t.Errorf("non-secret numeric attrs were altered:\n%s", out)
	}
}

func TestNewLoggerRedacts(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger.Debug("token qla_ACCESS_SECRET", "endpoint", "qlk_cn-gd_ENDPOINT_SECRET")

	out := buf.String()
	if strings.Contains(out, "qla_ACCESS_SECRET") || strings.Contains(out, "qlk_cn-gd_ENDPOINT_SECRET") {
		t.Errorf("NewLogger leaked secret:\n%s", out)
	}
	if !strings.Contains(out, "qlk_[REDACTED]") {
		t.Errorf("NewLogger output missing redacted endpoint marker:\n%s", out)
	}
}
