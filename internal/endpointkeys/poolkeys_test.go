package endpointkeys_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/endpointkeys"
)

// stubTxBeginner has no database: it fails Begin so unit tests can exercise
// the pre-transaction input validation of the pool key service.
type stubTxBeginner struct{}

func (stubTxBeginner) Begin(context.Context) (pgx.Tx, error) {
	return nil, errors.New("stubTxBeginner: no database in unit tests")
}

func newPoolKeyUnitService(t *testing.T, now time.Time) *endpointkeys.Service {
	t.Helper()
	svc, err := endpointkeys.NewService(stubTxBeginner{}, endpointkeys.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// TestPoolKeyCreateInputValidation pins the pre-transaction input rules:
// required ids, the 0..24h overlap window and a future expires_at.
func TestPoolKeyCreateInputValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	svc := newPoolKeyUnitService(t, now)

	base := endpointkeys.PoolKeyCreateInput{
		ContractID: "ct_flow1", AgentID: "ag_1", WalletID: "w_1",
	}
	cases := []struct {
		name  string
		input endpointkeys.PoolKeyCreateInput
	}{
		{"missing contract", endpointkeys.PoolKeyCreateInput{AgentID: base.AgentID, WalletID: base.WalletID}},
		{"missing agent", endpointkeys.PoolKeyCreateInput{ContractID: base.ContractID, WalletID: base.WalletID}},
		{"missing wallet", endpointkeys.PoolKeyCreateInput{ContractID: base.ContractID, AgentID: base.AgentID}},
		{"whitespace ids", endpointkeys.PoolKeyCreateInput{ContractID: "  ", AgentID: "  ", WalletID: "  "}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := svc.CreatePoolKey(ctx, c.input); !errors.Is(err, endpointkeys.ErrInvalidInput) {
				t.Fatalf("CreatePoolKey err = %v, want ErrInvalidInput", err)
			}
		})
	}

	negative := time.Duration(-time.Second)
	if _, err := svc.CreatePoolKey(ctx, basePoolKeyInput(base, &negative, nil)); !errors.Is(err, endpointkeys.ErrInvalidInput) {
		t.Fatalf("negative overlap err = %v, want ErrInvalidInput", err)
	}
	tooBig := endpointkeys.MaxOverlap + time.Second
	if _, err := svc.CreatePoolKey(ctx, basePoolKeyInput(base, &tooBig, nil)); !errors.Is(err, endpointkeys.ErrInvalidInput) {
		t.Fatalf("overlap over 24h err = %v, want ErrInvalidInput", err)
	}
	past := now.Add(-time.Minute)
	if _, err := svc.CreatePoolKey(ctx, basePoolKeyInput(base, nil, &past)); !errors.Is(err, endpointkeys.ErrInvalidInput) {
		t.Fatalf("past expires_at err = %v, want ErrInvalidInput", err)
	}
}

func basePoolKeyInput(base endpointkeys.PoolKeyCreateInput, overlap *time.Duration, expiresAt *time.Time) endpointkeys.PoolKeyCreateInput {
	in := base
	in.Overlap = overlap
	in.ExpiresAt = expiresAt
	return in
}

// TestPoolKeyListAndRevokeInputValidation pins the required fields of the
// metadata and revocation inputs.
func TestPoolKeyListAndRevokeInputValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	svc := newPoolKeyUnitService(t, now)

	listCases := []struct {
		name  string
		input endpointkeys.ListPoolKeysInput
	}{
		{"missing contract", endpointkeys.ListPoolKeysInput{AgentID: "ag_1", WalletID: "w_1"}},
		{"missing agent", endpointkeys.ListPoolKeysInput{ContractID: "ct_flow1", WalletID: "w_1"}},
		{"missing wallet", endpointkeys.ListPoolKeysInput{ContractID: "ct_flow1", AgentID: "ag_1"}},
	}
	for _, c := range listCases {
		t.Run("list "+c.name, func(t *testing.T) {
			if _, err := svc.ListPoolKeys(ctx, c.input); !errors.Is(err, endpointkeys.ErrInvalidInput) {
				t.Fatalf("ListPoolKeys err = %v, want ErrInvalidInput", err)
			}
		})
	}

	revokeCases := []struct {
		name  string
		input endpointkeys.RevokePoolKeyInput
	}{
		{"missing contract", endpointkeys.RevokePoolKeyInput{KeyID: "ek_1", AgentID: "ag_1", WalletID: "w_1"}},
		{"missing key", endpointkeys.RevokePoolKeyInput{ContractID: "ct_flow1", AgentID: "ag_1", WalletID: "w_1"}},
		{"missing agent", endpointkeys.RevokePoolKeyInput{ContractID: "ct_flow1", KeyID: "ek_1", WalletID: "w_1"}},
		{"missing wallet", endpointkeys.RevokePoolKeyInput{ContractID: "ct_flow1", KeyID: "ek_1", AgentID: "ag_1"}},
	}
	for _, c := range revokeCases {
		t.Run("revoke "+c.name, func(t *testing.T) {
			if _, err := svc.RevokePoolKey(ctx, c.input); !errors.Is(err, endpointkeys.ErrInvalidInput) {
				t.Fatalf("RevokePoolKey err = %v, want ErrInvalidInput", err)
			}
		})
	}
}

// TestPoolKeyCreateResultLogValue pins that logging the creation result
// (hard rule 6) never prints the plaintext pool key.
func TestPoolKeyCreateResultLogValue(t *testing.T) {
	secret := "qlk_cn-gd_Ab12Cd34Ef56Gh78Ij90KlMnOpQrStUvWxYz0987"
	res := endpointkeys.PoolKeyCreateResult{
		KeyID: "ek_1", APIKey: secret, Last4: secret[len(secret)-4:],
		ScopeKind: "flow", ContractID: "ct_1", Region: "cn-gd",
		CreatedAt:      time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC),
		OverlapSeconds: 3600, RotatedKeyIDs: []string{"ek_old"},
	}
	var buf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("created", "result", res)
	out := buf.String()
	if strings.Contains(out, secret) {
		t.Fatalf("log output contains the plaintext pool key: %s", out)
	}
	if !strings.Contains(out, `"key_id":"ek_1"`) || !strings.Contains(out, `"contract_id":"ct_1"`) {
		t.Fatalf("log output lost identifying fields: %s", out)
	}
}

// TestPoolKeyRedactResponse pins show-once redaction for the new pool key
// create route (and regression-covers the lease key route): the plaintext
// api_key is replaced before the idempotency middleware persists the
// response. Unrelated routes and bodies pass through unchanged; an
// unparsable body on a create route is dropped rather than persisted.
func TestPoolKeyRedactResponse(t *testing.T) {
	secret := "qlk_cn-gd_Ab12Cd34Ef56Gh78Ij90KlMnOpQrStUvWxYz0987"
	poolPath := "/v1/token-contracts/ct_flow1/keys"
	leasePath := "/v1/leases/ls_1/endpoint/keys"

	newReq := func(method, path string) *http.Request {
		return httptest.NewRequest(method, path, nil)
	}

	t.Run("pool key create redacts api_key", func(t *testing.T) {
		req := newReq(http.MethodPost, poolPath)
		body := []byte(`{"key_id":"ek_1","api_key":"` + secret + `","last4":"z098"}`)
		got := endpointkeys.RedactResponse(req, http.StatusCreated, body)
		if got == nil {
			t.Fatal("RedactResponse returned nil for a parsable body")
		}
		s := string(got)
		if !strings.Contains(s, `"[REDACTED]"`) || strings.Contains(s, secret) {
			t.Fatalf("redacted body = %s, want [REDACTED] and no plaintext", s)
		}
		if !strings.Contains(s, `"key_id":"ek_1"`) {
			t.Fatalf("redaction dropped other fields: %s", s)
		}
	})

	t.Run("lease key create still redacts", func(t *testing.T) {
		req := newReq(http.MethodPost, leasePath)
		got := endpointkeys.RedactResponse(req, http.StatusCreated, []byte(`{"api_key":"`+secret+`"}`))
		if got == nil || strings.Contains(string(got), secret) {
			t.Fatalf("lease redaction failed: %s", got)
		}
	})

	t.Run("list route untouched", func(t *testing.T) {
		req := newReq(http.MethodGet, poolPath)
		got := endpointkeys.RedactResponse(req, http.StatusOK, []byte(`{"keys":[]}`))
		if string(got) != `{"keys":[]}` {
			t.Fatalf("GET path must pass through, got %s", got)
		}
	})

	t.Run("other POST routes untouched", func(t *testing.T) {
		req := newReq(http.MethodPost, "/v1/token-contracts/ct_flow1/sign")
		got := endpointkeys.RedactResponse(req, http.StatusOK, []byte(`{"api_key":"`+secret+`"}`))
		if string(got) != `{"api_key":"`+secret+`"}` {
			t.Fatalf("sign path must pass through, got %s", got)
		}
	})

	t.Run("body without api_key untouched", func(t *testing.T) {
		req := newReq(http.MethodPost, poolPath)
		body := []byte(`{"contract_id":"ct_flow1"}`)
		if got := endpointkeys.RedactResponse(req, http.StatusCreated, body); string(got) != string(body) {
			t.Fatalf("body without api_key changed: %s", got)
		}
	})

	t.Run("unparsable body on create route is dropped", func(t *testing.T) {
		req := newReq(http.MethodPost, poolPath)
		if got := endpointkeys.RedactResponse(req, http.StatusCreated, []byte(`{`)); got != nil {
			t.Fatalf("unparsable body must be dropped, got %s", got)
		}
	})
}
