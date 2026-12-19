package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
)

type apiError struct {
	Status int
	Body   []byte
}

func (e *apiError) Error() string { return fmt.Sprintf("api error (%d)", e.Status) }

type networkError struct{ err error }

func (e *networkError) Error() string { return e.err.Error() }
func (e *networkError) Unwrap() error { return e.err }

// Client talks to the control-plane API using the generated OpenAPI client,
// adding request signatures, automatic refresh and credential storage.
type Client struct {
	http         *api.ClientWithResponses
	streamHTTP   *http.Client
	baseURL      string
	host         string
	origin       string
	store        SecretStore
	now          func() time.Time
	sleep        func(time.Duration)
	pollInterval time.Duration
	lockPath     string
}

func apiHostAndOrigin(baseURL string) (host, origin string, err error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", errors.New("butler: API URL must be an absolute http(s) URL")
	}
	if u.User != nil {
		return "", "", errors.New("butler: API URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("butler: API URL must not contain a query or fragment")
	}
	hostname := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && !isLoopbackHostname(hostname) {
		return "", "", errors.New("butler: plain http is only allowed for loopback API hosts; use https://")
	}
	host = strings.ToLower(u.Host)
	origin = u.Scheme + "://" + host
	return host, origin, nil
}

func isLoopbackHostname(hostname string) bool {
	if hostname == "localhost" {
		return true
	}
	ip := net.ParseIP(hostname)
	return ip != nil && ip.IsLoopback()
}

// NewClient builds an API client bound to store.
func NewClient(baseURL string, store SecretStore, httpClient *http.Client, now func() time.Time, sleep func(time.Duration), pollInterval time.Duration, lockPath string) (*Client, error) {
	if store == nil {
		return nil, errors.New("butler: secret store is required")
	}
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("butler: API URL is required")
	}
	host, origin, err := apiHostAndOrigin(baseURL)
	if err != nil {
		return nil, err
	}
	c, err := api.NewClientWithResponses(baseURL, api.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	streamHTTP := &http.Client{
		Transport:     httpClient.Transport,
		CheckRedirect: httpClient.CheckRedirect,
		Jar:           httpClient.Jar,
		// SSE streams are long-lived; never apply the request timeout to them.
		Timeout: 0,
	}
	return &Client{
		http: c, streamHTTP: streamHTTP, baseURL: baseURL, host: host, origin: origin,
		store: store, now: now, sleep: sleep, pollInterval: pollInterval, lockPath: lockPath,
	}, nil
}

// loadCredentials loads the current credentials and refuses to use them with
// any API origin other than the one they were bound to at login.
func (c *Client) loadCredentials() (Credentials, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return Credentials{}, err
	}
	if err := c.checkCredentialOrigin(creds); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

func (c *Client) checkCredentialOrigin(creds Credentials) error {
	if strings.TrimSpace(creds.APIOrigin) == "" {
		return errors.New("butler: stored credentials are not bound to an API origin; run `butler auth login` again for this API")
	}
	if !strings.EqualFold(creds.APIOrigin, c.origin) {
		return fmt.Errorf("butler: stored credentials are bound to %s; refusing to send them to %s; run `butler auth login` again for this API", creds.APIOrigin, c.origin)
	}
	return nil
}

func (c *Client) signedEditor(priv ed25519.PrivateKey, agentHeader, accessToken string) api.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		body, err := requestBody(req)
		if err != nil {
			return err
		}
		path := req.URL.EscapedPath()
		if path == "" {
			path = "/"
		}
		if req.URL.RawQuery != "" {
			path += "?" + req.URL.RawQuery
		}
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		sig := auth.SignRequest(priv, agentHeader, req.URL.Host, req.Method, path, body, accessToken, c.now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		if accessToken != "" {
			req.Header.Set("Authorization", "Bearer "+accessToken)
		}
		req.Header.Set("X-QL-Agent-Sig", sig)
		return nil
	}
}

func requestBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		return io.ReadAll(rc)
	}
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	return b, nil
}

func readResponse(resp *http.Response) (int, []byte, error) {
	if resp == nil {
		return 0, nil, &networkError{err: errors.New("empty HTTP response")}
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return 0, nil, &networkError{err: err}
	}
	return resp.StatusCode, body, nil
}

func errorCode(body []byte) string {
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil {
		return env.Error.Code
	}
	return ""
}

// LoginPrompt is shown to the user while waiting for binding approval.
type LoginPrompt struct {
	AgentName      string
	KeyFingerprint string
	Device         api.DeviceAuthorizationResponse
}

// LoginResult is the secret-free result printed after a successful binding.
type LoginResult struct {
	AgentID        string
	AgentName      string
	KeyFingerprint string
	Scopes         []string
	Caps           *api.Caps
	PolicyVersion  int
	ExpiresIn      int
}

// Login generates a new agent key and runs the device binding flow, calling
// onPrompt once the user code/QR is available, then polls until approved.
func (c *Client) Login(ctx context.Context, agentName string, onPrompt func(LoginPrompt) error) (*LoginResult, error) {
	if strings.TrimSpace(agentName) == "" {
		return nil, errors.New("agent name is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	deviceResp, err := c.http.OauthDevice(ctx, api.DeviceAuthorizationRequest{
		AgentName:   agentName,
		AgentPubkey: pubB64,
	})
	if err != nil {
		return nil, &networkError{err: err}
	}
	status, body, err := readResponse(deviceResp)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var dev api.DeviceAuthorizationResponse
	if err := json.Unmarshal(body, &dev); err != nil || dev.DeviceCode == "" || dev.UserCode == "" || dev.VerificationUri == "" {
		return nil, &apiError{Status: status, Body: body}
	}
	fingerprint := auth.KeyFingerprint(pub)
	prompt := LoginPrompt{AgentName: agentName, KeyFingerprint: fingerprint, Device: dev}
	if onPrompt != nil {
		if err := onPrompt(prompt); err != nil {
			return nil, err
		}
	}

	interval := time.Duration(dev.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if c.pollInterval > 0 {
		interval = c.pollInterval
	}
	expiresIn := dev.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 600
	}
	deadline := c.now().Add(time.Duration(expiresIn) * time.Second)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.now().After(deadline) {
			return nil, &apiError{Status: http.StatusBadRequest, Body: []byte(`{"spec_version":"1.1","error":{"code":"CONFIRMATION_EXPIRED","http":400,"detail":"device authorization expired","remediation":{"untrusted":false,"options":[]}}}`)}
		}
		pollResp, err := c.http.OauthToken(ctx, api.TokenRequest{DeviceCode: dev.DeviceCode}, c.signedEditor(priv, "ag_pending", ""))
		if err != nil {
			return nil, &networkError{err: err}
		}
		pStatus, pBody, err := readResponse(pollResp)
		if err != nil {
			return nil, err
		}
		switch pStatus {
		case http.StatusOK:
			var tok api.TokenResponse
			if err := json.Unmarshal(pBody, &tok); err != nil || tok.AccessToken == "" || tok.RefreshToken == "" || tok.AgentId == "" {
				return nil, &apiError{Status: pStatus, Body: pBody}
			}
			creds := newCredentials(agentName, priv, &tok, c.now(), c.origin)
			if err := saveCredentials(c.store, creds); err != nil {
				return nil, err
			}
			caps := tok.Caps
			return &LoginResult{
				AgentID:        tok.AgentId,
				AgentName:      agentName,
				KeyFingerprint: fingerprint,
				Scopes:         append([]string(nil), tok.Scopes...),
				Caps:           &caps,
				PolicyVersion:  tok.PolicyVersion,
				ExpiresIn:      tok.ExpiresIn,
			}, nil
		case http.StatusAccepted:
			var pending api.PendingResponse
			if json.Unmarshal(pBody, &pending) == nil && pending.Interval != nil && *pending.Interval > 0 && c.pollInterval <= 0 {
				interval = time.Duration(*pending.Interval) * time.Second
			}
			c.sleep(interval)
		default:
			return nil, &apiError{Status: pStatus, Body: pBody}
		}
	}
}

func (c *Client) refresh(ctx context.Context, creds Credentials) (Credentials, error) {
	priv, err := creds.privateKey()
	if err != nil {
		return creds, err
	}
	resp, err := c.http.OauthRefresh(ctx, api.RefreshRequest{RefreshToken: creds.RefreshToken}, c.signedEditor(priv, creds.AgentID, ""))
	if err != nil {
		return creds, &networkError{err: err}
	}
	status, body, err := readResponse(resp)
	if err != nil {
		return creds, err
	}
	if status != http.StatusOK {
		return creds, &apiError{Status: status, Body: body}
	}
	var tok api.TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" || tok.RefreshToken == "" || tok.AgentId != creds.AgentID {
		return creds, &apiError{Status: status, Body: body}
	}
	updated := creds
	updated.AccessToken = tok.AccessToken
	updated.RefreshToken = tok.RefreshToken
	updated.AccessExpiresAt = c.now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	updated.Scopes = append([]string(nil), tok.Scopes...)
	updated.PolicyVersion = tok.PolicyVersion
	caps := tok.Caps
	updated.Caps = &caps
	if err := saveCredentials(c.store, updated); err != nil {
		return creds, err
	}
	return updated, nil
}

func (c *Client) authedCall(ctx context.Context, creds *Credentials, call func(api.RequestEditorFn) (*http.Response, error)) (int, []byte, error) {
	if creds.needsRefresh(c.now()) {
		if err := c.refreshIfNeeded(ctx, creds, ""); err != nil {
			return 0, nil, err
		}
	}
	do := func() (int, []byte, error) {
		priv, err := creds.privateKey()
		if err != nil {
			return 0, nil, err
		}
		resp, err := call(c.signedEditor(priv, creds.AgentID, creds.AccessToken))
		if err != nil {
			return 0, nil, &networkError{err: err}
		}
		return readResponse(resp)
	}
	status, body, err := do()
	if err != nil {
		return 0, nil, err
	}
	if status == http.StatusUnauthorized && errorCode(body) == "TOKEN_EXPIRED" && creds.RefreshToken != "" {
		stale := creds.AccessToken
		if err := c.refreshIfNeeded(ctx, creds, stale); err != nil {
			return 0, nil, err
		}
		return do()
	}
	return status, body, nil
}

// refreshIfNeeded refreshes under an inter-process lock. staleAccessToken is
// "" for proactive refresh (checks expiry) or the token that got a 401.
// After acquiring the lock it re-reads the store: if another process already
// rotated the pair, it adopts the new credentials instead of reusing the old
// single-use refresh token (which would freeze the agent).
func (c *Client) refreshIfNeeded(ctx context.Context, creds *Credentials, staleAccessToken string) error {
	unlock, err := acquireFileLock(ctx, c.lockPath)
	if err != nil {
		return err
	}
	defer unlock()
	if latest, lerr := loadCredentialsByID(c.store, creds.AgentID); lerr == nil {
		if err := c.checkCredentialOrigin(latest); err != nil {
			return err
		}
		if staleAccessToken != "" {
			if latest.AccessToken != staleAccessToken {
				*creds = latest
				return nil
			}
		} else if !latest.needsRefresh(c.now()) {
			*creds = latest
			return nil
		}
		*creds = latest
	}
	updated, err := c.refresh(ctx, *creds)
	if err != nil {
		return err
	}
	*creds = updated
	return nil
}

func (c *Client) listAgents(ctx context.Context, creds *Credentials) (*api.AgentsResponse, error) {
	status, body, err := c.authedCall(ctx, creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListAgents(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.AgentsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// ListAgents returns all agents bound to the current agent's wallet.
func (c *Client) ListAgents(ctx context.Context) (*api.AgentsResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	return c.listAgents(ctx, &creds)
}

// WhoAmIResult is the secret-free identity summary printed by whoami.
type WhoAmIResult struct {
	SpecVersion    string    `json:"spec_version"`
	AgentID        string    `json:"agent_id"`
	WalletID       string    `json:"wallet_id"`
	DisplayName    string    `json:"display_name"`
	KeyFingerprint string    `json:"key_fp"`
	Status         string    `json:"status"`
	Scopes         []string  `json:"scopes"`
	PolicyVersion  int       `json:"policy_version,omitempty"`
	Caps           *api.Caps `json:"caps,omitempty"`
}

// WhoAmI calls the authenticated agent list to confirm the current credential
// is still accepted and returns the matching agent summary.
func (c *Client) WhoAmI(ctx context.Context) (*WhoAmIResult, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	agents, err := c.listAgents(ctx, &creds)
	if err != nil {
		return nil, err
	}
	for _, ag := range agents.Agents {
		if ag.Id != creds.AgentID {
			continue
		}
		scopes := creds.Scopes
		if ag.Scopes != nil {
			scopes = append([]string(nil), (*ag.Scopes)...)
		}
		return &WhoAmIResult{
			SpecVersion:    string(api.N11),
			AgentID:        ag.Id,
			WalletID:       ag.WalletId,
			DisplayName:    ag.DisplayName,
			KeyFingerprint: ag.KeyFp,
			Status:         string(ag.Status),
			Scopes:         scopes,
			PolicyVersion:  creds.PolicyVersion,
			Caps:           creds.Caps,
		}, nil
	}
	return nil, &apiError{
		Status: http.StatusNotFound,
		Body:   []byte(`{"spec_version":"1.1","error":{"code":"INTERNAL","http":404,"detail":"current agent not found in wallet","remediation":{"untrusted":false,"options":["run ` + "`butler auth login`" + ` to re-bind this agent"]}}}`),
	}
}

// RevokeAgent revokes an agent in the current wallet with a fresh
// per-agent idempotency key.
func (c *Client) RevokeAgent(ctx context.Context, agentID string) error {
	creds, err := c.loadCredentials()
	if err != nil {
		return err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return err
	}
	idem := creds.AgentID + ":" + u.String()
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.RevokeAgent(ctx, agentID, &api.RevokeAgentParams{IdempotencyKey: idem}, ed)
	})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return &apiError{Status: status, Body: body}
	}
	return nil
}
