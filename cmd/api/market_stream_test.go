package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/redact"
)

type streamMarketService struct {
	mu         sync.Mutex
	boardCalls []market.BoardQuery
	boardFn    func(call int, q market.BoardQuery) (market.BoardResult, error)
}

func (s *streamMarketService) Board(_ context.Context, q market.BoardQuery) (market.BoardResult, error) {
	s.mu.Lock()
	call := len(s.boardCalls)
	s.boardCalls = append(s.boardCalls, q)
	fn := s.boardFn
	s.mu.Unlock()
	if fn != nil {
		return fn(call, q)
	}
	return market.BoardResult{}, nil
}

func (s *streamMarketService) Graph(context.Context, market.GraphQuery) (market.GraphResult, error) {
	return market.GraphResult{}, nil
}

func (s *streamMarketService) Evidence(context.Context, market.EvidenceQuery) (market.EvidenceResult, error) {
	return market.EvidenceResult{}, nil
}

func (s *streamMarketService) Changes(context.Context, market.ChangesQuery) (market.ChangesResult, error) {
	return market.ChangesResult{}, nil
}

func (s *streamMarketService) calls() []market.BoardQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]market.BoardQuery(nil), s.boardCalls...)
}

type marketStreamEnv struct {
	handler http.Handler
	store   *fakeAuthStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newMarketStreamEnv(t *testing.T, svc marketService, tokenExpiresAt time.Time, cfgFn func(*Config)) *marketStreamEnv {
	t.Helper()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if tokenExpiresAt.IsZero() {
		tokenExpiresAt = now.Add(time.Hour)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_market_stream_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_market_stream", WalletID: "w_market_stream",
		Scopes: []string{"read", "lease"}, ExpiresAt: tokenExpiresAt,
		AgentPubkey: pub, AgentStatus: "active",
	}
	cfg := Config{
		AppBaseURL:                    "https://app.ql.example",
		SessionSecret:                 []byte("0123456789abcdef0123456789abcdef"),
		Now:                           func() time.Time { return now },
		Logger:                        redact.NewLogger(io.Discard, nil),
		market:                        svc,
		MarketStreamPollInterval:      20 * time.Millisecond,
		MarketStreamHeartbeatInterval: time.Hour,
		MarketStreamReauthInterval:    time.Hour,
	}
	if cfgFn != nil {
		cfgFn(&cfg)
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &marketStreamEnv{
		handler: h, store: store, priv: priv, token: token, agent: "ag_market_stream", now: now,
	}
}

func (e *marketStreamEnv) sign(t *testing.T, pathWithQuery string) (string, string) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", http.MethodGet, pathWithQuery, nil, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	return "Bearer " + e.token, sig
}

func (e *marketStreamEnv) requestContext(ctx context.Context, t *testing.T, url, pathWithQuery string) *http.Request {
	t.Helper()
	bearer, sig := e.sign(t, pathWithQuery)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+pathWithQuery, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", bearer)
	req.Header.Set("X-QL-Agent-Sig", sig)
	return req
}

func streamBoardResult(model string, snapshotID int64, requestType, sort string, now time.Time) market.BoardResult {
	if requestType == "" {
		requestType = "chat"
	}
	if sort == "" {
		sort = "answer_time"
	}
	computed := now.Add(-time.Minute)
	rank := 1
	return market.BoardResult{
		Model: model, Region: "cn-gd", RequestType: requestType, Sort: sort,
		Variants: []market.BoardVariant{{
			RecipeID: "rc-12", Quant: "fp8", ComputedAt: &computed, Stale: false,
			SnapshotID: snapshotID, SettingsVersion: "2026-12-1",
			Rows: []market.BoardRow{{
				OfferID: "of_stream", Provider: market.Provider{Text: "Lessor Stream", Untrusted: true},
				NodeClass: "l40s-48g", NodeCount: 1, NodesUp: 1, Rank: &rank,
				State: "ranked", Status: "up", StatusSince: now.Add(-time.Hour),
				Price: market.Price{Amount: "0.004400", Currency: "CNY"}, LastCheckAt: now.Add(-30 * time.Second),
			}},
		}},
	}
}

func TestStreamMarketBoardFirstEventAndQueryForwarding(t *testing.T) {
	const model = "DeepSeek-V4.1-Flash"
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 42, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, time.Time{}, nil)
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := "/v1/market/models/" + model + "/stream?request_type=coding&sort=price&recipe_id=rc-12"
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("stream status = %d body=%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-cache") || !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control = %q", cc)
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("X-Accel-Buffering = %q", resp.Header.Get("X-Accel-Buffering"))
	}
	reader := bufio.NewReader(resp.Body)
	connected, err := readSSEFrame(reader)
	if err != nil || connected.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", connected, err)
	}
	frame, err := readSSEFrame(reader)
	if err != nil {
		t.Fatalf("read board frame: %v", err)
	}
	if frame.Event != "board" || frame.ID != "42" {
		t.Fatalf("board frame event=%q id=%q", frame.Event, frame.ID)
	}
	var board api.MarketBoardResponse
	if err := json.Unmarshal([]byte(frame.Data), &board); err != nil {
		t.Fatalf("decode board event: %v data=%s", err, frame.Data)
	}
	if board.SpecVersion != api.N11 || board.Model != model || board.RequestType != "coding" || board.Sort != "price" ||
		len(board.Variants) != 1 || board.Variants[0].SnapshotId != 42 || len(board.Variants[0].Rows) != 1 ||
		!board.Variants[0].Rows[0].Provider.Untrusted {
		t.Fatalf("board event = %+v", board)
	}
	calls := svc.calls()
	if len(calls) == 0 || calls[0] != (market.BoardQuery{WalletID: "w_market_stream", Model: model, RequestType: "coding", Sort: "price", RecipeID: "rc-12"}) {
		t.Fatalf("board calls = %+v", calls)
	}
}

func TestStreamMarketBoardSendsUpdateWhenSnapshotChanges(t *testing.T) {
	const model = "DeepSeek-V4.1-Flash"
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(call int, q market.BoardQuery) (market.BoardResult, error) {
		id := int64(100)
		if call >= 1 {
			id = 101
		}
		return streamBoardResult(q.Model, id, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, time.Time{}, func(c *Config) {
		c.MarketStreamPollInterval = 20 * time.Millisecond
	})
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := "/v1/market/models/" + model + "/stream"
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", frame, err)
	}
	first, err := readSSEFrame(reader)
	if err != nil || first.Event != "board" || first.ID != "100" {
		t.Fatalf("first board frame = %+v err=%v", first, err)
	}
	second, err := readSSEFrame(reader)
	if err != nil {
		t.Fatalf("read second board frame: %v", err)
	}
	if second.Event != "board" || second.ID != "101" {
		t.Fatalf("second board frame event=%q id=%q", second.Event, second.ID)
	}
	var board api.MarketBoardResponse
	if err := json.Unmarshal([]byte(second.Data), &board); err != nil || board.Variants[0].SnapshotId != 101 {
		t.Fatalf("second board data = %s err=%v", second.Data, err)
	}
	if calls := svc.calls(); len(calls) < 2 {
		t.Fatalf("board poll calls = %d, want >= 2", len(calls))
	}
}

func TestStreamMarketBoardHeartbeat(t *testing.T) {
	const model = "DeepSeek-V4.1-Flash"
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 3, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, time.Time{}, func(c *Config) {
		c.MarketStreamPollInterval = time.Hour
		c.MarketStreamHeartbeatInterval = 20 * time.Millisecond
	})
	srv := httptest.NewServer(env.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := "/v1/market/models/" + model + "/stream"
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", frame, err)
	}
	if frame, err := readSSEFrame(reader); err != nil || frame.Event != "board" {
		t.Fatalf("board frame = %+v err=%v", frame, err)
	}
	sawHeartbeat := false
	for i := 0; i < 5; i++ {
		frame, err := readSSEFrame(reader)
		if err != nil {
			t.Fatalf("read heartbeat: %v", err)
		}
		if frame.Comment == "keepalive" {
			sawHeartbeat = true
			break
		}
	}
	if !sawHeartbeat {
		t.Fatal("did not receive keepalive heartbeat")
	}
}

type streamRecorder struct {
	mu     sync.Mutex
	header http.Header
	buf    bytes.Buffer
	status int
	wrote  chan struct{}
	once   sync.Once
}

func newStreamRecorder() *streamRecorder {
	return &streamRecorder{header: make(http.Header), wrote: make(chan struct{})}
}

func (r *streamRecorder) Header() http.Header { return r.header }
func (r *streamRecorder) WriteHeader(code int) {
	r.mu.Lock()
	r.status = code
	r.mu.Unlock()
}
func (r *streamRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	n, err := r.buf.Write(p)
	r.mu.Unlock()
	if bytes.Contains(p, []byte("event: board")) {
		r.once.Do(func() { close(r.wrote) })
	}
	return n, err
}
func (r *streamRecorder) Flush() {}

func TestStreamMarketBoardLimits(t *testing.T) {
	if marketStreamMaxPerAgent != 3 || marketStreamMaxTotal != 100 {
		t.Fatalf("limits = per-agent %d, total %d; want 3/100", marketStreamMaxPerAgent, marketStreamMaxTotal)
	}
	lim := newMarketStreamLimiter(2, 1)
	if !lim.acquire("ag_a") {
		t.Fatal("first acquire ag_a failed")
	}
	if lim.acquire("ag_a") {
		t.Fatal("second acquire ag_a succeeded, want per-agent cap")
	}
	if !lim.acquire("ag_b") {
		t.Fatal("acquire ag_b failed")
	}
	if lim.acquire("ag_c") {
		t.Fatal("acquire ag_c succeeded past total cap")
	}
	lim.release("ag_a")
	if !lim.acquire("ag_c") {
		t.Fatal("acquire ag_c after release failed")
	}
	lim.release("ag_b")
	lim.release("ag_c")

	const model = "DeepSeek-V4.1-Flash"
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 7, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, time.Time{}, func(c *Config) {
		c.MarketStreamPollInterval = time.Hour
	})
	srv := httptest.NewServer(env.handler)
	defer srv.Close()
	path := "/v1/market/models/" + model + "/stream"

	var cleanups []func()
	defer func() {
		for _, f := range cleanups {
			f()
		}
	}()
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
		if err != nil {
			cancel()
			t.Fatalf("stream %d request: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			cancel()
			t.Fatalf("stream %d status = %d body=%s", i, resp.StatusCode, body)
		}
		reader := bufio.NewReader(resp.Body)
		if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
			resp.Body.Close()
			cancel()
			t.Fatalf("stream %d connected frame = %+v err=%v", i, frame, err)
		}
		cleanups = append(cleanups, func() {
			cancel()
			resp.Body.Close()
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("4th stream request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" ||
		decodeAPIErrorCode(t, body) != apierr.CodeRateLimited {
		t.Fatalf("4th stream status=%d Retry-After=%q body=%s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}

	// Closing a stream releases its slot.
	cleanups[0]()
	cleanups = cleanups[1:]
	deadline := time.Now().Add(2 * time.Second)
	for {
		ctx2, cancel2 := context.WithCancel(context.Background())
		resp2, err := http.DefaultClient.Do(env.requestContext(ctx2, t, srv.URL, path))
		if err == nil && resp2.StatusCode == http.StatusOK {
			resp2.Body.Close()
			cancel2()
			break
		}
		if err == nil {
			resp2.Body.Close()
		}
		cancel2()
		if time.Now().After(deadline) {
			t.Fatalf("slot was not released after stream close: err=%v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStreamMarketBoardClosesOnTokenExpiry(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 5, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, now.Add(150*time.Millisecond), func(c *Config) {
		c.MarketStreamPollInterval = time.Hour
		c.MarketStreamHeartbeatInterval = time.Hour
		c.MarketStreamReauthInterval = time.Hour
	})
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := "/v1/market/models/DeepSeek-V4.1-Flash/stream"
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", frame, err)
	}
	if frame, err := readSSEFrame(reader); err != nil || frame.Event != "board" {
		t.Fatalf("board frame = %+v err=%v", frame, err)
	}
	closed := make(chan error, 1)
	go func() {
		_, err := readSSEFrame(reader)
		closed <- err
	}()
	select {
	case err := <-closed:
		if !errors.Is(err, io.EOF) && !strings.Contains(strings.ToLower(errString(err)), "closed") &&
			!strings.Contains(strings.ToLower(errString(err)), "reset") {
			t.Fatalf("stream close error = %v, want EOF/closed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not close when access token expired")
	}
}

func TestStreamMarketBoardClosesWhenTokenRevokedOrFrozen(t *testing.T) {
	for _, status := range []string{"revoked", "frozen"} {
		t.Run(status, func(t *testing.T) {
			now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
			svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
				return streamBoardResult(q.Model, 5, q.RequestType, q.Sort, now), nil
			}}
			env := newMarketStreamEnv(t, svc, now.Add(time.Hour), func(c *Config) {
				c.MarketStreamPollInterval = time.Hour
				c.MarketStreamHeartbeatInterval = time.Hour
				c.MarketStreamReauthInterval = 20 * time.Millisecond
			})
			srv := httptest.NewServer(env.handler)
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			path := "/v1/market/models/DeepSeek-V4.1-Flash/stream"
			resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
			if err != nil {
				t.Fatalf("stream request: %v", err)
			}
			defer resp.Body.Close()
			reader := bufio.NewReader(resp.Body)
			if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
				t.Fatalf("connected frame = %+v err=%v", frame, err)
			}
			if frame, err := readSSEFrame(reader); err != nil || frame.Event != "board" {
				t.Fatalf("board frame = %+v err=%v", frame, err)
			}
			env.store.mu.Lock()
			for k, rec := range env.store.accessTokens {
				rec.AgentStatus = status
				env.store.accessTokens[k] = rec
			}
			env.store.mu.Unlock()
			closed := make(chan error, 1)
			go func() {
				for {
					frame, err := readSSEFrame(reader)
					if err != nil {
						closed <- err
						return
					}
					if frame.Comment != "" {
						continue
					}
					closed <- errors.New("unexpected frame after " + status + ": " + frame.Event)
					return
				}
			}()
			select {
			case err := <-closed:
				if err == nil || strings.Contains(errString(err), "unexpected frame") {
					t.Fatalf("stream after %s: %v", status, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("stream did not close after token was %s", status)
			}
		})
	}
}

func TestStreamMarketBoardConnectTimeTokenExpired(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 5, q.RequestType, q.Sort, now), nil
	}}
	// Token already expired at connect: 401 TOKEN_EXPIRED before SSE headers
	// and before any limiter slot is taken.
	env := newMarketStreamEnv(t, svc, now.Add(-time.Second), func(c *Config) {
		c.MarketStreamPollInterval = time.Hour
		c.MarketStreamHeartbeatInterval = time.Hour
		c.MarketStreamReauthInterval = time.Hour
	})
	srv := httptest.NewServer(env.handler)
	defer srv.Close()
	path := "/v1/market/models/DeepSeek-V4.1-Flash/stream"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("expired stream request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || decodeAPIErrorCode(t, body) != apierr.CodeTokenExpired {
		t.Fatalf("expired connect status=%d body=%s, want 401 TOKEN_EXPIRED", resp.StatusCode, body)
	}
	// If a slot had leaked, opening the same agent's 3 slots would eventually
	// fail; refresh the token and verify a stream opens normally.
	env.store.mu.Lock()
	for k, rec := range env.store.accessTokens {
		rec.ExpiresAt = now.Add(time.Hour)
		env.store.accessTokens[k] = rec
	}
	env.store.mu.Unlock()
	resp, err = http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("refreshed stream request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("refreshed stream status=%d body=%s", resp.StatusCode, body)
	}
	reader := bufio.NewReader(resp.Body)
	if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", frame, err)
	}
}

func TestStreamMarketBoardDoesNotRepeatUnchangedSnapshot(t *testing.T) {
	const model = "DeepSeek-V4.1-Flash"
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 7, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, time.Time{}, func(c *Config) {
		c.MarketStreamPollInterval = 20 * time.Millisecond
		c.MarketStreamHeartbeatInterval = 25 * time.Millisecond
	})
	srv := httptest.NewServer(env.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := "/v1/market/models/" + model + "/stream"
	resp, err := http.DefaultClient.Do(env.requestContext(ctx, t, srv.URL, path))
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", frame, err)
	}
	if frame, err := readSSEFrame(reader); err != nil || frame.Event != "board" || frame.ID != "7" {
		t.Fatalf("initial board frame = %+v err=%v", frame, err)
	}
	sawHeartbeat := false
	for i := 0; i < 12; i++ {
		frame, err := readSSEFrame(reader)
		if err != nil {
			t.Fatalf("read frame %d: %v", i, err)
		}
		if frame.Event == "board" {
			t.Fatalf("duplicate board frame emitted for unchanged snapshot: %+v", frame)
		}
		if frame.Comment == "keepalive" {
			sawHeartbeat = true
		}
		if sawHeartbeat && len(svc.calls()) >= 3 {
			break
		}
	}
	if !sawHeartbeat {
		t.Fatal("did not receive heartbeat while snapshot stayed unchanged")
	}
	if calls := svc.calls(); len(calls) < 3 {
		t.Fatalf("poll calls = %d, want >= 3 to prove unchanged polls ran", len(calls))
	}
}

func TestMarketStreamLimiterConcurrentStress(t *testing.T) {
	const (
		totalCap    = 7
		perAgentCap = 2
		workers     = 50
		iterations  = 20
	)
	lim := newMarketStreamLimiter(totalCap, perAgentCap)
	var wg sync.WaitGroup
	var mu sync.Mutex
	activeTotal := 0
	activeAgent := map[string]int{}
	maxTotal, maxAgent := 0, 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			agent := "ag_" + string(rune('a'+w%5))
			for i := 0; i < iterations; i++ {
				if !lim.acquire(agent) {
					time.Sleep(time.Millisecond)
					continue
				}
				mu.Lock()
				activeTotal++
				activeAgent[agent]++
				if activeTotal > maxTotal {
					maxTotal = activeTotal
				}
				if activeAgent[agent] > maxAgent {
					maxAgent = activeAgent[agent]
				}
				if activeTotal > totalCap || activeAgent[agent] > perAgentCap {
					mu.Unlock()
					t.Errorf("limit exceeded: total=%d agent[%s]=%d", activeTotal, agent, activeAgent[agent])
					lim.release(agent)
					return
				}
				mu.Unlock()
				time.Sleep(time.Duration(w%3) * time.Millisecond)
				mu.Lock()
				activeTotal--
				activeAgent[agent]--
				mu.Unlock()
				lim.release(agent)
			}
		}(w)
	}
	wg.Wait()
	if maxTotal > totalCap || maxAgent > perAgentCap {
		t.Fatalf("observed caps total=%d agent=%d, want <= %d/%d", maxTotal, maxAgent, totalCap, perAgentCap)
	}
	// All slots must be free after the stress run (spread across agents so
	// the per-agent cap is not the limiting factor).
	probeAgents := []string{"ag_probe0", "ag_probe1", "ag_probe2", "ag_probe3"}
	for i := 0; i < totalCap; i++ {
		agent := probeAgents[i/perAgentCap]
		if !lim.acquire(agent) {
			t.Fatalf("slot %d unavailable after stress run", i)
		}
	}
	if lim.acquire("ag_probe4") {
		t.Fatal("acquired past total cap after stress run")
	}
	for i := 0; i < totalCap; i++ {
		lim.release(probeAgents[i/perAgentCap])
	}
}

func TestStreamMarketBoardNoGoroutineLeakAfterDisconnect(t *testing.T) {
	const model = "DeepSeek-V4.1-Flash"
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := &streamMarketService{boardFn: func(_ int, q market.BoardQuery) (market.BoardResult, error) {
		return streamBoardResult(q.Model, 9, q.RequestType, q.Sort, now), nil
	}}
	env := newMarketStreamEnv(t, svc, time.Time{}, func(c *Config) {
		c.MarketStreamPollInterval = time.Hour
		c.MarketStreamHeartbeatInterval = time.Hour
		c.MarketStreamReauthInterval = time.Hour
	})
	baseline := runtime.NumGoroutine()
	path := "/v1/market/models/" + model + "/stream"
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
		bearer, sig := env.sign(t, path)
		req.Header.Set("Authorization", bearer)
		req.Header.Set("X-QL-Agent-Sig", sig)
		rec := newStreamRecorder()
		done := make(chan struct{})
		go func() {
			env.handler.ServeHTTP(rec, req)
			close(done)
		}()
		select {
		case <-rec.wrote:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("iteration %d: handler did not write board event", i)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("iteration %d: handler did not return after disconnect", i)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines after disconnect = %d, baseline %d; leak suspected", runtime.NumGoroutine(), baseline)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
