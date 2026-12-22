package prober

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ql/compute-lease/internal/butler"
	"github.com/ql/compute-lease/internal/perf"
)

// ErrRoundRunning is returned when a new round is due while the previous one
// is still running (the round is skipped).
var ErrRoundRunning = errors.New("prober: previous round still running")

// Target is one active pool deployment to probe.
type Target struct {
	DeploymentID string
	NodeID       string
	OfferID      string
	RegionID     string
	RecipeID     string
	Model        string
	OwnerID      string // "" = platform
}

// Sample is one perf_samples insert.
type Sample struct {
	RoundAt      time.Time
	RequestType  string
	DeploymentID string
	NodeID       string
	OfferID      string
	RegionID     string
	RecipeID     string
	Model        string
	Outcome      string
	StartedAt    time.Time
	FirstTokenMS *int64
	TotalMS      *int64
	TokensIn     *int
	TokensOut    *int
	OutputChars  *int
	HTTPStatus   *int
	Prober       string
}

// SampleWriter stores one perf sample (ON CONFLICT DO NOTHING in production).
type SampleWriter interface {
	InsertPerfSample(ctx context.Context, sample Sample) error
}

// SessionOpener opens or reuses a session for one identity/deployment.
type SessionOpener interface {
	Open(ctx context.Context, identity Identity, target Target, roundAt time.Time) (nodeURL, sessionKey string, err error)
	Invalidate(identity Identity, target Target)
}

type cachedSession struct {
	nodeURL    string
	sessionKey string
	createdAt  time.Time
}

// SessionCache reuses sessions in memory for up to 23 hours, never persisting
// or logging the session key.
type SessionCache struct {
	APIURL   string
	Now      func() time.Time
	mu       sync.Mutex
	clients  map[string]*butler.Client
	sessions map[string]cachedSession
}

// NewSessionCache builds the production session opener over butler clients.
func NewSessionCache(apiURL string, identities []Identity, now func() time.Time, httpClient *http.Client) (*SessionCache, error) {
	if now == nil {
		now = time.Now
	}
	c := &SessionCache{APIURL: apiURL, Now: now, clients: map[string]*butler.Client{}, sessions: map[string]cachedSession{}}
	for _, id := range identities {
		store := butler.NewFileStore(filepath.Join(id.ButlerConfigDir, "credentials.json"))
		client, err := butler.NewClient(apiURL, store, httpClient, now, time.Sleep, 0, store.LockPath())
		if err != nil {
			return nil, fmt.Errorf("prober: identity %q butler client: %w", id.Name, err)
		}
		c.clients[id.Name] = client
	}
	return c, nil
}

func sessionKey(identityName string, target Target) string {
	return identityName + "\x00" + target.DeploymentID
}

func (c *SessionCache) Open(ctx context.Context, identity Identity, target Target, roundAt time.Time) (string, string, error) {
	key := sessionKey(identity.Name, target)
	c.mu.Lock()
	if s, ok := c.sessions[key]; ok {
		if c.Now().Sub(s.createdAt) < 23*time.Hour {
			c.mu.Unlock()
			return s.nodeURL, s.sessionKey, nil
		}
		delete(c.sessions, key)
	}
	client := c.clients[identity.Name]
	c.mu.Unlock()
	if client == nil {
		return "", "", errors.New("prober: identity client not configured")
	}
	poolKey := identity.PoolKeys[target.RecipeID]
	if poolKey == "" {
		return "", "", fmt.Errorf("prober: identity %q has no pool key for recipe %q", identity.Name, target.RecipeID)
	}
	resp, err := client.CreateTokenSessionAimed(ctx, poolKey, target.DeploymentID, 23*60*60)
	if err != nil {
		return "", "", err
	}
	if resp.NodeUrl == "" || resp.SessionKey == "" {
		return "", "", errors.New("prober: session response missing node url or key")
	}
	c.mu.Lock()
	c.sessions[key] = cachedSession{nodeURL: resp.NodeUrl, sessionKey: resp.SessionKey, createdAt: c.Now()}
	c.mu.Unlock()
	return resp.NodeUrl, resp.SessionKey, nil
}

func (c *SessionCache) Invalidate(identity Identity, target Target) {
	c.mu.Lock()
	delete(c.sessions, sessionKey(identity.Name, target))
	c.mu.Unlock()
}

// RoundRunner executes timed rounds for one region.
type RoundRunner struct {
	Config        Config
	Writer        SampleWriter
	CheckClient   *CheckClient
	Sessions      SessionOpener
	Now           func() time.Time
	Sleep         func(ctx context.Context, d time.Duration) error
	Jitter        func() time.Duration
	Logger        *slog.Logger
	MaxConcurrent int
	SessionsCache *SessionCache
	running       atomic.Bool
}

// NewRoundRunner builds a runner with production defaults.
func NewRoundRunner(cfg Config, writer SampleWriter, logger *slog.Logger) (*RoundRunner, error) {
	if logger == nil {
		logger = slog.Default()
	}
	cache, err := NewSessionCache(cfg.APIURL, cfg.Identities, time.Now, nil)
	if err != nil {
		return nil, err
	}
	return &RoundRunner{
		Config: cfg, Writer: writer, CheckClient: NewCheckClient(nil, time.Now),
		Sessions: cache, Now: time.Now, Sleep: sleepWithContext,
		Logger: logger, MaxConcurrent: 16,
	}, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// SelectIdentity picks an identity from a hash of (round, deployment), so
// identities vary between rounds and deployments.
func SelectIdentity(identities []Identity, roundAt time.Time, deploymentID string) int {
	if len(identities) == 0 {
		return -1
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("prober/identity/1\x00%d\x00%s", roundAt.Unix(), deploymentID)))
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(len(identities)))
}

// AlignedRound returns the round boundary at or before now.
func AlignedRound(now time.Time, interval time.Duration) time.Time {
	if interval <= 0 {
		return now.UTC()
	}
	return now.UTC().Truncate(interval)
}

// NextRoundTime returns the first aligned boundary strictly after now.
func NextRoundTime(now time.Time, interval time.Duration) time.Time {
	if interval <= 0 {
		return now.UTC()
	}
	t := now.UTC().Truncate(interval)
	return t.Add(interval)
}

func randomJitter() time.Duration {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0
	}
	n := binary.BigEndian.Uint64(raw[:])
	return time.Duration(n % uint64(10*time.Second))
}

func (r *RoundRunner) jitter() time.Duration {
	if r.Jitter != nil {
		return r.Jitter()
	}
	return randomJitter()
}

// RunRound probes every target once for requestType. It returns
// ErrRoundRunning (without doing work) when the previous round is still
// active. RoundAt is aligned to the request type's interval.
func (r *RoundRunner) RunRound(ctx context.Context, roundAt time.Time, requestType string, targets []Target) ([]Sample, error) {
	spec, ok := perf.RequestType(requestType)
	if !ok {
		return nil, fmt.Errorf("prober: unknown request type %q", requestType)
	}
	if !r.running.CompareAndSwap(false, true) {
		return nil, ErrRoundRunning
	}
	defer r.running.Store(false)
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Sleep == nil {
		r.Sleep = sleepWithContext
	}
	if r.CheckClient == nil {
		r.CheckClient = NewCheckClient(nil, r.Now)
	}
	if r.Sessions == nil {
		cache, err := NewSessionCache(r.Config.APIURL, r.Config.Identities, r.Now, nil)
		if err != nil {
			return nil, err
		}
		r.SessionsCache = cache
		r.Sessions = cache
	}
	if r.Logger == nil {
		r.Logger = slog.Default()
	}
	maxConc := r.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 16
	}
	roundAt = AlignedRound(roundAt, spec.Interval)
	prompt, err := BuildPrompt(r.Config.PromptSeed, roundAt.Unix(), requestType)
	if err != nil {
		return nil, err
	}
	results := make([]Sample, len(targets))
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	for i := range targets {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			target := targets[i]
			identityIdx := SelectIdentity(r.Config.Identities, roundAt, target.DeploymentID)
			if identityIdx < 0 {
				results[i] = Sample{RoundAt: roundAt, RequestType: requestType, DeploymentID: target.DeploymentID,
					NodeID: target.NodeID, OfferID: target.OfferID, RegionID: target.RegionID,
					RecipeID: target.RecipeID, Model: target.Model, Outcome: OutcomePlatformError,
					StartedAt: r.Now().UTC(), Prober: "identity-1"}
				return
			}
			identity := r.Config.Identities[identityIdx]
			sample := Sample{RoundAt: roundAt, RequestType: requestType, DeploymentID: target.DeploymentID,
				NodeID: target.NodeID, OfferID: target.OfferID, RegionID: target.RegionID,
				RecipeID: target.RecipeID, Model: target.Model, Prober: identity.Name}
			if delay := r.jitter(); delay > 0 {
				if err := r.Sleep(ctx, delay); err != nil {
					sample.Outcome = OutcomePlatformError
					sample.StartedAt = r.Now().UTC()
					results[i] = sample
					return
				}
			}
			if ctx.Err() != nil {
				sample.Outcome = OutcomePlatformError
				sample.StartedAt = r.Now().UTC()
				results[i] = sample
				return
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			sample = r.checkTarget(ctx, identity, target, requestType, roundAt, prompt, sample)
			results[i] = sample
		}(i)
	}
	wg.Wait()

	// All-failed rule: at least three deployments on two or more providers,
	// every one connect_error or timeout -> platform_error.
	providers := map[string]struct{}{}
	allConn := len(results) >= 3
	for i := range results {
		owner := targets[i].OwnerID
		if owner == "" {
			owner = "platform"
		}
		providers[owner] = struct{}{}
		if results[i].Outcome != OutcomeConnectError && results[i].Outcome != OutcomeTimeout {
			allConn = false
		}
	}
	if allConn && len(providers) >= 2 {
		for i := range results {
			results[i].Outcome = OutcomePlatformError
		}
	}

	if r.Writer != nil {
		var errs []error
		for i := range results {
			if err := r.Writer.InsertPerfSample(ctx, results[i]); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", results[i].DeploymentID, err))
			}
		}
		if err := errors.Join(errs...); err != nil {
			return results, err
		}
	}
	r.warnSuspicious(results)
	return results, nil
}

func (r *RoundRunner) checkTarget(ctx context.Context, identity Identity, target Target, requestType string, roundAt time.Time, prompt string, sample Sample) Sample {
	nodeURL, sessionKey, err := r.Sessions.Open(ctx, identity, target, roundAt)
	if err != nil {
		if ctx.Err() != nil {
			sample.Outcome = OutcomePlatformError
		} else {
			sample.Outcome = classifySessionError(err)
		}
		sample.StartedAt = r.Now().UTC()
		return sample
	}
	for attempt := 0; attempt < 2; attempt++ {
		started := r.Now().UTC()
		res := r.CheckClient.Check(ctx, CheckRequest{
			NodeURL: nodeURL, SessionKey: sessionKey, Model: target.Model,
			RequestType: requestType, Prompt: prompt,
		})
		sample.Outcome = res.Outcome
		sample.StartedAt = started
		sample.FirstTokenMS, sample.TotalMS = res.FirstTokenMS, res.TotalMS
		sample.TokensIn, sample.TokensOut, sample.OutputChars = res.TokensIn, res.TokensOut, res.OutputChars
		sample.HTTPStatus = res.HTTPStatus
		if res.TokensIn != nil {
			if spec, ok := perf.RequestType(requestType); ok && (*res.TokensIn < spec.TokensIn*9/10 || *res.TokensIn > spec.TokensIn*11/10) {
				r.Logger.Warn("prober: prompt token count outside 10% of target",
					"deployment_id", target.DeploymentID, "request_type", requestType,
					"prompt_tokens", *res.TokensIn, "target_tokens", spec.TokensIn)
			}
		}
		if !res.SessionRefresh || attempt == 1 {
			return sample
		}
		r.Sessions.Invalidate(identity, target)
		nodeURL, sessionKey, err = r.Sessions.Open(ctx, identity, target, roundAt)
		if err != nil {
			if ctx.Err() != nil {
				sample.Outcome = OutcomePlatformError
			} else {
				sample.Outcome = classifySessionError(err)
			}
			return sample
		}
	}
	return sample
}

func classifySessionError(err error) string {
	if err == nil {
		return ""
	}
	status, ok := butler.APIErrorStatus(err)
	if ok {
		code, _ := butler.APIErrorCode(err)
		if (status == 404 || status == 409 || status == 503) && code == "NO_CAPACITY" {
			return OutcomeDraining
		}
	}
	return OutcomePlatformError
}

func (r *RoundRunner) warnSuspicious(samples []Sample) {
	type ratio struct {
		sample Sample
		value  *big.Rat
	}
	var ratios []ratio
	for _, s := range samples {
		if s.TokensOut == nil || s.OutputChars == nil || *s.TokensOut <= 0 || *s.OutputChars < 0 {
			continue
		}
		ratios = append(ratios, ratio{sample: s, value: big.NewRat(int64(*s.OutputChars), int64(*s.TokensOut))})
	}
	if len(ratios) < 2 {
		return
	}
	sort.Slice(ratios, func(i, j int) bool { return ratios[i].value.Cmp(ratios[j].value) < 0 })
	var median *big.Rat
	mid := len(ratios) / 2
	if len(ratios)%2 == 1 {
		median = new(big.Rat).Set(ratios[mid].value)
	} else {
		median = new(big.Rat).Quo(new(big.Rat).Add(ratios[mid-1].value, ratios[mid].value), big.NewRat(2, 1))
	}
	half := new(big.Rat).Quo(median, big.NewRat(2, 1))
	twice := new(big.Rat).Mul(median, big.NewRat(2, 1))
	for _, item := range ratios {
		if item.value.Cmp(half) < 0 || item.value.Cmp(twice) > 0 {
			r.Logger.Warn("prober: suspicious output characters per token",
				"deployment_id", item.sample.DeploymentID, "outcome", item.sample.Outcome)
		}
	}
}

// RequestTypes lists the standard request types probed by cmd/prober.
func RequestTypes() []string {
	return []string{perf.RequestChat, perf.RequestCoding, perf.RequestLongDoc}
}
