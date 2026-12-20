package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DevCPURuntime is a dev/test-only runtime that simulates a tiny model on
// CPU. It binds an HTTP server on 127.0.0.1 only and implements a minimal
// OpenAI-compatible surface (/health, /v1/models, /v1/chat/completions) so the
// supervisor and gateway can be exercised without Docker or a GPU.
type DevCPURuntime struct {
	mu      sync.Mutex
	servers map[string]*devServer
	client  *http.Client
}

type devServer struct {
	server   *http.Server
	listener net.Listener
	endpoint string
	// spec is the workload this entry was deployed with; a resume rebuilds
	// the server from it so suspension never wipes the deployment (v1.2 C-1).
	spec Spec
	// stopped marks an entry whose server was shut down by StopRuntime;
	// Start/StartRuntime restart it, Stop (full wipe) removes it.
	stopped bool
}

// NewDevCPURuntime builds the dev CPU runtime.
func NewDevCPURuntime() *DevCPURuntime {
	return &DevCPURuntime{
		servers: make(map[string]*devServer),
		client:  &http.Client{Timeout: 2 * time.Second},
	}
}

// Pull validates the spec; the tiny dev model needs no external weights.
func (r *DevCPURuntime) Pull(_ context.Context, spec Spec) error {
	return spec.Validate()
}

// Start launches the loopback-only tiny model server for spec.ScopeKey(). It is
// idempotent per lease. A lease entry stopped by StopRuntime is restarted
// (fresh listener/endpoint) from the stored spec, keeping the deployment.
func (r *DevCPURuntime) Start(ctx context.Context, spec Spec) (Instance, error) {
	if err := spec.Validate(); err != nil {
		return Instance{}, err
	}
	r.mu.Lock()
	if existing, ok := r.servers[spec.ScopeKey()]; ok {
		if !existing.stopped {
			inst := Instance{LeaseID: spec.ScopeKey(), Endpoint: existing.endpoint}
			r.mu.Unlock()
			return inst, nil
		}
		// Stopped by StopRuntime: restart from the stored spec.
		srv := &http.Server{
			Handler:           devCPUHandler(existing.spec),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			r.mu.Unlock()
			return Instance{}, fmt.Errorf("dev-cpu: listen loopback: %w", err)
		}
		endpoint := "http://" + ln.Addr().String()
		existing.server = srv
		existing.listener = ln
		existing.endpoint = endpoint
		existing.stopped = false
		r.mu.Unlock()

		go func() { _ = srv.Serve(ln) }()
		return Instance{LeaseID: spec.ScopeKey(), Endpoint: endpoint}, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.mu.Unlock()
		return Instance{}, fmt.Errorf("dev-cpu: listen loopback: %w", err)
	}
	endpoint := "http://" + ln.Addr().String()
	srv := &http.Server{
		Handler:           devCPUHandler(spec),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ds := &devServer{server: srv, listener: ln, endpoint: endpoint, spec: spec}
	r.servers[spec.ScopeKey()] = ds
	r.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	return Instance{LeaseID: spec.ScopeKey(), Endpoint: endpoint}, nil
}

// Healthcheck GETs /health on the instance endpoint.
func (r *DevCPURuntime) Healthcheck(ctx context.Context, instance Instance) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(instance.Endpoint, "/")+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("dev-cpu: healthcheck status %d", resp.StatusCode)
	}
	return nil
}

// Stop shuts down the lease's dev server. Stopping an unknown/already-stopped
// instance is a no-op.
func (r *DevCPURuntime) Stop(ctx context.Context, instance Instance) error {
	r.mu.Lock()
	ds, ok := r.servers[instance.LeaseID]
	if ok {
		delete(r.servers, instance.LeaseID)
	}
	r.mu.Unlock()
	if !ok {
		return nil
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := ds.server.Shutdown(shutdownCtx); err != nil {
		_ = ds.listener.Close()
		return err
	}
	return nil
}

// StopRuntime stops the lease's dev server in place, keeping the deployment
// entry (stored spec) so StartRuntime can resume it (v1.2 C-1). Stopping an
// unknown or already-stopped instance is a no-op.
func (r *DevCPURuntime) StopRuntime(ctx context.Context, spec Spec, instance Instance) error {
	if spec.ScopeKey() != instance.LeaseID {
		return fmt.Errorf("%w: spec lease %q does not match instance lease %q", ErrInvalidSpec, spec.ScopeKey(), instance.LeaseID)
	}
	r.mu.Lock()
	ds, ok := r.servers[spec.ScopeKey()]
	shouldStop := ok && !ds.stopped
	if shouldStop {
		ds.stopped = true
	}
	r.mu.Unlock()
	if !shouldStop {
		return nil
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := ds.server.Shutdown(shutdownCtx); err != nil {
		_ = ds.listener.Close()
		return err
	}
	return nil
}

// StartRuntime resumes a runtime stopped by StopRuntime: it restarts the
// dev server from the stored spec and healthchecks it before returning
// (v1.2 C-1). An already-running lease returns its current instance without
// restarting; a lease with no entry (never deployed or fully wiped) is an
// error.
func (r *DevCPURuntime) StartRuntime(ctx context.Context, spec Spec, instance Instance) (Instance, error) {
	if spec.ScopeKey() != instance.LeaseID {
		return Instance{}, fmt.Errorf("%w: spec lease %q does not match instance lease %q", ErrInvalidSpec, spec.ScopeKey(), instance.LeaseID)
	}
	r.mu.Lock()
	ds, ok := r.servers[spec.ScopeKey()]
	if !ok {
		r.mu.Unlock()
		return Instance{}, fmt.Errorf("%w: no dev-cpu runtime state for lease %q", ErrInvalidSpec, spec.ScopeKey())
	}
	if !ds.stopped {
		inst := Instance{LeaseID: spec.ScopeKey(), Endpoint: ds.endpoint}
		r.mu.Unlock()
		return inst, nil
	}
	srv := &http.Server{
		Handler:           devCPUHandler(ds.spec),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.mu.Unlock()
		return Instance{}, fmt.Errorf("dev-cpu: listen loopback: %w", err)
	}
	endpoint := "http://" + ln.Addr().String()
	ds.server = srv
	ds.listener = ln
	ds.endpoint = endpoint
	ds.stopped = false
	r.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	inst := Instance{LeaseID: spec.ScopeKey(), Endpoint: endpoint}
	if err := r.Healthcheck(ctx, inst); err != nil {
		return Instance{}, fmt.Errorf("dev-cpu: resume healthcheck: %w", err)
	}
	return inst, nil
}

func devCPUHandler(spec Spec) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeDevJSON(w, http.StatusOK, struct {
			Status   string `json:"status"`
			Model    string `json:"model"`
			RecipeID string `json:"recipe_id"`
			Engine   string `json:"engine"`
			Quant    string `json:"quant"`
			CtxIn    int    `json:"ctx_in"`
			CtxOut   int    `json:"ctx_out"`
			LeaseID  string `json:"lease_id"`
		}{
			Status: "ok", Model: spec.Model, RecipeID: spec.RecipeID, Engine: spec.Engine,
			Quant: spec.Quant, CtxIn: spec.CtxIn, CtxOut: spec.CtxOut, LeaseID: spec.ScopeKey(),
		})
	})
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		writeDevJSON(w, http.StatusOK, struct {
			Object string `json:"object"`
			Data   []struct {
				ID      string `json:"id"`
				Object  string `json:"object"`
				OwnedBy string `json:"owned_by"`
			} `json:"data"`
		}{
			Object: "list",
			Data: []struct {
				ID      string `json:"id"`
				Object  string `json:"object"`
				OwnedBy string `json:"owned_by"`
			}{{ID: spec.Model, Object: "model", OwnedBy: "compute-lease-dev-cpu"}},
		})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, req *http.Request) {
		req.Body = http.MaxBytesReader(w, req.Body, 1<<20)
		var in struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			writeDevJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON request body"})
			return
		}
		promptChars := 0
		for _, msg := range in.Messages {
			promptChars += len(msg.Content)
		}
		promptTokens := promptChars / 4
		if promptTokens < 1 {
			promptTokens = 1
		}
		const reply = "dev-cpu ok"
		completionTokens := len(strings.Fields(reply))
		writeDevJSON(w, http.StatusOK, struct {
			ID      string `json:"id"`
			Object  string `json:"object"`
			Model   string `json:"model"`
			Choices []struct {
				Index   int `json:"index"`
				Message struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
				TotalTokens      int `json:"total_tokens"`
			} `json:"usage"`
		}{
			ID:     "chatcmpl-dev-" + spec.ScopeKey(),
			Object: "chat.completion",
			Model:  spec.Model,
			Choices: []struct {
				Index   int `json:"index"`
				Message struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			}{{
				Index: 0,
				Message: struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				}{Role: "assistant", Content: reply},
				FinishReason: "stop",
			}},
			Usage: struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
				TotalTokens      int `json:"total_tokens"`
			}{PromptTokens: promptTokens, CompletionTokens: completionTokens, TotalTokens: promptTokens + completionTokens},
		})
	})
	return mux
}

func writeDevJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
