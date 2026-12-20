package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CommandRunner runs an external command (satisfied by ExecRunner; faked in
// tests).
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs commands via os/exec without a shell.
type ExecRunner struct{}

// Run executes name with args and returns combined output.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// DockerConfig configures the vLLM container runtime.
type DockerConfig struct {
	Runner CommandRunner
	// Binary is the docker CLI binary; defaults to "docker".
	Binary string
	// Image is the vLLM image to pull and run; required.
	Image string
	// Client is used for /health probes; defaults to a 2s-timeout client.
	Client *http.Client
}

// DockerRuntime manages a vLLM container per lease through the docker CLI.
// The container's inference port is published on 127.0.0.1 only, matching the
// node security baseline (DESIGN.md §9.2).
type DockerRuntime struct {
	runner CommandRunner
	binary string
	image  string
	client *http.Client

	mu         sync.Mutex
	containers map[string]*dockerContainer
}

type dockerContainer struct {
	name     string
	endpoint string
	// stopped (v1.2 C-1) marks a container stopped by StopRuntime; Start /
	// StartRuntime resume it with docker start, full Stop force-removes it.
	stopped bool
}

// NewDockerRuntime validates cfg and builds the container runtime.
func NewDockerRuntime(cfg DockerConfig) (*DockerRuntime, error) {
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, errors.New("supervisor: docker image is required")
	}
	runner := cfg.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	binary := strings.TrimSpace(cfg.Binary)
	if binary == "" {
		binary = "docker"
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	return &DockerRuntime{
		runner:     runner,
		binary:     binary,
		image:      cfg.Image,
		client:     client,
		containers: make(map[string]*dockerContainer),
	}, nil
}

// Pull pulls the configured vLLM image.
func (r *DockerRuntime) Pull(ctx context.Context, spec Spec) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	if _, err := r.runner.Run(ctx, r.binary, "pull", r.image); err != nil {
		return fmt.Errorf("docker pull: %w", err)
	}
	return nil
}

// Start launches one detached vLLM container for the lease, publishing its
// port on 127.0.0.1 only. Start is idempotent per lease. A container stopped
// by StopRuntime is resumed with docker start on its original published port
// (v1.2 C-1).
func (r *DockerRuntime) Start(ctx context.Context, spec Spec) (Instance, error) {
	if err := spec.Validate(); err != nil {
		return Instance{}, err
	}
	r.mu.Lock()
	if existing, ok := r.containers[spec.LeaseID]; ok {
		if !existing.stopped {
			inst := Instance{LeaseID: spec.LeaseID, Endpoint: existing.endpoint}
			r.mu.Unlock()
			return inst, nil
		}
		name, endpoint := existing.name, existing.endpoint
		existing.stopped = false
		r.mu.Unlock()
		if _, err := r.runner.Run(ctx, r.binary, "start", name); err != nil {
			return Instance{}, fmt.Errorf("docker start: %w", err)
		}
		return Instance{LeaseID: spec.LeaseID, Endpoint: endpoint}, nil
	}
	r.mu.Unlock()

	port, err := freeLoopbackPort()
	if err != nil {
		return Instance{}, err
	}
	name := containerName(spec.LeaseID)
	args := dockerRunArgs(name, r.image, spec, port)
	if _, err := r.runner.Run(ctx, r.binary, args...); err != nil {
		return Instance{}, fmt.Errorf("docker run: %w", err)
	}
	endpoint := "http://127.0.0.1:" + strconv.Itoa(port)
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.containers[spec.LeaseID]; ok {
		return Instance{LeaseID: spec.LeaseID, Endpoint: existing.endpoint}, nil
	}
	r.containers[spec.LeaseID] = &dockerContainer{name: name, endpoint: endpoint}
	return Instance{LeaseID: spec.LeaseID, Endpoint: endpoint}, nil
}

// Healthcheck GETs /health on the published loopback endpoint.
func (r *DockerRuntime) Healthcheck(ctx context.Context, instance Instance) error {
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
		return fmt.Errorf("docker runtime: healthcheck status %d", resp.StatusCode)
	}
	return nil
}

// Stop force-removes the lease's container. Stopping an unknown/already-stopped
// instance is a no-op.
func (r *DockerRuntime) Stop(ctx context.Context, instance Instance) error {
	r.mu.Lock()
	c, ok := r.containers[instance.LeaseID]
	if ok {
		delete(r.containers, instance.LeaseID)
	}
	r.mu.Unlock()
	if !ok {
		return nil
	}
	if _, err := r.runner.Run(ctx, r.binary, "rm", "-f", c.name); err != nil {
		return fmt.Errorf("docker rm: %w", err)
	}
	return nil
}

// StopRuntime stops the lease's container in place (docker stop), keeping it
// so StartRuntime can resume it without a fresh pull (v1.2 C-1). Stopping an
// unknown or already-stopped instance is a no-op.
func (r *DockerRuntime) StopRuntime(ctx context.Context, spec Spec, instance Instance) error {
	if spec.LeaseID != instance.LeaseID {
		return fmt.Errorf("%w: spec lease %q does not match instance lease %q", ErrInvalidSpec, spec.LeaseID, instance.LeaseID)
	}
	r.mu.Lock()
	c, ok := r.containers[spec.LeaseID]
	shouldStop := ok && !c.stopped
	if shouldStop {
		c.stopped = true
	}
	r.mu.Unlock()
	if !shouldStop {
		return nil
	}
	if _, err := r.runner.Run(ctx, r.binary, "stop", c.name); err != nil {
		return fmt.Errorf("docker stop: %w", err)
	}
	return nil
}

// StartRuntime resumes a container stopped by StopRuntime (docker start on
// the original published port) and healthchecks it before the lease is
// served again (v1.2 C-1). An already-running lease returns its current
// instance without extra commands; a lease with no entry (never deployed or
// force-removed) is an error.
func (r *DockerRuntime) StartRuntime(ctx context.Context, spec Spec, instance Instance) (Instance, error) {
	if spec.LeaseID != instance.LeaseID {
		return Instance{}, fmt.Errorf("%w: spec lease %q does not match instance lease %q", ErrInvalidSpec, spec.LeaseID, instance.LeaseID)
	}
	r.mu.Lock()
	_, ok := r.containers[spec.LeaseID]
	r.mu.Unlock()
	if !ok {
		return Instance{}, fmt.Errorf("%w: no docker runtime state for lease %q", ErrInvalidSpec, spec.LeaseID)
	}
	inst, err := r.Start(ctx, spec)
	if err != nil {
		return Instance{}, err
	}
	if err := r.Healthcheck(ctx, inst); err != nil {
		return Instance{}, fmt.Errorf("docker runtime: resume healthcheck: %w", err)
	}
	return inst, nil
}

func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("supervisor: allocate loopback port: %w", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func containerName(leaseID string) string {
	var b strings.Builder
	b.WriteString("ql-")
	for _, ch := range strings.ToLower(leaseID) {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '_', ch == '-', ch == '.':
			b.WriteRune(ch)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

func dockerRunArgs(name, image string, spec Spec, port int) []string {
	// No --rm: a suspended lease's container is stopped (docker stop) and
	// must survive so it can be resumed without a fresh pull (v1.2 C-1).
	// Tearing it down is Stop's explicit docker rm -f.
	return []string{
		"run", "-d",
		"--name", name,
		"--label", "compute-lease.lease_id=" + spec.LeaseID,
		"--label", "compute-lease.recipe_id=" + spec.RecipeID,
		"--label", "compute-lease.contract_id=" + spec.ContractID,
		"-p", "127.0.0.1:" + strconv.Itoa(port) + ":8000",
		image,
		"--model", spec.Model,
		"--served-model-name", spec.Model,
		"--max-model-len", strconv.Itoa(spec.CtxIn),
		"--host", "0.0.0.0",
		"--port", "8000",
	}
}
