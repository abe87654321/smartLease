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
// (v1.2 C-1). When the in-memory state has been lost (nodeagent process
// restart) but the container still exists on the daemon, Start recovers it
// (docker start for a stopped one, docker unpause for a paused one, endpoint
// re-read for a running one) instead of colliding with its name (v1.2 B0-07
// fix round 2); a daemon inspect that fails for any reason other than
// "no such container" fails closed (v1.2 B0-07 fix round 3, N3).
func (r *DockerRuntime) Start(ctx context.Context, spec Spec) (Instance, error) {
	if err := spec.Validate(); err != nil {
		return Instance{}, err
	}
	r.mu.Lock()
	if existing, ok := r.containers[spec.ScopeKey()]; ok {
		if !existing.stopped {
			inst := Instance{LeaseID: spec.ScopeKey(), Endpoint: existing.endpoint}
			r.mu.Unlock()
			return inst, nil
		}
		name, endpoint := existing.name, existing.endpoint
		existing.stopped = false
		r.mu.Unlock()
		if _, err := r.runner.Run(ctx, r.binary, "start", name); err != nil {
			return Instance{}, fmt.Errorf("docker start: %w", err)
		}
		return Instance{LeaseID: spec.ScopeKey(), Endpoint: endpoint}, nil
	}
	r.mu.Unlock()

	// v1.2 B0-07 fix round 2: after a nodeagent process restart the in-memory
	// map is empty but the lease's container (no --rm: it survives a
	// suspend-time docker stop) may still exist on the daemon. Recover it
	// before docker run, which would otherwise fail with a container-name
	// conflict and leave a resumed lease unable to serve (the
	// restart-during-suspension liveness gap).
	if inst, ok, err := r.recoverContainer(ctx, spec); err != nil {
		return Instance{}, err
	} else if ok {
		return inst, nil
	}

	port, err := freeLoopbackPort()
	if err != nil {
		return Instance{}, err
	}
	name := containerName(spec.ScopeKey())
	args := dockerRunArgs(name, r.image, spec, port)
	if _, err := r.runner.Run(ctx, r.binary, args...); err != nil {
		return Instance{}, fmt.Errorf("docker run: %w", err)
	}
	endpoint := "http://127.0.0.1:" + strconv.Itoa(port)
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.containers[spec.ScopeKey()]; ok {
		return Instance{LeaseID: spec.ScopeKey(), Endpoint: existing.endpoint}, nil
	}
	r.containers[spec.ScopeKey()] = &dockerContainer{name: name, endpoint: endpoint}
	return Instance{LeaseID: spec.ScopeKey(), Endpoint: endpoint}, nil
}

// recoverContainer looks up spec's container on the docker daemon and
// resumes it when it exists, recovering the published loopback endpoint. It
// returns ok=false only when the daemon explicitly reports no such
// container, so the caller falls back to a fresh docker run; any other
// inspect failure (transient daemon outage, ...) fails closed instead of
// racing a fresh run over a container that may exist (v1.2 B0-07 fix round
// 3, N3). Unknown container states fail closed too: a half-dead container
// is surfaced as an error rather than raced by docker start/run.
func (r *DockerRuntime) recoverContainer(ctx context.Context, spec Spec) (Instance, bool, error) {
	name := containerName(spec.ScopeKey())
	out, err := r.runner.Run(ctx, r.binary, "inspect", "--format", "{{.State.Status}}", name)
	if err != nil {
		if !isNoSuchObject(string(out)) {
			return Instance{}, false, fmt.Errorf("docker inspect: cannot determine state of container %s: %w (output: %q)", name, err, strings.TrimSpace(string(out)))
		}
		return Instance{}, false, nil // no such container on the daemon
	}
	switch strings.TrimSpace(string(out)) {
	case "running":
		// nothing to do; re-read the endpoint
	case "exited", "created":
		if _, err := r.runner.Run(ctx, r.binary, "start", name); err != nil {
			return Instance{}, false, fmt.Errorf("docker start: %w", err)
		}
	case "paused":
		// docker unpause, not docker start: some daemon versions reject
		// docker start on a paused container (v1.2 B0-07 fix round 3, N3).
		if _, err := r.runner.Run(ctx, r.binary, "unpause", name); err != nil {
			return Instance{}, false, fmt.Errorf("docker unpause: %w", err)
		}
	default:
		return Instance{}, false, fmt.Errorf("docker: container %s is in unexpected state %q; refusing to start over it", name, strings.TrimSpace(string(out)))
	}
	port, err := r.publishedPort(ctx, name)
	if err != nil {
		return Instance{}, false, err
	}
	endpoint := "http://127.0.0.1:" + port
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.containers[spec.ScopeKey()]; ok {
		existing.stopped = false
		return Instance{LeaseID: spec.ScopeKey(), Endpoint: existing.endpoint}, true, nil
	}
	r.containers[spec.ScopeKey()] = &dockerContainer{name: name, endpoint: endpoint}
	return Instance{LeaseID: spec.ScopeKey(), Endpoint: endpoint}, true, nil
}

// publishedPort reads the host port the container's 8000/tcp binding maps to.
// The binding is read from HostConfig (stable across stop/start; a stopped
// container's NetworkSettings may not carry it yet) and validated as a port.
func (r *DockerRuntime) publishedPort(ctx context.Context, name string) (string, error) {
	const portFormat = `{{(index (index .HostConfig.PortBindings "8000/tcp") 0).HostPort}}`
	out, err := r.runner.Run(ctx, r.binary, "inspect", "--format", portFormat, name)
	if err != nil {
		return "", fmt.Errorf("docker inspect port: %w", err)
	}
	port := strings.TrimSpace(string(out))
	if _, perr := strconv.Atoi(port); perr != nil {
		return "", fmt.Errorf("docker: container %s has no valid 8000/tcp host port binding (%q)", name, port)
	}
	return port, nil
}

// isNoSuchObject reports whether a docker CLI failure is the daemon's
// explicit "container does not exist" answer, as opposed to a transient
// error such as a daemon outage. The docker CLI prints "Error: No such
// object: <name>" (or "No such container: <name>" on older releases) to
// stderr with a non-zero exit; CommandRunner returns that text as combined
// output alongside the non-nil error.
func isNoSuchObject(output string) bool {
	return strings.Contains(output, "No such object") || strings.Contains(output, "No such container")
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
	if spec.ScopeKey() != instance.LeaseID {
		return fmt.Errorf("%w: spec lease %q does not match instance lease %q", ErrInvalidSpec, spec.ScopeKey(), instance.LeaseID)
	}
	r.mu.Lock()
	c, ok := r.containers[spec.ScopeKey()]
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

// SweepOrphans removes compute-lease containers on the daemon whose lease_id
// label is not in keep (e.g. containers left behind when the nodeagent
// process died before releasing a terminated lease, or after the control
// plane reassigned the node). It implements the optional OrphanSweeper
// capability. A failed `docker ps` is returned as an error (the caller
// retries on a later tick); a failed `docker rm -f` for one container is
// collected while the remaining orphans are still removed. In-memory state
// for removed containers is dropped; kept containers are untouched so a
// subsequent Start can recover them.
func (r *DockerRuntime) SweepOrphans(ctx context.Context, keep []string) ([]string, error) {
	kept := make(map[string]struct{}, len(keep))
	for _, id := range keep {
		kept[id] = struct{}{}
	}
	out, err := r.runner.Run(ctx, r.binary, "ps", "-a",
		"--filter", "label=compute-lease.lease_id",
		"--format", `{{.ID}} {{.Label "compute-lease.lease_id"}}`)
	if err != nil {
		return nil, fmt.Errorf("docker ps: %w", err)
	}
	var removed []string
	var errs []error
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		id := fields[0]
		leaseID := ""
		if len(fields) > 1 {
			leaseID = fields[1]
		}
		if _, ok := kept[leaseID]; ok {
			continue
		}
		if _, err := r.runner.Run(ctx, r.binary, "rm", "-f", id); err != nil {
			errs = append(errs, fmt.Errorf("docker rm -f %s (lease %s): %w", id, leaseID, err))
			continue
		}
		if leaseID != "" {
			r.mu.Lock()
			delete(r.containers, leaseID)
			r.mu.Unlock()
			removed = append(removed, leaseID)
		} else {
			removed = append(removed, id)
		}
	}
	return removed, errors.Join(errs...)
}

// StartRuntime resumes a container stopped by StopRuntime (docker start on
// the original published port); the supervisor healthchecks the returned
// instance with its bounded poll before the lease is served again (v1.2
// C-1). An already-running lease returns its current instance without extra
// commands; a lease with no entry (never deployed or force-removed) is an
// error.
func (r *DockerRuntime) StartRuntime(ctx context.Context, spec Spec, instance Instance) (Instance, error) {
	if spec.ScopeKey() != instance.LeaseID {
		return Instance{}, fmt.Errorf("%w: spec lease %q does not match instance lease %q", ErrInvalidSpec, spec.ScopeKey(), instance.LeaseID)
	}
	r.mu.Lock()
	_, ok := r.containers[spec.ScopeKey()]
	r.mu.Unlock()
	if !ok {
		return Instance{}, fmt.Errorf("%w: no docker runtime state for lease %q", ErrInvalidSpec, spec.ScopeKey())
	}
	return r.Start(ctx, spec)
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
		"--label", "compute-lease.lease_id=" + spec.ScopeKey(),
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
