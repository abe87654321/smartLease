package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/ql/compute-lease/internal/redact"
)

// Launcher starts an external process (satisfied by ExecLauncher; faked in
// tests).
type Launcher interface {
	Start(ctx context.Context, name string, args ...string) (Process, error)
}

// Process is a running child process supervised by Supervisor.
type Process interface {
	Wait() error
	Stop() error
	Kill() error
}

// ExecLauncher starts processes via os/exec without a shell.
type ExecLauncher struct {
	// Output receives frpc stdout/stderr lines after redaction. Nil discards
	// child output.
	Output io.Writer
}

// Start launches name with args.
func (l ExecLauncher) Start(_ context.Context, name string, args ...string) (Process, error) {
	cmd := exec.Command(name, args...)
	var out io.Writer = io.Discard
	if l.Output != nil {
		out = NewRedactingWriter(l.Output)
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("tunnel: start %s: %w", name, err)
	}
	return &execProcess{cmd: cmd}, nil
}

type execProcess struct {
	cmd *exec.Cmd
}

func (p *execProcess) Wait() error { return p.cmd.Wait() }

func (p *execProcess) Stop() error {
	if p.cmd.Process == nil {
		return nil
	}
	return terminateProcess(p.cmd.Process)
}

func (p *execProcess) Kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

// NewRedactingWriter wraps w with line-buffered redaction so child process
// logs can never persist secrets such as tokens or endpoint keys.
func NewRedactingWriter(w io.Writer) io.Writer {
	if w == nil {
		w = io.Discard
	}
	return &redactingWriter{w: w, maxLine: 64 << 10}
}

type redactingWriter struct {
	mu      sync.Mutex
	w       io.Writer
	buf     []byte
	maxLine int
}

func (r *redactingWriter) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	var firstErr error
	for {
		idx := -1
		for i, b := range r.buf {
			if b == '\n' {
				idx = i
				break
			}
		}
		if idx < 0 {
			if len(r.buf) > r.maxLine {
				if err := r.flushLocked(false); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			break
		}
		line := r.buf[:idx+1]
		if err := r.writeRedactedLocked(line); err != nil && firstErr == nil {
			firstErr = err
		}
		r.buf = append(r.buf[:0], r.buf[idx+1:]...)
	}
	return len(p), firstErr
}

func (r *redactingWriter) flushLocked(withNewline bool) error {
	if len(r.buf) == 0 {
		return nil
	}
	line := append([]byte(nil), r.buf...)
	r.buf = r.buf[:0]
	if withNewline {
		line = append(line, '\n')
	}
	return r.writeRedactedLocked(line)
}

func (r *redactingWriter) writeRedactedLocked(line []byte) error {
	redacted := redact.Redact(string(line))
	_, err := io.WriteString(r.w, redacted)
	return err
}

// SupervisorConfig configures the frpc process supervisor.
type SupervisorConfig struct {
	Binary     string // defaults to DefaultFRPCBinary ("frpc")
	ConfigPath string // absolute or relative path to the managed frpc JSON config
	Client     ClientConfig
	Launcher   Launcher // defaults to ExecLauncher{Output: nil}
	Logger     *slog.Logger
	// RestartBackoff is the initial delay before restarting frpc after an
	// unexpected exit; it doubles up to MaxRestartBackoff.
	RestartBackoff    time.Duration
	MaxRestartBackoff time.Duration
	// StableAfter resets the restart backoff after a process ran this long.
	StableAfter time.Duration
	// StopGrace bounds how long Stop is awaited before Kill.
	StopGrace time.Duration
}

// Supervisor writes the frpc config atomically and supervises frpc: it
// restarts the process with exponential backoff after unexpected exits, and
// restarts it immediately when UpdateLeases changes the desired proxies.
type Supervisor struct {
	cfg      SupervisorConfig
	launcher Launcher

	mu      sync.Mutex
	leases  []LeaseProxy
	running bool
	restart chan struct{}
}

// NewSupervisor validates cfg and prepares the supervisor. No file is written
// and no process is started until Run.
func NewSupervisor(cfg SupervisorConfig) (*Supervisor, error) {
	if strings.TrimSpace(cfg.ConfigPath) == "" {
		return nil, fmt.Errorf("%w: config path is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.Binary) == "" {
		cfg.Binary = DefaultFRPCBinary
	}
	if cfg.Launcher == nil {
		cfg.Launcher = ExecLauncher{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.RestartBackoff <= 0 {
		cfg.RestartBackoff = defaultRestartBackoff
	}
	if cfg.MaxRestartBackoff <= 0 {
		cfg.MaxRestartBackoff = defaultMaxRestartBackoff
	}
	if cfg.MaxRestartBackoff < cfg.RestartBackoff {
		cfg.MaxRestartBackoff = cfg.RestartBackoff
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = defaultStableAfter
	}
	if cfg.StopGrace <= 0 {
		cfg.StopGrace = defaultStopGrace
	}
	cfg.Client.Leases = append([]LeaseProxy(nil), cfg.Client.Leases...)
	if _, err := BuildClientConfig(cfg.Client); err != nil {
		return nil, err
	}
	return &Supervisor{
		cfg:      cfg,
		launcher: cfg.Launcher,
		leases:   cfg.Client.Leases,
		restart:  make(chan struct{}, 1),
	}, nil
}

// UpdateLeases validates and installs a new proxy set. If Run is active the
// supervisor restarts frpc with the rewritten config.
func (s *Supervisor) UpdateLeases(leases []LeaseProxy) error {
	next := append([]LeaseProxy(nil), leases...)
	cfg := s.cfg.Client
	cfg.Leases = next
	if _, err := BuildClientConfig(cfg); err != nil {
		return err
	}
	s.mu.Lock()
	s.leases = next
	running := s.running
	s.mu.Unlock()
	if running {
		select {
		case s.restart <- struct{}{}:
		default:
		}
	}
	return nil
}

func (s *Supervisor) currentLeases() []LeaseProxy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]LeaseProxy(nil), s.leases...)
}

// Run writes the frpc config and supervises frpc until ctx is cancelled. A
// start failure or config write failure returns an error; an unexpected child
// exit is retried with backoff.
func (s *Supervisor) Run(ctx context.Context) error {
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()
	backoff := s.cfg.RestartBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}
		cfg := s.cfg.Client
		cfg.Leases = s.currentLeases()
		if err := WriteClientConfig(s.cfg.ConfigPath, cfg); err != nil {
			return err
		}
		startedAt := time.Now()
		proc, err := s.launcher.Start(ctx, s.cfg.Binary, "-c", s.cfg.ConfigPath)
		if err != nil {
			return err
		}
		waitCh := make(chan error, 1)
		go func() { waitCh <- proc.Wait() }()

		restarting := false
		var waitErr error
		select {
		case waitErr = <-waitCh:
		case <-s.restart:
			restarting = true
			s.stopProcess(proc, waitCh)
		case <-ctx.Done():
			s.stopProcess(proc, waitCh)
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		if restarting {
			backoff = s.cfg.RestartBackoff
			continue
		}
		if time.Since(startedAt) >= s.cfg.StableAfter {
			backoff = s.cfg.RestartBackoff
		}
		s.cfg.Logger.Warn("frpc exited; restarting", "error", formatProcessErr(waitErr), "backoff", backoff.String())
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-s.restart:
			timer.Stop()
			backoff = s.cfg.RestartBackoff
		case <-timer.C:
		}
		backoff *= 2
		if backoff > s.cfg.MaxRestartBackoff {
			backoff = s.cfg.MaxRestartBackoff
		}
	}
}

func (s *Supervisor) stopProcess(proc Process, waitCh <-chan error) {
	_ = proc.Stop()
	timer := time.NewTimer(s.cfg.StopGrace)
	defer timer.Stop()
	select {
	case <-waitCh:
		return
	case <-timer.C:
		_ = proc.Kill()
		select {
		case <-waitCh:
		case <-time.After(time.Second):
		}
	}
}

func formatProcessErr(err error) string {
	if err == nil {
		return "exit status 0"
	}
	return err.Error()
}

var errProcessNotRunning = errors.New("tunnel: process not running")
