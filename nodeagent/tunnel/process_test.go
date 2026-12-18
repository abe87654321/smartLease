package tunnel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/tunnel"
)

type fakeStart struct {
	name string
	args []string
	proc *fakeProcess
}

type fakeLauncher struct {
	mu       sync.Mutex
	starts   []fakeStart
	startErr error
	started  chan struct{}
}

func newFakeLauncher() *fakeLauncher {
	return &fakeLauncher{started: make(chan struct{}, 16)}
}

func (l *fakeLauncher) Start(_ context.Context, name string, args ...string) (tunnel.Process, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.startErr != nil {
		return nil, l.startErr
	}
	p := newFakeProcess()
	l.starts = append(l.starts, fakeStart{name: name, args: append([]string(nil), args...), proc: p})
	l.started <- struct{}{}
	return p, nil
}

func (l *fakeLauncher) waitStart(t *testing.T) fakeStart {
	t.Helper()
	select {
	case <-l.started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for frpc start")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.starts[len(l.starts)-1]
}

func (l *fakeLauncher) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.starts)
}

type fakeProcess struct {
	waitCh   chan error
	stopCh   chan struct{}
	stopOnce sync.Once
	stopCnt  chan struct{}
}

func newFakeProcess() *fakeProcess {
	return &fakeProcess{
		waitCh:  make(chan error, 1),
		stopCh:  make(chan struct{}),
		stopCnt: make(chan struct{}, 4),
	}
}

func (p *fakeProcess) Wait() error {
	select {
	case err := <-p.waitCh:
		return err
	case <-p.stopCh:
		return nil
	}
}

func (p *fakeProcess) Stop() error {
	p.stopOnce.Do(func() {
		close(p.stopCh)
		p.stopCnt <- struct{}{}
	})
	return nil
}

func (p *fakeProcess) Kill() error { return p.Stop() }

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestSupervisorWritesConfigRunsAndRestarts(t *testing.T) {
	cfg := validClientConfig(t)
	cfgPath := filepath.Join(t.TempDir(), "frpc.json")
	launcher := newFakeLauncher()
	sup, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{
		Binary:            "frpc-test",
		ConfigPath:        cfgPath,
		Client:            cfg,
		Launcher:          launcher,
		Logger:            discardLogger(),
		RestartBackoff:    5 * time.Millisecond,
		MaxRestartBackoff: 20 * time.Millisecond,
		StableAfter:       time.Hour,
		StopGrace:         50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- sup.Run(ctx) }()

	start1 := launcher.waitStart(t)
	if start1.name != "frpc-test" || len(start1.args) != 2 || start1.args[0] != "-c" || start1.args[1] != cfgPath {
		t.Fatalf("frpc invocation = %q %v", start1.name, start1.args)
	}
	assertConfigProxy(t, cfgPath, "ls-ab12.cn-gd.ep.ql.example")

	// Updating leases rewrites the config and restarts frpc.
	next := cfg.Leases[0]
	next.LeaseID = "ls_CD34"
	next.LocalPort = 9443
	if err := sup.UpdateLeases([]tunnel.LeaseProxy{next}); err != nil {
		t.Fatalf("UpdateLeases: %v", err)
	}
	start2 := launcher.waitStart(t)
	if start2.proc == start1.proc {
		t.Fatal("UpdateLeases did not restart frpc")
	}
	select {
	case <-start1.proc.stopCnt:
	case <-time.After(2 * time.Second):
		t.Fatal("old frpc process was not stopped on update")
	}
	assertConfigProxy(t, cfgPath, "ls-cd34.cn-gd.ep.ql.example")

	// An unexpected exit is restarted with backoff.
	start2.proc.waitCh <- errors.New("connection lost")
	start3 := launcher.waitStart(t)
	if start3.proc == start2.proc {
		t.Fatal("unexpected exit did not restart frpc")
	}
	if got := launcher.count(); got != 3 {
		t.Fatalf("start count = %d, want 3", got)
	}

	// Cancelling the context stops the child and returns cleanly.
	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run returned error after cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	select {
	case <-start3.proc.stopCnt:
	case <-time.After(2 * time.Second):
		t.Fatal("frpc process was not stopped after cancel")
	}
	before := launcher.count()
	time.Sleep(30 * time.Millisecond)
	if after := launcher.count(); after != before {
		t.Fatalf("supervisor restarted after cancel: %d -> %d", before, after)
	}
}

func assertConfigProxy(t *testing.T, path, domain string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var doc struct {
		Proxies []struct {
			CustomDomains []string `json:"customDomains"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	if len(doc.Proxies) != 1 || len(doc.Proxies[0].CustomDomains) != 1 || doc.Proxies[0].CustomDomains[0] != domain {
		t.Fatalf("config proxies = %+v, want domain %s", doc.Proxies, domain)
	}
}

func TestSupervisorStartFailureAndValidation(t *testing.T) {
	cfg := validClientConfig(t)
	cfgPath := filepath.Join(t.TempDir(), "frpc.json")
	launcher := newFakeLauncher()
	launcher.startErr = errors.New("frpc missing")
	sup, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{
		ConfigPath: cfgPath, Client: cfg, Launcher: launcher, Logger: discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	if err := sup.Run(context.Background()); err == nil {
		t.Fatal("Run succeeded despite launcher start failure")
	}

	badConfig := cfg
	badConfig.TrustedCAFile = ""
	badConfig.UseSystemCA = false
	if _, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{ConfigPath: cfgPath, Client: badConfig, Launcher: launcher}); !errors.Is(err, tunnel.ErrInvalidConfig) {
		t.Fatalf("invalid client config error = %v", err)
	}
	if _, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{ConfigPath: "", Client: cfg, Launcher: launcher}); !errors.Is(err, tunnel.ErrInvalidConfig) {
		t.Fatalf("empty config path error = %v", err)
	}
	if _, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{ConfigPath: cfgPath, Client: cfg, Launcher: launcher}); err != nil {
		t.Fatalf("valid supervisor rejected: %v", err)
	}
	if err := sup.UpdateLeases([]tunnel.LeaseProxy{{LeaseID: "ls_X", Region: "unknown", LocalPort: 1}}); !errors.Is(err, tunnel.ErrInvalidConfig) {
		t.Fatalf("invalid lease update error = %v", err)
	}
}

func TestSupervisorUpdateLeasesBeforeRun(t *testing.T) {
	cfg := validClientConfig(t)
	cfgPath := filepath.Join(t.TempDir(), "frpc.json")
	launcher := newFakeLauncher()
	sup, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{
		ConfigPath: cfgPath, Client: cfg, Launcher: launcher, Logger: discardLogger(),
		RestartBackoff: 5 * time.Millisecond, StopGrace: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	next := cfg.Leases[0]
	next.LeaseID = "ls_UPFRONT"
	next.LocalPort = 9443
	if err := sup.UpdateLeases([]tunnel.LeaseProxy{next}); err != nil {
		t.Fatalf("UpdateLeases before Run: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- sup.Run(ctx) }()
	start := launcher.waitStart(t)
	assertConfigProxy(t, cfgPath, "ls-upfront.cn-gd.ep.ql.example")
	cancel()
	select {
	case <-start.proc.stopCnt:
	case <-time.After(2 * time.Second):
		t.Fatal("process not stopped after cancel")
	}
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after cancel")
	}
}

// TestTunnelRedactHelperProcess is a subprocess helper for
// TestExecLauncherRedactsChildOutput.
func TestTunnelRedactHelperProcess(t *testing.T) {
	if os.Getenv("TUNNEL_REDACT_HELPER") != "1" {
		return
	}
	fmt.Println("child Authorization: Bearer qlk_cn-gd_child_secret_key")
	fmt.Println("child token=childsupersecretvalue")
	os.Exit(0)
}

func TestExecLauncherRedactsChildOutput(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("TUNNEL_REDACT_HELPER", "1")
	var out bytes.Buffer
	launcher := tunnel.ExecLauncher{Output: &out}
	proc, err := launcher.Start(context.Background(), exe, "-test.run=^TestTunnelRedactHelperProcess$")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := proc.Wait(); err != nil {
		t.Fatalf("child wait: %v", err)
	}
	got := out.String()
	if stringsContainsAny(got, "qlk_cn-gd_child_secret_key", "childsupersecretvalue") {
		t.Fatalf("ExecLauncher child output leaked secret: %q", got)
	}
	if !bytes.Contains(out.Bytes(), []byte("[REDACTED]")) {
		t.Fatalf("ExecLauncher child output was not captured/redacted: %q", got)
	}
}

func TestRedactingWriterScrubsSecrets(t *testing.T) {
	var out bytes.Buffer
	w := tunnel.NewRedactingWriter(&out)
	_, _ = w.Write([]byte("frpc started Authorization: Bearer qlk_cn-gd_secret_key\n"))
	_, _ = w.Write([]byte("next line token=supersecretvalue\n"))
	if got := out.String(); stringsContainsAny(got, "qlk_cn-gd_secret_key", "supersecretvalue") {
		t.Fatalf("redacting writer leaked secret: %q", got)
	}
}

func stringsContainsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if len(n) > 0 && bytes.Contains([]byte(s), []byte(n)) {
			return true
		}
	}
	return false
}
