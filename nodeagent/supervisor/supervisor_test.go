package supervisor_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/supervisor"
)

func testSpec(leaseID string) supervisor.Spec {
	return supervisor.Spec{
		LeaseID:      leaseID,
		ContractID:   "ct_" + leaseID,
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
		NodeID:       "nd_1",
		Region:       "cn-gd",
		RecipeID:     "rc-12",
		Model:        "DeepSeek-V4.1-Flash",
		Quant:        "fp8",
		Engine:       "vllm",
		CtxIn:        100000,
		CtxOut:       4096,
	}
}

type recordingRuntime struct {
	mu              sync.Mutex
	calls           []string
	startErr        error
	pullErr         error
	healthErr       error
	stopCalls       int
	instance        supervisor.Instance
	healthChecks    int
	stopRuntimeErr  error
	startRuntimeErr error
}

func (r *recordingRuntime) Pull(_ context.Context, spec supervisor.Spec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "pull:"+spec.RecipeID)
	return r.pullErr
}

func (r *recordingRuntime) Start(_ context.Context, spec supervisor.Spec) (supervisor.Instance, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "start:"+spec.LeaseID)
	if r.startErr != nil {
		return supervisor.Instance{}, r.startErr
	}
	r.instance = supervisor.Instance{LeaseID: spec.LeaseID, Endpoint: "http://127.0.0.1:18000"}
	return r.instance, nil
}

func (r *recordingRuntime) Healthcheck(_ context.Context, inst supervisor.Instance) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "healthcheck:"+inst.LeaseID)
	r.healthChecks++
	return r.healthErr
}

func (r *recordingRuntime) Stop(_ context.Context, inst supervisor.Instance) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "stop:"+inst.LeaseID)
	r.stopCalls++
	return nil
}

func (r *recordingRuntime) StopRuntime(_ context.Context, _ supervisor.Spec, inst supervisor.Instance) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "stop_runtime:"+inst.LeaseID)
	return r.stopRuntimeErr
}

func (r *recordingRuntime) StartRuntime(_ context.Context, _ supervisor.Spec, inst supervisor.Instance) (supervisor.Instance, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "start_runtime:"+inst.LeaseID)
	return r.instance, r.startRuntimeErr
}

type recordingReporter struct {
	mu     sync.Mutex
	stages []supervisor.Stage
	err    error
}

func (r *recordingReporter) ReportStage(_ context.Context, leaseID string, stage supervisor.Stage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.stages = append(r.stages, stage)
	return nil
}

func TestDeployReportsStagesInOrderAndStartsRuntime(t *testing.T) {
	rt := &recordingRuntime{}
	rep := &recordingReporter{}
	sup, err := supervisor.New(rt, rep)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	inst, err := sup.Deploy(context.Background(), testSpec("ls_1"))
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if inst.LeaseID != "ls_1" || inst.Endpoint == "" {
		t.Fatalf("instance = %+v", inst)
	}
	wantStages := []supervisor.Stage{
		supervisor.StageScheduling,
		supervisor.StagePulling,
		supervisor.StageHealthcheck,
		supervisor.StageReady,
	}
	if len(rep.stages) != len(wantStages) {
		t.Fatalf("stages = %v, want %v", rep.stages, wantStages)
	}
	for i := range wantStages {
		if rep.stages[i] != wantStages[i] {
			t.Fatalf("stages[%d] = %q, want %q (all=%v)", i, rep.stages[i], wantStages[i], rep.stages)
		}
	}
	wantCalls := []string{"pull:rc-12", "start:ls_1", "healthcheck:ls_1"}
	if len(rt.calls) != len(wantCalls) {
		t.Fatalf("runtime calls = %v, want %v", rt.calls, wantCalls)
	}
	for i := range wantCalls {
		if rt.calls[i] != wantCalls[i] {
			t.Fatalf("runtime calls[%d] = %q, want %q", i, rt.calls[i], wantCalls[i])
		}
	}
}

func TestDeployStopsOnRuntimeFailureWithoutReadyStage(t *testing.T) {
	rt := &recordingRuntime{healthErr: errors.New("healthcheck failed")}
	rep := &recordingReporter{}
	sup, err := supervisor.New(rt, rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sup.Deploy(context.Background(), testSpec("ls_1")); err == nil {
		t.Fatal("Deploy succeeded despite healthcheck failure")
	}
	for _, stage := range rep.stages {
		if stage == supervisor.StageReady {
			t.Fatalf("ready stage reported after failure: %v", rep.stages)
		}
	}
	if rt.stopCalls != 1 {
		t.Fatalf("stop calls = %d, want 1 after failed healthcheck", rt.stopCalls)
	}

	rtPull := &recordingRuntime{pullErr: errors.New("pull failed")}
	repPull := &recordingReporter{}
	supPull, _ := supervisor.New(rtPull, repPull)
	if _, err := supPull.Deploy(context.Background(), testSpec("ls_2")); err == nil {
		t.Fatal("Deploy succeeded despite pull failure")
	}
	if len(repPull.stages) != 2 || repPull.stages[0] != supervisor.StageScheduling || repPull.stages[1] != supervisor.StagePulling {
		t.Fatalf("stages after pull failure = %v, want scheduling,pulling", repPull.stages)
	}
	if rtPull.stopCalls != 0 {
		t.Fatalf("stop calls after pull failure = %d, want 0", rtPull.stopCalls)
	}
}

func TestDeployValidatesSpecAndReporterFailure(t *testing.T) {
	rt := &recordingRuntime{}
	rep := &recordingReporter{}
	sup, err := supervisor.New(rt, rep)
	if err != nil {
		t.Fatal(err)
	}
	bad := testSpec("ls_1")
	bad.LeaseID = ""
	if _, err := sup.Deploy(context.Background(), bad); !errors.Is(err, supervisor.ErrInvalidSpec) {
		t.Fatalf("Deploy empty lease err = %v, want ErrInvalidSpec", err)
	}
	bad = testSpec("ls_1")
	bad.RecipeID = ""
	if _, err := sup.Deploy(context.Background(), bad); !errors.Is(err, supervisor.ErrInvalidSpec) {
		t.Fatalf("Deploy empty recipe err = %v, want ErrInvalidSpec", err)
	}
	if _, err := supervisor.New(nil, rep); err == nil {
		t.Fatal("New accepted nil runtime")
	}
	if _, err := supervisor.New(rt, nil); err == nil {
		t.Fatal("New accepted nil reporter")
	}

	repErr := &recordingReporter{err: errors.New("control channel down")}
	supErr, _ := supervisor.New(&recordingRuntime{}, repErr)
	if _, err := supErr.Deploy(context.Background(), testSpec("ls_1")); err == nil {
		t.Fatal("Deploy succeeded despite reporter failure")
	}
}

type fakeCommandRunner struct {
	mu    sync.Mutex
	calls [][]string
	err   error
	// respond, when set, supplies the per-call output (call[0] is the binary
	// name, call[1] the subcommand). When nil, calls succeed with "ok" —
	// except `inspect`, which fails like a real daemon with no such container.
	respond func(call []string) ([]byte, error)
}

func (r *fakeCommandRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	if r.err != nil {
		return nil, r.err
	}
	if r.respond != nil {
		return r.respond(call)
	}
	if len(args) > 0 && args[0] == "inspect" {
		return nil, errors.New("no such container")
	}
	return []byte("ok"), nil
}

func TestDockerRuntimeBuildsContainerLifecycleCommands(t *testing.T) {
	if _, err := supervisor.NewDockerRuntime(supervisor.DockerConfig{}); err == nil {
		t.Fatal("NewDockerRuntime accepted empty config")
	}
	runner := &fakeCommandRunner{}
	rt, err := supervisor.NewDockerRuntime(supervisor.DockerConfig{
		Runner: runner, Image: "vllm/vllm-openai:test",
	})
	if err != nil {
		t.Fatalf("NewDockerRuntime: %v", err)
	}
	ctx := context.Background()
	spec := testSpec("ls_docker")
	if err := rt.Pull(ctx, spec); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if len(runner.calls) != 1 || runner.calls[0][0] != "docker" ||
		len(runner.calls[0]) < 3 || runner.calls[0][1] != "pull" || runner.calls[0][2] != "vllm/vllm-openai:test" {
		t.Fatalf("pull calls = %v", runner.calls)
	}
	inst, err := rt.Start(ctx, spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if inst.LeaseID != "ls_docker" || !strings.HasPrefix(inst.Endpoint, "http://127.0.0.1:") {
		t.Fatalf("instance = %+v", inst)
	}
	// v1.2 B0-07 fix round 2: a fresh Start first probes the daemon for a
	// leftover container of the same name (docker inspect); the probe fails
	// for a fresh lease and the run proceeds.
	if len(runner.calls) != 3 {
		t.Fatalf("start calls = %v, want inspect probe + run command", runner.calls)
	}
	if joined := strings.Join(runner.calls[1], " "); !strings.Contains(joined, "docker inspect") || !strings.HasSuffix(joined, "ql-ls_docker") {
		t.Fatalf("probe call = %v, want docker inspect of the lease container", runner.calls[1])
	}
	runArgs := strings.Join(runner.calls[2], " ")
	for _, want := range []string{
		"docker run -d", "--name ql-ls_docker", "compute-lease.lease_id=ls_docker",
		"-p 127.0.0.1:", ":8000", "vllm/vllm-openai:test", "--model DeepSeek-V4.1-Flash",
		"--served-model-name DeepSeek-V4.1-Flash", "--max-model-len 100000", "--host 0.0.0.0", "--port 8000",
	} {
		if !strings.Contains(runArgs, want) {
			t.Errorf("run args missing %q: %s", want, runArgs)
		}
	}
	// v1.2 C-1: no --rm — a suspended container must survive docker stop so
	// it can be resumed without a fresh pull.
	if strings.Contains(runArgs, "--rm") {
		t.Errorf("run args must not remove the container on exit: %s", runArgs)
	}
	instAgain, err := rt.Start(ctx, spec)
	if err != nil || instAgain.Endpoint != inst.Endpoint {
		t.Fatalf("Start again = %+v err=%v, want same endpoint", instAgain, err)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("idempotent Start ran extra command: %v", runner.calls)
	}
	// v1.2 C-1: StopRuntime stops the container in place (no auto-removal),
	// Start resumes it with docker start on the same published port, and a
	// full Stop still force-removes.
	if err := rt.StopRuntime(ctx, spec, inst); err != nil {
		t.Fatalf("StopRuntime: %v", err)
	}
	if len(runner.calls) != 4 || strings.Join(runner.calls[3], " ") != "docker stop ql-ls_docker" {
		t.Fatalf("stop_runtime calls = %v, want docker stop", runner.calls)
	}
	instResumed, err := rt.Start(ctx, spec)
	if err != nil || instResumed.Endpoint != inst.Endpoint {
		t.Fatalf("Start on stopped entry = %+v err=%v, want same endpoint", instResumed, err)
	}
	if len(runner.calls) != 5 || strings.Join(runner.calls[4], " ") != "docker start ql-ls_docker" {
		t.Fatalf("resume calls = %v, want docker start", runner.calls)
	}
	if err := rt.Stop(ctx, instResumed); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if len(runner.calls) != 6 || strings.Join(runner.calls[5], " ") != "docker rm -f ql-ls_docker" {
		t.Fatalf("stop calls = %v, want docker rm -f", runner.calls)
	}
	if err := rt.Stop(ctx, instResumed); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if len(runner.calls) != 6 {
		t.Fatalf("idempotent Stop ran extra command: %v", runner.calls)
	}

	badRunner := &fakeCommandRunner{err: errors.New("docker failed")}
	bad, _ := supervisor.NewDockerRuntime(supervisor.DockerConfig{Runner: badRunner, Image: "img"})
	if err := bad.Pull(ctx, spec); err == nil {
		t.Fatal("Pull succeeded despite runner error")
	}
}

// TestDockerRuntimeRecoversContainerAfterProcessRestart (v1.2 B0-07 fix
// round 2): after a nodeagent process restart the in-memory container map is
// empty, but the lease's container (no --rm: it survives a suspend-time
// docker stop) still exists on the daemon. Start must resume it with
// docker start on the original published port and recover the endpoint from
// the port binding — NOT re-run docker run, which would fail with a
// container-name conflict and leave a resumed lease unable to serve.
func TestDockerRuntimeRecoversContainerAfterProcessRestart(t *testing.T) {
	ctx := context.Background()
	spec := testSpec("ls_restart")
	portFormat := `{{(index (index .HostConfig.PortBindings "8000/tcp") 0).HostPort}}`

	respondFor := func(status, port string) func([]string) ([]byte, error) {
		return func(call []string) ([]byte, error) {
			if len(call) > 1 && call[1] == "inspect" {
				for _, arg := range call {
					if arg == "{{.State.Status}}" {
						return []byte(status + "\n"), nil
					}
					if arg == portFormat {
						return []byte(port + "\n"), nil
					}
				}
			}
			return []byte("ok"), nil
		}
	}

	t.Run("stopped_container_resumes_without_run", func(t *testing.T) {
		runner := &fakeCommandRunner{respond: respondFor("exited", "49153")}
		rt, err := supervisor.NewDockerRuntime(supervisor.DockerConfig{Runner: runner, Image: "img"})
		if err != nil {
			t.Fatal(err)
		}
		inst, err := rt.Start(ctx, spec)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		if inst.LeaseID != "ls_restart" || inst.Endpoint != "http://127.0.0.1:49153" {
			t.Fatalf("instance = %+v, want recovered endpoint on port 49153", inst)
		}
		joined := make([]string, len(runner.calls))
		for i, c := range runner.calls {
			joined[i] = strings.Join(c, " ")
		}
		want := []string{
			"docker inspect --format {{.State.Status}} ql-ls_restart",
			"docker start ql-ls_restart",
			"docker inspect --format " + portFormat + " ql-ls_restart",
		}
		if len(joined) != len(want) {
			t.Fatalf("calls = %v, want %v", joined, want)
		}
		for i := range want {
			if joined[i] != want[i] {
				t.Fatalf("call %d = %q, want %q (all: %v)", i, joined[i], want[i], joined)
			}
		}
	})

	t.Run("running_container_recovered_without_start", func(t *testing.T) {
		runner := &fakeCommandRunner{respond: respondFor("running", "49154")}
		rt, err := supervisor.NewDockerRuntime(supervisor.DockerConfig{Runner: runner, Image: "img"})
		if err != nil {
			t.Fatal(err)
		}
		inst, err := rt.Start(ctx, spec)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		if inst.Endpoint != "http://127.0.0.1:49154" {
			t.Fatalf("instance = %+v, want recovered endpoint on port 49154", inst)
		}
		for _, c := range runner.calls {
			joined := strings.Join(c, " ")
			if strings.Contains(joined, "docker run") || strings.Contains(joined, "docker start") {
				t.Fatalf("unexpected %q for a running container (calls: %v)", joined, runner.calls)
			}
		}
	})

	t.Run("unexpected_state_fails_closed", func(t *testing.T) {
		runner := &fakeCommandRunner{respond: respondFor("dead", "49155")}
		rt, err := supervisor.NewDockerRuntime(supervisor.DockerConfig{Runner: runner, Image: "img"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.Start(ctx, spec); err == nil {
			t.Fatal("Start succeeded on a container in the dead state")
		}
		for _, c := range runner.calls {
			joined := strings.Join(c, " ")
			if strings.Contains(joined, "docker run") || strings.Contains(joined, "docker start") {
				t.Fatalf("mutating command %q attempted on a container in the dead state", joined)
			}
		}
	})
}

// containerNameForTest mirrors the runtime's name derivation for test
// assertions (the runtime's own helper is unexported).
func containerNameForTest(spec supervisor.Spec) string {
	return "ql-" + spec.LeaseID
}

func TestDevCPURuntimeServesTinyModelOnLoopback(t *testing.T) {
	rt := supervisor.NewDevCPURuntime()
	ctx := context.Background()
	spec := testSpec("ls_dev")
	if err := rt.Pull(ctx, spec); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	inst, err := rt.Start(ctx, spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = rt.Stop(ctx, inst) }()
	if inst.LeaseID != "ls_dev" || !strings.HasPrefix(inst.Endpoint, "http://127.0.0.1:") {
		t.Fatalf("instance = %+v, want loopback endpoint", inst)
	}
	if err := rt.Healthcheck(ctx, inst); err != nil {
		t.Fatalf("Healthcheck: %v", err)
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(inst.Endpoint + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), spec.Model) || !strings.Contains(string(body), spec.RecipeID) {
		t.Fatalf("health status=%d body=%s", resp.StatusCode, body)
	}

	resp, err = client.Get(inst.Endpoint + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), spec.Model) {
		t.Fatalf("models status=%d body=%s", resp.StatusCode, body)
	}

	resp, err = client.Post(inst.Endpoint+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chat status=%d body=%s", resp.StatusCode, body)
	}
	var chat struct {
		Model string `json:"model"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &chat); err != nil {
		t.Fatalf("decode chat: %v (%s)", err, body)
	}
	if chat.Model != spec.Model || chat.Usage.PromptTokens <= 0 || chat.Usage.CompletionTokens <= 0 ||
		chat.Usage.TotalTokens != chat.Usage.PromptTokens+chat.Usage.CompletionTokens {
		t.Fatalf("chat response = %+v body=%s", chat, body)
	}

	// Start is idempotent per lease and distinct leases get distinct endpoints.
	instAgain, err := rt.Start(ctx, spec)
	if err != nil || instAgain.Endpoint != inst.Endpoint {
		t.Fatalf("Start again = %+v err=%v, want same endpoint %s", instAgain, err, inst.Endpoint)
	}
	other, err := rt.Start(ctx, testSpec("ls_other"))
	if err != nil || other.Endpoint == inst.Endpoint {
		t.Fatalf("other Start = %+v err=%v, want distinct endpoint", other, err)
	}
	defer func() { _ = rt.Stop(ctx, other) }()

	if err := rt.Stop(ctx, inst); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := rt.Healthcheck(ctx, inst); err == nil {
		t.Fatal("Healthcheck succeeded after Stop")
	}
	if err := rt.Stop(ctx, inst); err != nil {
		t.Fatalf("second Stop should be idempotent: %v", err)
	}
}

// TestSupervisorStopAndStartRuntime (v1.2 C-1): the supervisor exposes the
// suspension lifecycle — StopRuntime stops the instance in place, StartRuntime
// brings it back — and resume does NOT re-report deploy stages (the control
// plane already has the lease as ready).
func TestSupervisorStopAndStartRuntime(t *testing.T) {
	rt := &recordingRuntime{}
	rep := &recordingReporter{}
	sup, err := supervisor.New(rt, rep)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	inst, err := sup.Deploy(ctx, testSpec("ls_1"))
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if err := sup.StopRuntime(ctx, testSpec("ls_1"), inst); err != nil {
		t.Fatalf("StopRuntime: %v", err)
	}
	restarted, err := sup.StartRuntime(ctx, testSpec("ls_1"), inst)
	if err != nil {
		t.Fatalf("StartRuntime: %v", err)
	}
	if restarted.LeaseID != "ls_1" || restarted.Endpoint != inst.Endpoint {
		t.Fatalf("restarted = %+v, want %+v", restarted, inst)
	}
	if len(rep.stages) != 4 {
		t.Fatalf("stages after resume = %v, want the original 4 deploy stages only", rep.stages)
	}
	wantTail := []string{"stop_runtime:ls_1", "start_runtime:ls_1"}
	if len(rt.calls) < 2 || rt.calls[len(rt.calls)-2] != wantTail[0] || rt.calls[len(rt.calls)-1] != wantTail[1] {
		t.Fatalf("runtime calls = %v, want tail %v", rt.calls, wantTail)
	}

	// Errors from the runtime are surfaced (wrapped), not swallowed.
	rt.stopRuntimeErr = errors.New("runtime wedged")
	if err := sup.StopRuntime(ctx, testSpec("ls_1"), inst); err == nil {
		t.Fatal("StopRuntime succeeded despite runtime error")
	}
	rt.stopRuntimeErr = nil
	rt.startRuntimeErr = errors.New("healthcheck failed")
	if _, err := sup.StartRuntime(ctx, testSpec("ls_1"), inst); err == nil {
		t.Fatal("StartRuntime succeeded despite runtime error")
	}
}

// TestDevCPURuntimeStopStartRuntimeKeepsDeployment (v1.2 C-1): StopRuntime
// shuts the lease server down without wiping the deployment entry, so
// StartRuntime restarts it serving the same workload spec; a spec/instance
// lease mismatch is rejected; after a full Stop (wipe) resume fails closed.
func TestDevCPURuntimeStopStartRuntimeKeepsDeployment(t *testing.T) {
	rt := supervisor.NewDevCPURuntime()
	ctx := context.Background()
	spec := testSpec("ls_susp")
	if err := rt.Pull(ctx, spec); err != nil {
		t.Fatalf("Pull: %v", err)
	}
	inst, err := rt.Start(ctx, spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := rt.Healthcheck(ctx, inst); err != nil {
		t.Fatalf("Healthcheck: %v", err)
	}

	// Suspend: stop in place. The server is down...
	if err := rt.StopRuntime(ctx, spec, inst); err != nil {
		t.Fatalf("StopRuntime: %v", err)
	}
	if err := rt.Healthcheck(ctx, inst); err == nil {
		t.Fatal("Healthcheck succeeded after StopRuntime")
	}
	// ...and StopRuntime is idempotent.
	if err := rt.StopRuntime(ctx, spec, inst); err != nil {
		t.Fatalf("second StopRuntime: %v", err)
	}

	// A spec whose lease does not match the instance is rejected.
	if err := rt.StopRuntime(ctx, testSpec("ls_other"), inst); !errors.Is(err, supervisor.ErrInvalidSpec) {
		t.Fatalf("StopRuntime mismatch err = %v, want ErrInvalidSpec", err)
	}
	if _, err := rt.StartRuntime(ctx, testSpec("ls_other"), inst); !errors.Is(err, supervisor.ErrInvalidSpec) {
		t.Fatalf("StartRuntime mismatch err = %v, want ErrInvalidSpec", err)
	}

	// Resume: the runtime restarts, healthchecks and serves the same
	// workload (weights were kept, not wiped and re-pulled).
	restarted, err := rt.StartRuntime(ctx, spec, inst)
	if err != nil {
		t.Fatalf("StartRuntime: %v", err)
	}
	if restarted.LeaseID != "ls_susp" || restarted.Endpoint == "" {
		t.Fatalf("restarted = %+v, want lease ls_susp with endpoint", restarted)
	}
	if err := rt.Healthcheck(ctx, restarted); err != nil {
		t.Fatalf("Healthcheck after resume: %v", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(restarted.Endpoint + "/health")
	if err != nil {
		t.Fatalf("GET /health after resume: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), spec.Model) ||
		!strings.Contains(string(body), spec.RecipeID) || !strings.Contains(string(body), "ls_susp") {
		t.Fatalf("resumed server lost the workload spec: status=%d body=%s", resp.StatusCode, body)
	}

	// Resume is idempotent while running: no restart, same endpoint.
	again, err := rt.StartRuntime(ctx, spec, restarted)
	if err != nil || again.Endpoint != restarted.Endpoint {
		t.Fatalf("idempotent StartRuntime = %+v err=%v, want same endpoint", again, err)
	}

	// A full Stop wipes the entry; resume of a wiped lease fails closed.
	if err := rt.Stop(ctx, restarted); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := rt.StartRuntime(ctx, spec, restarted); !errors.Is(err, supervisor.ErrInvalidSpec) {
		t.Fatalf("StartRuntime after full Stop err = %v, want ErrInvalidSpec", err)
	}
}
