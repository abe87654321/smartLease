package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/nodeagent/gateway"
	"github.com/ql/compute-lease/nodeagent/supervisor"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

func newRuntime(cfg Config, runtimeName string) (supervisor.Runtime, error) {
	switch runtimeName {
	case "dev-cpu":
		return supervisor.NewDevCPURuntime(), nil
	case "docker":
		return supervisor.NewDockerRuntime(supervisor.DockerConfig{
			Binary: cfg.DockerBinary,
			Image:  cfg.VLLMImage,
		})
	default:
		return nil, errors.New("NODE_RUNTIME must be dev-cpu or docker")
	}
}

// assignmentSpec maps the control-plane desired state onto the supervisor
// deployment spec.
func assignmentSpec(a nodes.Assignment) supervisor.Spec {
	return supervisor.Spec{
		LeaseID: a.LeaseID, ContractID: a.ContractID, ContractHash: a.ContractHash,
		NodeID: a.NodeID, Region: a.Region, RecipeID: a.RecipeID, Model: a.Model,
		Quant: a.Quant, Engine: a.Engine, CtxIn: a.CtxIn, CtxOut: a.CtxOut,
	}
}

// controlUsageSink pushes gateway usage batches to the mTLS control channel.
type controlUsageSink struct {
	control *nodes.FakeNode
}

func (s controlUsageSink) EmitUsageBatch(ctx context.Context, batch gateway.UsageBatch) error {
	var streaming *bool
	if batch.Streaming {
		v := true
		streaming = &v
	}
	_, err := s.control.ReportUsageBatch(ctx, nodes.UsageBatchInput{
		BatchID:     batch.BatchID,
		LeaseID:     batch.LeaseID,
		ContractID:  batch.ContractID,
		SessionID:   batch.SessionID,
		TokensIn:    batch.TokensIn,
		TokensOut:   batch.TokensOut,
		TokensCache: batch.TokensCache,
		WindowStart: batch.WindowStart,
		WindowEnd:   batch.WindowEnd,
		DurationMS:  batch.DurationMS,
		TTFTMS:      batch.TTFTMS,
		Streaming:   streaming,
	})
	return err
}

// controlOutcomeSink pushes gateway request-outcome batches to the mTLS
// control channel (B5-03).
type controlOutcomeSink struct {
	control *nodes.FakeNode
}

func (s controlOutcomeSink) ReportRequestOutcomes(ctx context.Context, batch gateway.RequestOutcomeBatch) error {
	_, err := s.control.ReportRequestOutcomes(ctx, nodes.RequestOutcomeInput{
		BatchID:      batch.BatchID,
		DeploymentID: batch.DeploymentID,
		WindowStart:  batch.WindowStart,
		WindowEnd:    batch.WindowEnd,
		OKCount:      int64(batch.OKCount),
		HTTP5xxCount: int64(batch.HTTP5xxCount),
		TimeoutCount: int64(batch.TimeoutCount),
		BrokenCount:  int64(batch.BrokenCount),
		TooBusyCount: int64(batch.TooBusyCount),
	})
	return err
}

// poolDeploymentSpec maps the control-plane pool assignment to a supervisor
// deployment spec scoped by the deployment id (no lease/contract fields).
// Recipe deploy fields (quant/engine/ctx) are resolved from the pricing
// catalog: the nodes package cannot import pricing (pricing imports nodes),
// so the node agent keeps the resolution local.
func poolDeploymentSpec(p nodes.PoolAssignment) (supervisor.Spec, error) {
	recipe, err := pricing.DefaultCatalog().Recipe(p.RecipeID)
	if err != nil {
		return supervisor.Spec{}, fmt.Errorf("nodeagent: resolve pool recipe %s: %w", p.RecipeID, err)
	}
	return supervisor.Spec{
		PoolDeploymentID: p.DeploymentID,
		NodeID:           p.NodeID,
		Region:           p.Region,
		RecipeID:         p.RecipeID,
		Model:            recipe.Model,
		Quant:            recipe.Quant,
		Engine:           recipe.Engine,
		CtxIn:            recipe.CtxIn,
		CtxOut:           recipe.CtxOut,
	}, nil
}

func decodeSessionKeyHashes(keys []nodes.PoolKeyBinding) ([]gateway.PoolBinding, error) {
	out := make([]gateway.PoolBinding, 0, len(keys))
	for _, k := range keys {
		decoded, err := hex.DecodeString(strings.TrimSpace(k.KeyHashHex))
		if err != nil || len(decoded) != 32 {
			return nil, errors.New("nodeagent: invalid session key hash in desired state")
		}
		out = append(out, gateway.PoolBinding{
			KeyHash:    decoded,
			ContractID: k.ContractID,
			SessionID:  k.SessionID,
			ExpiresAt:  k.ExpiresAt,
			Throttled:  k.Throttled,
		})
	}
	return out, nil
}

func decodeEndpointKeyHashes(raw []string) ([][]byte, error) {
	out := make([][]byte, 0, len(raw))
	for _, h := range raw {
		decoded, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(decoded) != 32 {
			return nil, errors.New("nodeagent: invalid endpoint key hash in desired state")
		}
		out = append(out, decoded)
	}
	return out, nil
}

// buildTunnelClientConfig resolves the frpc client configuration. In
// audit-M4 broker mode it requests a fresh per-node credential over the mTLS
// control channel before frpc starts; the plaintext token is written only to
// the 0600 frpc metadata config and never logged. The broker rotates on every
// call, so nodeagent restart issues a new credential version.
func buildTunnelClientConfig(ctx context.Context, cfg Config, control *nodes.FakeNode) (tunnel.ClientConfig, error) {
	clientCfg := tunnel.ClientConfig{
		ServerAddr:     cfg.TunnelServerAddr,
		ServerPort:     cfg.TunnelServerPort,
		TokenFile:      cfg.TunnelTokenFile,
		TrustedCAFile:  cfg.TunnelTrustedCA,
		UseSystemCA:    cfg.TunnelUseSystemCA,
		ServerName:     cfg.TunnelServerName,
		EndpointDomain: cfg.EndpointDomain,
	}
	if !cfg.TunnelCredentialBroker {
		return clientCfg, nil
	}
	credCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res, err := control.IssueTunnelCredential(credCtx)
	if err != nil {
		return tunnel.ClientConfig{}, fmt.Errorf("nodeagent: request tunnel credential: %w", err)
	}
	if strings.TrimSpace(res.NodeID) == "" || !strings.HasPrefix(res.Token, nodes.TunnelCredentialPrefix) {
		return tunnel.ClientConfig{}, errors.New("nodeagent: tunnel credential response is invalid")
	}
	clientCfg.TokenFile = ""
	clientCfg.NodeID = res.NodeID
	clientCfg.NodeToken = res.Token
	clientCfg.ClientCertFile = cfg.TunnelClientCertFile
	clientCfg.ClientKeyFile = cfg.TunnelClientKeyFile
	if cfg.Logger != nil {
		cfg.Logger.Info("nodeagent tunnel credential issued",
			"node_id", res.NodeID, "credential_version", res.Version, "issued_at", res.IssuedAt)
	}
	return clientCfg, nil
}

// runRealNode wires the control channel, supervisor, gateway and tunnel
// supervisor together (audit H3). Per-lease certificates are loaded from
// NODE_LEASE_CERT_DIR using the pluggable filesystem provider; platform
// certificate issuance/CA remains an open owner decision (IMPLEMENTATION §12.1),
// so this directory can later be fed by a cert-delivery agent without changing
// the wiring.
// gatewayTelemetryLogger writes one structured, body-free request telemetry
// line per gateway request through the nodeagent's redacted logger.
type gatewayTelemetryLogger struct {
	logger *slog.Logger
}

func (l gatewayTelemetryLogger) RecordRequestTelemetry(_ context.Context, rec gateway.RequestTelemetry) {
	logger := l.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("gateway request",
		"node_id", rec.NodeID,
		"scope_kind", rec.ScopeKind,
		"lease_id", rec.LeaseID,
		"contract_id", rec.ContractID,
		"deployment_id", rec.DeploymentID,
		"method", rec.Method,
		"path", rec.Path,
		"status", rec.Status,
		"outcome", rec.Outcome,
		"latency_ms", rec.LatencyMS,
		"streaming", rec.Streaming)
}

func runRealNode(ctx context.Context, cfg Config, control *nodes.FakeNode, rt supervisor.Runtime) error {
	sup, err := supervisor.New(rt, stageReporter{fake: control, logger: cfg.Logger})
	if err != nil {
		return err
	}
	// v1.2 B0-07 fix round 3 (N2): every deploy — fresh provisioning and
	// resume-after-restart re-provision — polls the post-start healthcheck
	// over a bounded budget instead of a single probe, so a cold container
	// that needs minutes to load weights converges instead of failing the
	// deploy (and destroying its own deployment state). Zero config selects
	// the defaults.
	pollInterval := cfg.HealthPollInterval
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	pollTimeout := cfg.HealthPollTimeout
	if pollTimeout <= 0 {
		pollTimeout = 5 * time.Minute
	}
	sup = sup.WithHealthPolling(pollInterval, pollTimeout)
	certStore := tunnel.NewCertStore(cfg.Now)
	gw, err := gateway.New(gateway.Config{
		NodeID:      cfg.NodeID,
		ListenAddr:  cfg.GatewayAddr,
		UpstreamURL: cfg.GatewayUpstreamURL,
		TLSConfig:   certStore.TLSConfig(),
		Sink:        controlUsageSink{control: control},
		Now:         cfg.Now,
		Telemetry:   gatewayTelemetryLogger{logger: cfg.Logger},
	})
	if err != nil {
		return err
	}
	gwLn, err := gw.Listen()
	if err != nil {
		return err
	}
	tcpAddr, ok := gwLn.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = gwLn.Close()
		return errors.New("nodeagent: gateway listener has no TCP port")
	}
	gwPort := tcpAddr.Port

	launcher := cfg.tunnelLauncher
	if launcher == nil {
		launcher = tunnel.ExecLauncher{Output: os.Stderr}
	}
	clientCfg, err := buildTunnelClientConfig(ctx, cfg, control)
	if err != nil {
		_ = gwLn.Close()
		return err
	}
	tunnelSup, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{
		Binary:     cfg.FRPCBinary,
		ConfigPath: cfg.TunnelConfigPath,
		Client:     clientCfg,
		Launcher:   launcher,
		Logger:     cfg.Logger,
	})
	if err != nil {
		_ = gwLn.Close()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	failCh := make(chan error, 2)
	go func() {
		if err := gw.Serve(runCtx, gwLn); err != nil {
			failCh <- fmt.Errorf("nodeagent: gateway: %w", err)
			cancel()
		}
	}()
	go func() {
		if err := tunnelSup.Run(runCtx); err != nil {
			failCh <- fmt.Errorf("nodeagent: tunnel: %w", err)
			cancel()
		}
	}()
	go gw.RunRequestOutcomeReporter(runCtx, controlOutcomeSink{control: control}, time.Minute, cfg.Logger)

	var (
		activeLease string
		tunnelLease string
		// drainWindow (B3-04, §6.15) is the self_use window the gateway is
		// currently draining for ("" = not draining). The flag rides the
		// NodeState level: a draining node may still carry an in-flight lease
		// or pool deployment — the drain gates the gateway, not the state
		// machine.
		drainWindow    string
		loadedCerts    = map[string]bool{}
		instances      = map[string]supervisor.Instance{}
		runtimeStopped = map[string]bool{}
		cleanupExpired = func(leaseID string) {
			if leaseID == "" {
				return
			}
			gw.RemoveLease(leaseID)
			certStore.RemoveLease(leaseID)
			delete(loadedCerts, leaseID)
			delete(runtimeStopped, leaseID)
			if inst, ok := instances[leaseID]; ok {
				delete(instances, leaseID)
				stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(context.Background()), 5*time.Second)
				_ = sup.Stop(stopCtx, inst)
				stopCancel()
			}
		}
	)
	setTunnelLease := func(leaseID, region string) error {
		if tunnelLease == leaseID {
			return nil
		}
		var proxies []tunnel.LeaseProxy
		if leaseID != "" {
			proxies = []tunnel.LeaseProxy{{
				LeaseID:   leaseID,
				Region:    region,
				LocalIP:   tunnel.DefaultLocalIP,
				LocalPort: gwPort,
			}}
		}
		if err := tunnelSup.UpdateLeases(proxies); err != nil {
			return err
		}
		tunnelLease = leaseID
		return nil
	}
	ensureCert := func(leaseID, regionID string) error {
		if loadedCerts[leaseID] {
			return nil
		}
		label, err := tunnel.LeaseLabel(leaseID)
		if err != nil {
			return err
		}
		certFile := filepath.Join(cfg.LeaseCertDir, label+".crt")
		keyFile := filepath.Join(cfg.LeaseCertDir, label+".key")
		if err := certStore.LoadLeaseCertificate(leaseID, regionID, cfg.EndpointDomain, certFile, keyFile); err != nil {
			return fmt.Errorf("nodeagent: load lease certificate for %s: %w", leaseID, err)
		}
		loadedCerts[leaseID] = true
		return nil
	}
	configureGateway := func(a nodes.Assignment, upstreamURL string) error {
		hashes, err := decodeEndpointKeyHashes(a.EndpointKeyHashes)
		if err != nil {
			return err
		}
		if err := gw.SetLease(a.LeaseID, hashes, upstreamURL); err != nil {
			return err
		}
		domain, err := tunnel.LeaseDomain(a.LeaseID, a.Region, cfg.EndpointDomain)
		if err != nil {
			return err
		}
		if err := gw.SetLeaseDomain(a.LeaseID, domain); err != nil {
			return err
		}
		gw.SetThrottled(a.LeaseID, a.UsageThrottled)
		gw.SetSuspended(a.LeaseID, a.Suspended)
		return nil
	}
	releaseLease := func() error {
		if activeLease != "" {
			cleanupExpired(activeLease)
			activeLease = ""
		}
		return setTunnelLease("", "")
	}

	// Pool deployment state (v1.2 Tier 2): a node serves a lease XOR a pool
	// deployment. activePool mirrors activeLease; the tunnel carries at most
	// one proxy (the node is dedicated) whose SNI domain is derived from the
	// scope id — a lease id or a pool deployment id — via tunnel.LeaseDomain.
	var activePool string
	cleanupPool := func(deploymentID string) {
		if deploymentID == "" {
			return
		}
		gw.RemovePoolDeployment(deploymentID)
		certStore.RemoveLease(deploymentID)
		delete(loadedCerts, deploymentID)
		delete(runtimeStopped, deploymentID)
		if inst, ok := instances[deploymentID]; ok {
			delete(instances, deploymentID)
			stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(context.Background()), 5*time.Second)
			_ = sup.Stop(stopCtx, inst)
			stopCancel()
		}
	}
	releasePool := func() error {
		if activePool != "" {
			cleanupPool(activePool)
			activePool = ""
		}
		return setTunnelLease("", "")
	}
	configurePool := func(p nodes.PoolAssignment, upstreamURL string) error {
		bindings, err := decodeSessionKeyHashes(p.SessionKeys)
		if err != nil {
			return err
		}
		domain, err := tunnel.LeaseDomain(p.DeploymentID, p.Region, cfg.EndpointDomain)
		if err != nil {
			return err
		}
		return gw.SetPoolDeployment(p.DeploymentID, upstreamURL, domain, bindings)
	}

	control.SetDeployer(func(ctx context.Context, a nodes.Assignment) error {
		if err := ensureCert(a.LeaseID, a.Region); err != nil {
			return err
		}
		inst, err := sup.Deploy(ctx, assignmentSpec(a))
		if err != nil {
			return err
		}
		instances[a.LeaseID] = inst
		if err := configureGateway(a, inst.Endpoint); err != nil {
			return err
		}
		if activeLease != "" && activeLease != a.LeaseID {
			cleanupExpired(activeLease)
		}
		activeLease = a.LeaseID
		return setTunnelLease(a.LeaseID, a.Region)
	})

	// The pool deployer callback exclusively owns pool provisioning (same as
	// the lease deployer): FakeNode.Step invokes it when the desired state
	// carries a provisioning pool deployment, then posts the pool-healthcheck.
	control.SetPoolDeployer(func(ctx context.Context, p nodes.PoolAssignment) error {
		if err := ensureCert(p.DeploymentID, p.Region); err != nil {
			return err
		}
		spec, err := poolDeploymentSpec(p)
		if err != nil {
			return err
		}
		inst, err := sup.Deploy(ctx, spec)
		if err != nil {
			return err
		}
		instances[p.DeploymentID] = inst
		if err := configurePool(p, inst.Endpoint); err != nil {
			return err
		}
		if activePool != "" && activePool != p.DeploymentID {
			cleanupPool(activePool)
		}
		activePool = p.DeploymentID
		return setTunnelLease(p.DeploymentID, p.Region)
	})

	// handlePoolStep reconciles the node against its pool deployment (nil
	// means "no pool deployment": tear down any pool state).
	handlePoolStep := func(p *nodes.PoolAssignment) error {
		if p == nil || p.State == nodes.PoolStatusDisabled {
			return releasePool()
		}
		if activePool != "" && activePool != p.DeploymentID {
			cleanupPool(activePool)
			activePool = ""
		}
		if err := ensureCert(p.DeploymentID, p.Region); err != nil {
			return err
		}
		if inst, ok := instances[p.DeploymentID]; ok {
			// Instance is up: refresh the gateway session-key bindings — they
			// rotate with every desired-state poll (sessions are created,
			// expire and get revoked over the deployment's lifetime) — and
			// keep the tunnel bound.
			if err := configurePool(*p, inst.Endpoint); err != nil {
				return err
			}
		} else if p.State == nodes.PoolStatusActive {
			// v1.2 B1-06: after a nodeagent process restart the in-memory
			// instance map is empty, but the control plane still owns the
			// deployment as active. Re-run provisioning: deploy the runtime
			// (the docker runtime reconciles the leftover stopped container
			// instead of colliding on its name) and bind the gateway.
			spec, err := poolDeploymentSpec(*p)
			if err != nil {
				return err
			}
			inst, err := sup.Deploy(runCtx, spec)
			if err != nil {
				return err
			}
			instances[p.DeploymentID] = inst
			if err := configurePool(*p, inst.Endpoint); err != nil {
				return err
			}
		} else {
			// Provisioning with no local instance: the pool deployer callback
			// (FakeNode.Step) exclusively owns provisioning, mirroring the
			// lease path. Stay inert; its pool-healthcheck report converges
			// the deployment to active and the next step takes the active
			// branch.
			return nil
		}
		activePool = p.DeploymentID
		return setTunnelLease(p.DeploymentID, p.Region)
	}

	orphanSweepDone := false
	onStep := func(step nodes.FakeNodeStep) error {
		leaseID, leaseState := "", ""
		if step.State.Assignment != nil {
			leaseID = step.State.Assignment.LeaseID
			leaseState = step.State.Assignment.State
		}
		poolID, poolState := "", ""
		if step.State.Pool != nil {
			poolID = step.State.Pool.DeploymentID
			poolState = step.State.Pool.State
		}
		drainID := ""
		if step.State.Drain != nil {
			drainID = step.State.Drain.WindowID
		}
		// B0 deferred follow-up: one startup orphan sweep reconciling local
		// containers against the desired state from the first heartbeat.
		// Containers of a non-terminal assignment (including suspended ones,
		// whose stopped container must survive for resume) or a non-disabled
		// pool deployment are kept; everything else labelled compute-lease is
		// removed. A transient docker error is logged and retried next tick
		// without stalling the heartbeat loop.
		if !orphanSweepDone {
			keep := make([]string, 0, 2)
			if step.State.Assignment != nil && leaseState != "terminated" && leaseState != "failed" {
				keep = append(keep, step.State.Assignment.LeaseID)
			}
			if step.State.Pool != nil && poolState != nodes.PoolStatusDisabled {
				keep = append(keep, step.State.Pool.DeploymentID)
			}
			removed, err := sup.SweepOrphans(runCtx, keep)
			if err != nil {
				cfg.Logger.Warn("nodeagent orphan sweep failed", "error", err)
			} else {
				orphanSweepDone = true
				if len(removed) > 0 {
					cfg.Logger.Info("nodeagent orphan sweep removed containers", "removed", removed)
				}
			}
		}
		cfg.Logger.Info("nodeagent heartbeat",
			"mode", "real",
			"node_id", step.State.NodeID,
			"status", step.State.Status,
			"lease_id", leaseID,
			"lease_state", leaseState,
			"pool_id", poolID,
			"pool_state", poolState,
			"drain_window", drainID,
			"reported_healthcheck", step.ReportedHealthcheck,
			"reported_pool_healthcheck", step.ReportedPoolHealthcheck,
			"gateway_port", gwPort)

		// B3-04 (§6.15): self-use drain reconciliation. When the control
		// plane attaches the NodeState-level drain (a self_use window in
		// draining/drained/active), the gateway answers 503 NODE_DRAINING
		// for EVERY authenticated request — lease keys and pool session keys
		// alike — before slot, upstream and metering. In-flight requests
		// that already passed the gate finish and are metered normally.
		// Once the flag is up, no new request can start: report drain
		// complete for the window (exactly once per window id; the
		// control-plane report is idempotent either way). The flag is
		// cleared only by a fresh desired state without Drain (the window
		// cancelled) — never sticky, never local.
		switch {
		case step.State.Drain != nil && drainWindow != step.State.Drain.WindowID:
			gw.SetDraining(true)
			if _, err := control.ReportDrainComplete(runCtx); err != nil {
				return fmt.Errorf("nodeagent: report drain-complete for %s: %w", step.State.Drain.WindowID, err)
			}
			drainWindow = step.State.Drain.WindowID
		case step.State.Drain == nil && drainWindow != "":
			gw.SetDraining(false)
			drainWindow = ""
		}

		a := step.State.Assignment
		if a != nil {
			// A live lease assignment takes exclusive ownership of the node;
			// tear down any pool state (should not happen: dedicated nodes).
			if activePool != "" {
				cleanupPool(activePool)
				activePool = ""
			}
			if a.State == "terminated" || a.State == "failed" {
				return releaseLease()
			}
			if err := ensureCert(a.LeaseID, a.Region); err != nil {
				return err
			}
			if activeLease != "" && activeLease != a.LeaseID {
				cleanupExpired(activeLease)
				activeLease = ""
			}
			if inst, ok := instances[a.LeaseID]; ok {
				// v1.2 C-1: a suspended assignment stops the runtime in place
				// (weights kept for fast resume); the tunnel and gateway stay
				// bound so the endpoint answers 503 LEASE_SUSPENDED. A resumed
				// assignment restarts the stopped runtime and healthchecks it.
				if a.Suspended && !runtimeStopped[a.LeaseID] {
					if err := sup.StopRuntime(runCtx, assignmentSpec(*a), inst); err != nil {
						return err
					}
					runtimeStopped[a.LeaseID] = true
				}
				if !a.Suspended && runtimeStopped[a.LeaseID] {
					restarted, err := sup.StartRuntime(runCtx, assignmentSpec(*a), inst)
					if err != nil {
						return err
					}
					inst = restarted
					instances[a.LeaseID] = inst
					delete(runtimeStopped, a.LeaseID)
				}
				if err := configureGateway(*a, inst.Endpoint); err != nil {
					return err
				}
			} else if a.Suspended {
				// v1.2 B0-07: after a nodeagent restart the in-memory instance
				// map is empty, but the control plane still owns the assignment.
				// A suspended lease needs no local runtime, so bind the gateway
				// (key hashes, SNI domain, 503 flag) against the default upstream
				// — requests answer 503 LEASE_SUSPENDED instead of 401 from an
				// unknown key. The runtime stays stopped until the assignment
				// resumes; a later resume in THIS process restarts the stopped
				// runtime in place, and a resume after a process restart re-runs
				// provisioning in the active branch below.
				if err := configureGateway(*a, cfg.GatewayUpstreamURL); err != nil {
					return err
				}
			} else if a.State == "active" {
				// v1.2 B0-07 fix round 2: the lease is active but there is no
				// local instance — e.g. it resumed after a nodeagent process
				// restart during suspension. The control plane reports it active
				// (not provisioning), so its deployer callback never fires and
				// the gateway would otherwise keep the stale 503 flag forever.
				// Re-run provisioning: deploy the runtime (the docker runtime
				// reconciles the leftover stopped container instead of colliding
				// on its name) and bind the gateway un-suspended.
				inst, err := sup.Deploy(runCtx, assignmentSpec(*a))
				if err != nil {
					return err
				}
				instances[a.LeaseID] = inst
				if err := configureGateway(*a, inst.Endpoint); err != nil {
					return err
				}
			} else {
				// v1.2 B0-07 fix round 3 (N1): expiring or terminating with no
				// local instance (e.g. after a process restart). The control
				// plane accepts deploy.stage reports ONLY for provisioning/
				// active leases (internal/nodes registry ReportDeployStage), so
				// re-provisioning here would be rejected with
				// INVALID_STATE_TRANSITION and the heartbeat loop — which exits
				// on the first error — would crash-loop the whole node offline.
				// Stay inert instead: no deploy, no stage reports, no exit, no
				// gateway change (the endpoint keeps its last state, 503 for a
				// lease suspended at restart). The lease winds down through the
				// control plane; its terminal state (terminated/failed) reaches
				// releaseLease above, and the deployer callback exclusively owns
				// provisioning.
				return nil
			}
			activeLease = a.LeaseID
			return setTunnelLease(a.LeaseID, a.Region)
		}
		// No lease assignment: release lease state and reconcile the pool
		// deployment (nil pool tears down pool state; the node is dedicated).
		if activeLease != "" {
			if err := releaseLease(); err != nil {
				return err
			}
		}
		return handlePoolStep(step.State.Pool)
	}

	cfg.Logger.Info("nodeagent started",
		"mode", "real",
		"api_url", cfg.APIURL,
		"heartbeat_interval", cfg.HeartbeatInterval.String(),
		"runtime", cfg.Runtime,
		"gateway_addr", gwLn.Addr().String(),
		"endpoint_domain", cfg.EndpointDomain)
	runErr := control.Run(runCtx, cfg.HeartbeatInterval, onStep)
	cancel()
	if runErr == nil {
		select {
		case ferr := <-failCh:
			return ferr
		default:
		}
	}
	return runErr
}
