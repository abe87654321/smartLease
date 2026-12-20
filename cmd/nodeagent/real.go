package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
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
	_, err := s.control.ReportUsageBatch(ctx, nodes.UsageBatchInput{
		BatchID:     batch.BatchID,
		LeaseID:     batch.LeaseID,
		TokensIn:    batch.TokensIn,
		TokensOut:   batch.TokensOut,
		TokensCache: batch.TokensCache,
		WindowStart: batch.WindowStart,
		WindowEnd:   batch.WindowEnd,
	})
	return err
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

// runRealNode wires the control channel, supervisor, gateway and tunnel
// supervisor together (audit H3). Per-lease certificates are loaded from
// NODE_LEASE_CERT_DIR using the pluggable filesystem provider; platform
// certificate issuance/CA remains an open owner decision (IMPLEMENTATION §12.1),
// so this directory can later be fed by a cert-delivery agent without changing
// the wiring.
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
	tunnelSup, err := tunnel.NewSupervisor(tunnel.SupervisorConfig{
		Binary:     cfg.FRPCBinary,
		ConfigPath: cfg.TunnelConfigPath,
		Client: tunnel.ClientConfig{
			ServerAddr:     cfg.TunnelServerAddr,
			ServerPort:     cfg.TunnelServerPort,
			TokenFile:      cfg.TunnelTokenFile,
			TrustedCAFile:  cfg.TunnelTrustedCA,
			UseSystemCA:    cfg.TunnelUseSystemCA,
			ServerName:     cfg.TunnelServerName,
			EndpointDomain: cfg.EndpointDomain,
		},
		Launcher: launcher,
		Logger:   cfg.Logger,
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

	var (
		activeLease    string
		tunnelLease    string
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

	onStep := func(step nodes.FakeNodeStep) error {
		leaseID, leaseState := "", ""
		if step.State.Assignment != nil {
			leaseID = step.State.Assignment.LeaseID
			leaseState = step.State.Assignment.State
		}
		cfg.Logger.Info("nodeagent heartbeat",
			"mode", "real",
			"node_id", step.State.NodeID,
			"status", step.State.Status,
			"lease_id", leaseID,
			"lease_state", leaseState,
			"reported_healthcheck", step.ReportedHealthcheck,
			"gateway_port", gwPort)
		a := step.State.Assignment
		if a == nil || a.State == "terminated" || a.State == "failed" {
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
