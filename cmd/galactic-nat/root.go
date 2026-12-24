// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/spf13/cobra"
	"go.miloapis.com/instrumentation/metrics"
	"google.golang.org/grpc"
	grpchealth "google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/controller"
	"go.datum.net/galactic/internal/logging"
	"go.datum.net/galactic/internal/metadata"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/sysctl"
	"go.datum.net/galactic/internal/plumbing/transport"
)

const (
	appName = "galactic-nat"

	appDesc = `Galactic sharded egress translation datapath (NAT66 and NAT64)

 Find more information at: https://www.datum.net/docs`
)

// runCmd is the application startup: it loads and attaches this node's egress
// translation datapath to its fabric-facing uplinks and registers the
// reconciler that programs it from this node's EgressShard and publishes the
// result.
func runCmd(cfg *config.NATConfig) error {
	nodeName := cfg.NodeName
	metricsPort := cfg.MetricsPort
	grpcHealthPort := cfg.GRPCHealthPort

	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(bgpv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cloudv1alpha1.AddToScheme(scheme))

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		HealthProbeBindAddress: "0",
		Metrics: metricsserver.Options{
			BindAddress: fmt.Sprintf(":%d", metricsPort),
		},
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}

	// The cause distinguishes a normal signal-triggered shutdown from the
	// health server's own Serve failure below.
	ctx, cancel := context.WithCancelCause(ctrl.SetupSignalHandler())
	defer cancel(nil)

	// The health server defaults its overall service to serving, which must be
	// overridden to not-serving here, immediately: otherwise a probe sees
	// healthy for the whole window before the datapath is attached. It flips to
	// serving further down, once the datapath is attached.
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", fmt.Sprintf(":%d", grpcHealthPort))
	if err != nil {
		return fmt.Errorf("listen on gRPC health port %d: %w", grpcHealthPort, err)
	}
	grpcSrv := grpc.NewServer()
	healthSrv := grpchealth.NewServer()
	grpc_health_v1.RegisterHealthServer(grpcSrv, healthSrv)
	healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_NOT_SERVING)
	healthSrv.SetServingStatus(config.GRPCReadinessService, grpc_health_v1.HealthCheckResponse_NOT_SERVING)
	go func() {
		// A Serve failure is fatal rather than merely logged: with no health
		// server left and nothing to notice, the process would carry on
		// with no health signal at all. Cancelling with this as the cause
		// carries it out through the manager below.
		if serveErr := grpcSrv.Serve(lis); serveErr != nil {
			cancel(fmt.Errorf("gRPC health server: %w", serveErr))
		}
	}()
	go func() {
		<-ctx.Done()
		grpcSrv.GracefulStop()
	}()

	// Register the one field index the shard reconciler needs, to find the
	// BGPRouter it advertises through. It is an index rather than a real API
	// field, so it resolves only if this process's own manager registered it.
	//
	// Only this one, not the full set the other binaries register: the cache
	// starts a live informer for every type any index touches, immediately and
	// regardless of whether this binary ever reads it. Registering them all
	// fails at manager startup against this binary's role, which deliberately
	// grants only what it uses. The narrower call keeps that intact instead of
	// widening the role to match a function this binary does not need in
	// full.
	if err := controller.RegisterBGPRouterTargetIndex(ctx, mgr); err != nil {
		return fmt.Errorf("register field indexes: %w", err)
	}

	// Pre-flight RBAC check.
	checkWatchPermissions(mgr)

	// Load and attach the egress translation datapath. It needs no identity to
	// attach: that comes from this node's EgressShard spec, which the
	// reconciler below programs on its first reconcile.
	//
	// The datapath reports a change in which uplinks it covers through
	// coverageChanged, possibly before setupNatDatapath has even returned, so
	// the callback only nudges and followCoverage below does the work.
	coverageChanged := make(chan struct{}, 1)
	var datapath controller.EgressDatapath
	if cfg.DatapathEnabled {
		if err := sysctl.SetProcSysPath(cfg.ProcSysPath); err != nil {
			return err
		}
		datapath, err = setupNatDatapath(ctx, cfg, func() {
			select {
			case coverageChanged <- struct{}{}:
			default:
			}
		})
	} else {
		turnOffDatapath(ctx, xdpdispatch.PinDir)
		datapath = disabledDatapath{}
	}
	if err != nil {
		return fmt.Errorf("setup egress translation eBPF datapath: %w", err)
	}
	metrics.MustRegister(newShardStateCollector(datapath, cfg.DatapathEnabled, cfg.XDPAttach))
	coverageEvents := make(chan event.GenericEvent, 1)
	go followCoverage(ctx, datapath, healthSrv, coverageChanged, coverageEvents)

	// Only now is the datapath attached, installed in the XDP dispatcher or,
	// in chain mode, in the edge gateway's XDP chain, or turned off. Report serving from here on, not from
	// process start; readiness, on its own service, additionally needs every
	// uplink covered (followCoverage). Neither waits for an identity to be
	// programmed: a node whose shard has not been assigned one yet would
	// otherwise never turn ready and would block the DaemonSet's rollout. The
	// EgressShard's Programmed condition reports that instead.
	healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)

	if err := settleLocalDelivery(cfg,
		func() error { return startLocalDelivery(ctx, cfg, mgr) },
		func() (localPlumbing, func(), error) { return openLocalPlumbing(cfg) },
	); err != nil {
		return fmt.Errorf("start local shard delivery: %w", err)
	}

	// Register EgressShard controller.
	if err := (&controller.EgressShardReconciler{
		Client:         mgr.GetClient(),
		Scheme:         mgr.GetScheme(),
		NodeName:       nodeName,
		Datapath:       datapath,
		Disabled:       !cfg.DatapathEnabled,
		DrainHold:      cfg.ExitPlacementDrain,
		CoverageEvents: coverageEvents,
		Reader:         mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setup EgressShard controller: %w", err)
	}

	if err := startExitRulesIfEnabled(ctx, mgr, cfg, datapath); err != nil {
		return fmt.Errorf("start exit rule control loop: %w", err)
	}

	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("manager exited: %w", err)
	}
	// The manager returns nil only once the context is done, and by then it
	// always has a cause: cancellation for an ordinary shutdown, or the health
	// server's fatal error above. Only the latter should fail the process.
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}

	return nil
}

// followCoverage publishes datapath's uplink coverage until ctx is done: once
// at the start, then on every nudge from changed. Readiness is SERVING only
// while no uplink is missing and the uplinks pass the transport contract
// (transportInvalid), and each change also sends on events, which
// re-publishes the EgressShard's Ready condition. Both sends coalesce, since
// either consumer reads the current state rather than the event.
func followCoverage(ctx context.Context, datapath controller.EgressDatapath, healthSrv *grpchealth.Server,
	changed <-chan struct{}, events chan<- event.GenericEvent,
) {
	for {
		status := grpc_health_v1.HealthCheckResponse_SERVING
		if len(datapath.MissingUplinks()) > 0 || transportInvalid(datapath) != nil {
			status = grpc_health_v1.HealthCheckResponse_NOT_SERVING
		}
		healthSrv.SetServingStatus(config.GRPCReadinessService, status)

		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
		select {
		case events <- event.GenericEvent{Object: &bgpv1alpha1.EgressShard{}}:
		default:
		}
	}
}

// transportValidity is the datapath's view of whether its logical uplinks
// pass the transport contract. natDatapath implements it; a turned-off
// datapath has no uplinks and does not.
type transportValidity interface {
	TransportInvalid() *transport.ValidationError
}

// transportInvalid returns the transport contract rule datapath's uplinks
// break, nil when they pass or datapath has no uplinks.
func transportInvalid(datapath controller.EgressDatapath) *transport.ValidationError {
	if v, ok := datapath.(transportValidity); ok {
		return v.TransportInvalid()
	}
	return nil
}

// newRootCommand builds the root cobra command with all flags and the
// application startup logic.
func newRootCommand() *cobra.Command {
	var logOpts logging.Options
	cmd := &cobra.Command{
		Use:   appName,
		Short: strings.Split(appDesc, "\n")[0],
		Long:  appDesc,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return logOpts.Setup()
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ok, _ := cmd.Flags().GetBool("build-info"); ok {
				fmt.Println(metadata.BuildInfo(appName))
				return nil
			}
			if ok, _ := cmd.Flags().GetBool("version"); ok {
				fmt.Printf("galactic-nat version %s\n", metadata.Version)
				return nil
			}

			cfg := config.NewNATConfig()
			cfg.BindFlags(cmd.Flags())
			if err := cfg.Validate(); err != nil {
				return err
			}
			if cfg.XDPAttachDeprecated {
				slog.Warn("GALACTIC_NAT_XDP_ATTACH=chain is retired and runs as dispatch; set it to dispatch",
					"env", config.EnvNATXDPAttach)
			}
			return runCmd(cfg)
		},
	}

	cmd.Flags().StringP("node-name", "n", "", "Kubernetes node name (required)")
	cmd.Flags().IntP("metrics-port", "",
		config.DefaultNATMetricsPort,
		"Metrics listen port")
	cmd.Flags().IntP("grpc-health-port", "",
		config.DefaultNATGRPCHealthPort,
		"gRPC health check port")
	cmd.Flags().StringP("nat-uplink-interfaces", "", "",
		"Comma-separated fabric-facing uplink interfaces this shard's XDP datapath attaches to, "+
			"overriding auto-detection; name every fabric uplink, not just the primary")
	cmd.Flags().StringP("nat-xdp-attach", "", config.NATXDPAttachDirect,
		"How the datapath reaches its uplinks' XDP hook: \"direct\" attaches it, \"dispatch\" runs it "+
			"from the node's shared, pinned XDP dispatcher (\"chain\" is read as dispatch)")
	cmd.Flags().String(config.FlagXDPMode, xdpmode.SettingAutoValue,
		"XDP attach mode for every Galactic XDP attachment on this host: \"auto\" decides from the NIC "+
			"drivers, \"native\" or \"generic\" forces that mode; galactic-gateway on the host must resolve the same")
	cmd.Flags().Bool("nat-datapath-enabled", true,
		"Run the egress translation datapath; false keeps the process up but attaches nothing, "+
			"clears the shard's identity and withdraws its advertisement")
	cmd.Flags().Bool("nat-echo-responder", false,
		"Answer ICMP and ICMPv6 Echo Requests addressed to this shard's own masquerade addresses, "+
			"rate-limited, instead of dropping them")
	cmd.Flags().String("nat-proc-sys-path", config.DefaultProcSysPath,
		"Procfs sysctl root to write the datapath's forwarding sysctls under, such as a writable mount "+
			"of the host's /proc/sys/net at <path>/net")
	cmd.Flags().String("worker-socket", "",
		"Galactic Worker's socket. When set, this shard serves the tenants on its own node through each "+
			"VPC's local veth pair, which it claims from Worker; empty serves them over the fabric only")
	cmd.Flags().String("worker-token-file", "",
		"The projected ServiceAccount token presented to Galactic Worker (default "+
			"/var/run/secrets/galactic-worker/token)")
	cmd.Flags().Bool("build-info", false, "Print build information and exit")
	cmd.Flags().BoolP("version", "V", false, "Print version and exit")
	logOpts.BindFlags(cmd.PersistentFlags())
	return cmd
}
