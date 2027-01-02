// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"go.miloapis.com/instrumentation/metrics"
	"google.golang.org/grpc"
	grpchealth "google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/controller"
	"go.datum.net/galactic/internal/edge/listener"
	"go.datum.net/galactic/internal/gateway"
	"go.datum.net/galactic/internal/gateway/localhandoff"
	"go.datum.net/galactic/internal/logging"
	"go.datum.net/galactic/internal/metadata"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpdispatch"
	"go.datum.net/galactic/internal/plumbing/ebpf/xdpmode"
	"go.datum.net/galactic/internal/plumbing/sysctl"
)

const (
	appName = "galactic-gateway"

	appDesc = `Galactic edge XDP DSR load balancer

 Find more information at: https://www.datum.net/docs`
)

// runCmd is the application startup: it loads and attaches the edge eBPF
// datapath to this node's public interface and registers the reconcilers that
// drive it. There is no BGP runtime here at all; the reconcilers only create
// and delete BGPAdvertisement CRDs, which the co-located router picks up.
func runCmd(cfg *config.GatewayConfig) error {
	nodeName := cfg.NodeName
	metricsPort := cfg.MetricsPort
	grpcHealthPort := cfg.GRPCHealthPort

	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(bgpv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cloudv1alpha1.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))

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
	// health server's own Serve failure below. See the cause check after the
	// manager returns.
	ctx, cancel := context.WithCancelCause(ctrl.SetupSignalHandler())
	defer cancel(nil)

	// The health server defaults its overall service to serving, which must be
	// overridden to not-serving here, immediately: otherwise a probe sees
	// healthy for the whole window before the datapath is even attached. It
	// flips to serving further down, once the datapath is attached and the
	// rule table is reachable.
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
		// carries it out through the manager below, like any other fatal
		// startup error.
		if serveErr := grpcSrv.Serve(lis); serveErr != nil {
			cancel(fmt.Errorf("gRPC health server: %w", serveErr))
		}
	}()
	go func() {
		<-ctx.Done()
		grpcSrv.GracefulStop()
	}()

	// Pre-flight RBAC check: a watch the role denies fails startup. The
	// EdgeListener watch exists only where the API server serves the kind.
	listenersServed, err := listener.ListenerAPIServed(mgr.GetRESTMapper())
	if err != nil {
		return err
	}
	rbacCtx, cancelRBAC := context.WithTimeout(ctx, 30*time.Second)
	err = checkWatchPermissions(rbacCtx, mgr.GetClient(), cfg.ProjectServices, listenersServed)
	cancelRBAC()
	if err != nil {
		return err
	}
	scope := controller.ServiceScope{
		ProjectServices:  cfg.ProjectServices,
		GatewayNamespace: cfg.Namespace,
		VIPPrefixes:      cfg.ProjectVIPPrefixes,
	}

	// IPv4 VIPs and backend health need read access to ServiceVIPBindings.
	// The pre-flight above already fails startup without it, since the
	// gateway watches bindings for every rule; these reviews still fail
	// startup when they cannot be made, so the restart checks again.
	reviewCtx, cancelReview := context.WithTimeout(ctx, 30*time.Second)
	ipv4VIPs, err := resolveIPv4VIPs(reviewCtx, mgr.GetClient(), cfg.IPv4VIPs)
	if err != nil {
		cancelReview()
		return err
	}
	backendHealth, err := resolveBackendHealth(reviewCtx, mgr.GetClient(), cfg.BackendHealth)
	cancelReview()
	if err != nil {
		return err
	}

	// Load and attach the edge eBPF datapath. Always a real datapath, never a
	// no-op: configuration validation rejects an empty public interface before
	// this is reached, and an empty SRv6 address is derived from this node's
	// BGPRouter first.
	//
	// Readiness, on its own gRPC health service, additionally needs the
	// datapath on every interface it resolves, which can change after startup
	// as bond members come and go. The coverage callback runs on the
	// datapath's watch goroutine, possibly before setup returns, so it only
	// nudges and followCoverage does the work.
	coverageChanged := make(chan struct{}, 1)
	var pathChanged atomic.Pointer[func()]
	coverage := newDatapathCoverage(func() {
		select {
		case coverageChanged <- struct{}{}:
		default:
		}
		if f := pathChanged.Load(); f != nil {
			(*f)()
		}
	})
	var gwDatapath gateway.Datapath = gateway.NoopDatapath{}
	var returnPath controller.ReturnAddrSyncer
	var ipv4 *ipv4Forwarding
	if ipv4VIPs {
		ipv4 = newIPv4Forwarding()
	}
	// locator answers whether edge_lb recognizes this node's own backends
	// (encapSourceIsNodeLocator); it stays nil, never, with no datapath.
	var locator *nodeLocatorCheck
	publicInterfaces := cfg.PublicInterfaces
	// localDeliveryOn is GALACTIC_GATEWAY_LOCAL_DELIVERY: off, the gateway
	// never reports local delivery, whatever the checks below answer.
	localDeliveryOn := cfg.LocalDelivery
	if cfg.DatapathEnabled {
		if err := sysctl.SetProcSysPath(cfg.ProcSysPath); err != nil {
			return err
		}
		encapSrc, err := resolveEncapSource(ctx, mgr.GetAPIReader(), nodeName, cfg.SRv6Address)
		if err != nil {
			return err
		}
		reader, configured := mgr.GetAPIReader(), cfg.SRv6Address
		locator = &nodeLocatorCheck{
			interval: nodeLocatorRecheck,
			now:      time.Now,
			check: func() bool {
				checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				return encapSourceIsNodeLocator(checkCtx, reader, nodeName, configured, encapSrc)
			},
		}
		gwDatapath, err = setupGatewayDatapath(ctx, cfg.PublicInterfaces, cfg.InternalInterfaces, encapSrc,
			xdpConfig{attach: cfg.XDPAttach, mode: cfg.XDPModeSetting}, ipv4, coverage)
		if err != nil {
			return fmt.Errorf("setup edge gateway eBPF datapath: %w", err)
		}
	} else if len(cfg.InternalInterfaces) > 0 {
		// The reconciler below keeps this node's VIPs withdrawn, so nothing
		// is load-balanced here, but backend nodes can still send replies
		// through it, which only edge_return lets past connection tracking.
		turnOffDatapath(ctx, xdpdispatch.PinDir, xdpdispatch.SlotGatewayLB)
		rp, err := setupReturnPath(ctx, cfg.InternalInterfaces,
			xdpConfig{attach: cfg.XDPAttach, mode: cfg.XDPModeSetting}, ipv4, coverage)
		if err != nil {
			return fmt.Errorf("setup edge gateway return path: %w", err)
		}
		returnPath = rp
	} else {
		// Nothing to attach and nothing to load: the reconciler below keeps
		// this node's VIPs withdrawn, so no rule reaches this datapath.
		turnOffDatapath(ctx, xdpdispatch.PinDir, xdpdispatch.SlotGatewayLB, xdpdispatch.SlotGatewayReturn)
	}
	// Backends on this node are handed to their TAPs through Galactic
	// Worker when its socket is configured (internal/gateway/localhandoff).
	// Without it, rows an earlier run left are removed, so those backends
	// are encapsulated again rather than dropped.
	var local *localhandoff.Manager
	var pp *publicPath
	if kdp, ok := gwDatapath.(*gateway.KernelDatapath); ok {
		if cfg.WorkerSocket != "" {
			local = localhandoff.New(nodeName, localhandoff.WorkerclientDial(cfg.WorkerSocket, cfg.WorkerTokenFile),
				kdp.LocalTable(), func() {
					if pp != nil {
						pp.Changed()
					}
				})
		} else if err := clearLocalTable(kdp.LocalTable()); err != nil {
			return err
		}
	}
	pp = newPublicPath(coverage, local)
	nudge := pp.Changed
	pathChanged.Store(&nudge)
	go pp.Run(ctx)
	metrics.MustRegister(&localCollector{local: local, path: pp})
	if local != nil {
		go local.Run(ctx)
	}

	// Only now is the datapath attached and its rule table reachable. Report
	// serving from here on, not from process start.
	healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	go followCoverage(ctx, coverage, healthSrv, coverageChanged)

	// Real quota and telemetry implementations, not stubs. See their own doc
	// comments for what each does and does not cover.
	gwQuota := gateway.NewNodeQuotaEnforcer(gateway.DefaultMaxRulesPerTenant, gateway.DefaultMaxRuleTableEntries)
	gwTelemetry := gateway.NewPrometheusTelemetryEmitter()
	gwEngine := gateway.NewEngine(gwDatapath, gwQuota, gwTelemetry)

	// The gateway engine reconciler. No SRv6 address is passed: this datapath
	// rewrites nothing, so a gateway node has no translation source of its own
	// to publish.
	if err := setupControllers(ctx, mgr, &controller.NetworkGatewayReconciler{
		Client:        mgr.GetClient(),
		Scheme:        mgr.GetScheme(),
		Engine:        gwEngine,
		NodeName:      nodeName,
		APIReader:     mgr.GetAPIReader(),
		Disabled:      !cfg.DatapathEnabled,
		ReturnPath:    returnPath,
		IPv4VIPs:      ipv4VIPs,
		BackendHealth: backendHealth,
		LocalDelivery: func() bool {
			return localDeliveryOn && locator != nil && locator.holds() &&
				usidIngressAttachedToAll(publicInterfaces, usidIngressAttached)
		},
		// Forwarding follows need: on only once an IPv4 VIP is about to load.
		EnsureIPv4Forwarding: ipv4.enable,
		Scope:                scope,
		LocalHandoff:         localHandoffOrNil(local),
		PublicPath:           pp.Current,
		LocalEvents:          pp.events,
	}, &controller.NetworkServiceReconciler{
		Client:    mgr.GetClient(),
		Scheme:    mgr.GetScheme(),
		NodeName:  nodeName,
		APIReader: mgr.GetAPIReader(),
		Scope:     scope,
	}); err != nil {
		return err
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

// followCoverage keeps the readiness service SERVING only while coverage
// reports no missing interface and no side breaking the transport contract,
// until ctx is done: once at the start, then on every nudge from changed.
func followCoverage(ctx context.Context, coverage *datapathCoverage, healthSrv *grpchealth.Server,
	changed <-chan struct{},
) {
	for {
		status := grpc_health_v1.HealthCheckResponse_SERVING
		if len(coverage.Missing()) > 0 || coverage.TransportInvalid() != nil {
			status = grpc_health_v1.HealthCheckResponse_NOT_SERVING
		}
		healthSrv.SetServingStatus(config.GRPCReadinessService, status)

		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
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
				fmt.Printf("galactic-gateway version %s\n", metadata.Version)
				return nil
			}

			cfg := config.NewGatewayConfig()
			cfg.BindFlags(cmd.Flags())
			if err := cfg.Validate(); err != nil {
				return err
			}
			return runCmd(cfg)
		},
	}

	cmd.Flags().StringP("node-name", "n", "", "Kubernetes node name (required)")
	cmd.Flags().IntP("metrics-port", "",
		config.DefaultGatewayMetricsPort,
		"Metrics listen port")
	cmd.Flags().IntP("grpc-health-port", "",
		config.DefaultGatewayGRPCHealthPort,
		"gRPC health check port")
	cmd.Flags().StringP("gateway-public-interfaces", "", "",
		"Comma-separated public/underlay-facing uplink interfaces for the edge DSR load-balancer datapath "+
			"(this or --gateway-public-interface is required)")
	cmd.Flags().StringP("gateway-public-interface", "", "",
		"One public/underlay-facing uplink interface; the one-entry form of --gateway-public-interfaces")
	cmd.Flags().StringP("gateway-internal-interfaces", "", "",
		"Comma-separated compute-facing interfaces whose VIP-sourced return traffic this node "+
			"forwards before netfilter (optional; empty means this node carries no return traffic)")
	cmd.Flags().StringP("gateway-srv6-address", "", "",
		"This gateway node's own SRv6-reachable address, used as the Maglev/DSR encap source "+
			"(optional; empty derives it from this node's BGPRouter)")
	cmd.Flags().StringP("gateway-xdp-attach", "", config.GatewayXDPAttachDispatch,
		"How the datapath reaches its interfaces' XDP hook: \"dispatch\" runs it from the node's shared, "+
			"pinned XDP dispatcher, \"direct\" attaches it")
	cmd.Flags().String(config.FlagXDPMode, xdpmode.SettingAutoValue,
		"XDP attach mode for every Galactic XDP attachment on this host: \"auto\" decides from the NIC "+
			"drivers, \"native\" or \"generic\" forces that mode; galactic-nat on the host must resolve the same")
	cmd.Flags().Bool("gateway-datapath-enabled", true,
		"Run the edge gateway datapath; false keeps the process up but attaches nothing and withdraws "+
			"this node's VIP advertisements")
	cmd.Flags().Bool("gateway-ipv4-vips", false,
		"Serve IPv4 VIPs: load them over the rule's IPv6 backends, which translate them, and advertise "+
			"each once its backends' ServiceVIPBindings are Bound")
	cmd.Flags().Bool("gateway-backend-health", false,
		"Leave a backend its node reports Unhealthy out of the rule's Maglev table, once every gateway "+
			"in the namespace does the same")
	cmd.Flags().Bool("gateway-local-delivery", false,
		"Deliver flows to a backend on this node, reporting status.localDelivery once the SRv6 address "+
			"is the node's locator address and usid_ingress is attached to the public interface")
	cmd.Flags().String("gateway-proc-sys-path", config.DefaultProcSysPath,
		"Procfs sysctl root to write the datapath's forwarding sysctls under, such as a writable mount "+
			"of the host's /proc/sys/net at <path>/net")
	cmd.Flags().Bool("gateway-project-services", false,
		"Serve NetworkServices in project namespaces, after checking their VIP addresses, VPC and claims, "+
			"and trust only NetworkGateways in --gateway-namespace")
	cmd.Flags().String("gateway-namespace", "",
		"The gateway namespace, whose NetworkGateways and NetworkServices are trusted "+
			"(required with --gateway-project-services)")
	cmd.Flags().String("gateway-project-vip-prefixes", "",
		"Comma-separated prefixes the platform allocates load balancer addresses from; a project "+
			"NetworkService with a VIP outside them is refused (required with --gateway-project-services)")
	cmd.Flags().String("gateway-worker-socket", "",
		"galactic-worker's socket. Set, backends on this node are handed to their TAPs through Worker's "+
			"Local handoff instead of encapsulated toward; needs --gateway-xdp-attach=dispatch")
	cmd.Flags().String("gateway-worker-token-file", "",
		"The projected ServiceAccount token presented to galactic-worker (default: the workerclient default)")
	cmd.Flags().Bool("build-info", false, "Print build information and exit")
	cmd.Flags().BoolP("version", "V", false, "Print version and exit")
	logOpts.BindFlags(cmd.PersistentFlags())
	return cmd
}

// setupControllers registers the field index and controllers the manager
// runs: gateways, the gateway engine reconciler, and rules, the rule
// reconciler handling finalizer-guarded teardown ordering and the Accepted
// condition. Every type they watch must be in watchedResources;
// TestWatchedResourcesMatchControllers runs this function to check.
func setupControllers(
	ctx context.Context, mgr ctrl.Manager,
	gateways *controller.NetworkGatewayReconciler, rules *controller.NetworkServiceReconciler,
) error {
	// Register the field index the gateway reconciler queries. It is an index
	// rather than a real API field, so it resolves only if this process's own
	// manager registered it: every reconcile here fails outright without this,
	// even though another binary registers the same index on its own manager.
	//
	// Only this one index, not the full set. This binary's reconcilers query no
	// other, and registering the rest starts live informers for kinds this
	// binary's role grants no access to, which wedges the manager permanently
	// with every controller blocked on cache sync behind forbidden reflector
	// errors.
	if err := controller.RegisterBGPRouterTargetIndex(ctx, mgr); err != nil {
		return fmt.Errorf("register field indexes: %w", err)
	}
	if err := gateways.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setup NetworkGateway controller: %w", err)
	}
	if err := rules.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setup NetworkService controller: %w", err)
	}
	return nil
}
