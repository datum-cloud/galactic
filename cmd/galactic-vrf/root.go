// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	authorizationv1 "k8s.io/api/authorization/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/ingresssidecar"
	"go.datum.net/galactic/internal/logging"
	"go.datum.net/galactic/internal/metadata"
	"go.datum.net/galactic/pkg/workerclient"
)

const (
	appName = "galactic-vrf"

	appDesc = `Galactic ingress sidecar: per-pod VPC backend VRF and route lifecycle

 Find more information at: https://www.datum.net/docs`
)

// apiProbeInterval, apiSyncLimit, resyncLimit, settleLimit and callLimit override
// ingresssidecar's defaults when set, so tests can shorten them.
var apiProbeInterval, apiSyncLimit, resyncLimit, settleLimit, callLimit time.Duration

// sidecarMetrics are the sidecar's metrics, all on the instrumentation
// library's registry.
type sidecarMetrics struct {
	store       *ingresssidecar.Metrics
	lifecycle   *ingresssidecar.LifecycleMetrics
	convergence *ingresssidecar.ConvergenceMetrics
	inputs      *ingresssidecar.InputMetrics
	datapath    *ingresssidecar.DatapathMetrics
	nodeSource  *ingresssidecar.NodeSourceMetrics
	claims      *ingresssidecar.ClaimMetrics
	api         *ingresssidecar.APIMetrics
}

// newSidecarMetrics creates every metric the sidecar serves, configured from
// cfg, and registers the collectors among them. runCmd calls it once.
func newSidecarMetrics(cfg *config.VRFConfig) sidecarMetrics {
	m := sidecarMetrics{
		store:       ingresssidecar.NewMetrics(),
		lifecycle:   ingresssidecar.NewLifecycleMetrics(cfg.SweepInterval, cfg.TeardownGracePeriod),
		convergence: ingresssidecar.NewConvergenceMetrics(),
		inputs:      ingresssidecar.NewInputMetrics(),
		datapath:    ingresssidecar.NewDatapathMetrics(),
		nodeSource:  ingresssidecar.NewNodeSourceMetrics(),
		claims:      ingresssidecar.NewClaimMetrics(),
		api:         ingresssidecar.NewAPIMetrics(),
	}
	// The startup, sweep, datapath and node source collectors describe the
	// in-pod encapsulation's Store. Without it they would sit at their
	// initial values, which the documented queries read as a stalled
	// sidecar, so they are served only when it runs.
	if cfg.InPodEncapsulation {
		m.lifecycle.MustRegister()
		m.datapath.MustRegister()
		m.nodeSource.MustRegister()
	}
	return m
}

// sidecarParts is what runCmd wires, as the configuration selects it.
type sidecarParts struct {
	// store runs the in-pod encapsulation: the EndpointSlice Store, its
	// reconciler, its startup and sweep, and the node source address
	// resolver.
	store bool
	// pruneInPodEncapsulation removes, once at start, the in-pod
	// encapsulation an earlier sidecar left in the pod and the node's maps.
	pruneInPodEncapsulation bool
	// podLink configures the pod end of each claim's routed link.
	podLink ingresssidecar.PodLink
}

// claimRetryWait bounds the wait before a claim call's one retry.
const claimRetryWait = 10 * time.Millisecond

// newRoutedPodLink is replaced in tests, which may not create links.
var newRoutedPodLink = func() ingresssidecar.PodLink { return ingresssidecar.NewRoutedPodLink() }

// partsFor returns the parts cfg selects. With in-pod encapsulation the Store
// creates each VPC's VRF and encapsulates traffic to backends on other nodes,
// and the routed link carries only Local backends. Without it, the claims
// path creates each VRF and sends all of its traffic over the routed link.
func partsFor(cfg *config.VRFConfig) sidecarParts {
	if cfg.InPodEncapsulation {
		return sidecarParts{store: true, podLink: ingresssidecar.NewKernelPodLink()}
	}
	return sidecarParts{pruneInPodEncapsulation: true, podLink: newRoutedPodLink()}
}

// setupStore registers the in-pod encapsulation's EndpointSlice reconciler
// and node source address resolver with mgr, and returns the Store.
func setupStore(mgr ctrl.Manager, cfg *config.VRFConfig, m sidecarMetrics) (*ingresssidecar.Store, error) {
	backend := ingresssidecar.NewKernelBackend()
	store := ingresssidecar.NewStore(backend, cfg.TeardownGracePeriod, m.store)
	store.SetConvergenceMetrics(m.convergence)
	store.SetInputMetrics(m.inputs)
	store.SetDatapathMetrics(m.datapath)
	store.SetNodeSourceMetrics(m.nodeSource)

	// This node's own SRv6 SID, the source usid_egress stamps into every
	// outer header it pushes for a backend on another node. It is read from
	// this node's BGPRouter: nothing visible inside Envoy's pod namespace,
	// which is where this sidecar always runs, identifies the node's SID.
	ingresssidecar.SetNodeSourceAddressResolver(
		ingresssidecar.NewK8sNodeSourceAddressResolver(mgr.GetClient(), cfg.NodeName, cfg.Namespace),
	)

	if err := (&ingresssidecar.Reconciler{Store: store}).SetupWithManager(mgr); err != nil {
		return nil, fmt.Errorf("setup EndpointSlice controller: %w", err)
	}
	return store, nil
}

// runCmd is the application startup. The Worker claim runner holds one
// socket claim per VPC with Galactic Worker and configures the routed link
// Worker gives each claim. With in-pod encapsulation, it also registers the
// ingress sidecar's reconciler against a cluster-scoped EndpointSlice watch,
// then seeds the store from live API state and runs its startup inventory and
// periodic sweep. Without, it first prunes what an in-pod encapsulating
// sidecar left behind.
func runCmd(cfg *config.VRFConfig) error {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(bgpv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cloudv1alpha1.AddToScheme(scheme))

	selector, err := labels.Parse(cfg.AttachmentSelector)
	if err != nil {
		// Validate already parsed it.
		return fmt.Errorf("parse attachment selector: %w", err)
	}

	restCfg := ctrl.GetConfigOrDie()
	if cfg.APISocket != "" {
		// Every client below derives from this one config: the watch, the
		// uncached reader, the RBAC pre-flight, the gateway publisher and the
		// node-source resolver.
		dialAPIThroughSocket(restCfg, cfg.APISocket)
		slog.Info("reaching the Kubernetes API through unix socket", "socket", cfg.APISocket)
	}

	lists := ingresssidecar.NewListProgress()
	restCfg.Wrap(lists.Wrap)

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		MapperProvider:         staticRESTMapper,
		HealthProbeBindAddress: fmt.Sprintf(":%d", cfg.HealthPort),
		Metrics: metricsserver.Options{
			BindAddress: fmt.Sprintf(":%d", cfg.MetricsPort),
		},
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}

	ctx, cancel := context.WithCancel(ctrl.SetupSignalHandler())
	defer cancel()

	// Pre-flight RBAC check.
	checkWatchPermissions(mgr)

	m := newSidecarMetrics(cfg)
	parts := partsFor(cfg)

	var store *ingresssidecar.Store
	if parts.store {
		if store, err = setupStore(mgr, cfg, m); err != nil {
			return err
		}
	}
	if parts.pruneInPodEncapsulation {
		pruneInPodEncapsulation()
	}

	informers, err := ingresssidecar.RegisterClaimInputs(ctx, mgr.GetCache())
	if err != nil {
		return fmt.Errorf("register the claim inputs: %w", err)
	}
	lists.Track(informers)
	api := &ingresssidecar.APIConnection{Probe: ingresssidecar.ProbeWatched(mgr.GetAPIReader()),
		WaitForSync: mgr.GetCache().WaitForCacheSync, Progress: lists.Bytes, Metrics: m.api,
		Interval: apiProbeInterval, SyncLimit: apiSyncLimit,
		Log: slog.Default().With("component", "kubernetes-api")}
	claimLog := slog.Default().With("component", "worker-claims")
	inputs := &ingresssidecar.KubeClaimInputs{Reader: mgr.GetClient(), Namespace: cfg.PodNamespace,
		Selector: selector, Node: cfg.NodeName, Log: claimLog}
	podLink := parts.podLink
	runner := &ingresssidecar.ClaimsRunner{
		Dial: func(ctx context.Context) (*workerclient.Client, error) {
			// Every sweep retries a refused claim, so a call itself retries
			// once and at once: one VPC's claim does not hold up the others.
			return workerclient.Dial(ctx, workerclient.Options{SocketPath: cfg.WorkerSocket,
				TokenFile: cfg.WorkerTokenFile, Attempts: 2, RetryMin: claimRetryWait, RetryMax: claimRetryWait})
		},
		Build: func(c ingresssidecar.ClaimClient) *ingresssidecar.Claims {
			claims := ingresssidecar.NewClaims(c, inputs, podLink, cfg.NodeName, m.claims)
			if resyncLimit != 0 {
				claims.SetResyncLimit(resyncLimit)
			}
			if settleLimit != 0 {
				claims.SetSettleTimeout(settleLimit)
			}
			if callLimit != 0 {
				claims.SetCallTimeout(callLimit)
			}
			return claims
		},
		Cache:    mgr.GetCache(),
		Interval: cfg.SweepInterval,
		Metrics:  m.claims,
		Log:      claimLog,
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return fmt.Errorf("add health check: %w", err)
	}
	if cfg.ReadyWithoutAPI {
		runner.WithoutAPI = api.StartedWithoutAPI
	}
	if err := mgr.AddReadyzCheck("worker-claims", func(*http.Request) error { return runner.Ready() }); err != nil {
		return fmt.Errorf("add readiness check: %w", err)
	}
	if store != nil {
		// Without this a proxy reports Ready while routes it wants are still
		// unapplied, as after a node reboot that outruns the datapath. Only
		// with --ready-without-api, and only while the sidecar has had no
		// Kubernetes API since it started, is there no seed to wait for and
		// worker-claims alone decides. Otherwise one failed probe at boot
		// would let the proxy report Ready before its routes are applied.
		if err := mgr.AddReadyzCheck("datapath", newDatapathCheck(store.Ready,
			func() bool { return cfg.ReadyWithoutAPI && api.StartedWithoutAPI() })); err != nil {
			return fmt.Errorf("add datapath readiness check: %w", err)
		}
	}

	// Startup seed, then inventory, then the periodic sweep. Every
	// EndpointSlice existing at boot must be visible to the store before
	// inventory or a sweep runs, or a live VPC could be misjudged as
	// orphaned.
	//
	// Waiting for the cache to sync is not enough: that guarantees the
	// informer's initial list landed in the cache, not that the
	// controller's own reconciles have drained the workqueue that list
	// fed, so on a busy node at boot the two race. Seeding uses the
	// manager's uncached reader, which depends on neither.
	if store != nil {
		go ingresssidecar.RunStartup(ctx, mgr.GetAPIReader(), store, cfg.SweepInterval, m.lifecycle)
	}

	if err := runTogether(ctx,
		func(ctx context.Context) error { return startManager(ctx, mgr, api.Synced) },
		runner.Start,
		api.Run,
	); err != nil {
		return err
	}

	// Without an error, only a signal ends the parts above.
	//
	// No kernel teardown on exit: the pod's state is left for the next
	// container to reconcile from scratch, since a live Envoy container beside
	// a dying sidecar mid-rollout would otherwise blackhole in-flight
	// connections. The claim runner releases the Worker claims, so the
	// proxy's next pod takes the routed links over at once.
	return nil
}

// startManager runs mgr until ctx ends. Once ctx has ended,
// controller-runtime still waits for caches that have not synced, which without
// the Kubernetes API never happens. Only its HTTP servers have started by then,
// so startManager does not wait for it.
func startManager(ctx context.Context, mgr ctrl.Manager, synced func() bool) error {
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("manager exited: %w", err)
		}
		return nil
	case <-ctx.Done():
	}
	if !synced() {
		return nil
	}
	if err := <-done; err != nil {
		return fmt.Errorf("manager exited: %w", err)
	}
	return nil
}

// runTogether runs every part until ctx ends or one part returns, then stops
// the rest, waits for them and returns the first error.
func runTogether(ctx context.Context, parts ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, len(parts))
	for _, part := range parts {
		go func() { done <- part(ctx) }()
	}
	var first error
	for range parts {
		if err := <-done; first == nil {
			first = err
		}
		cancel()
	}
	return first
}

// staticRESTMapper maps the kinds the sidecar uses without asking the API
// server, so that a sidecar can start while the server is unreachable.
func staticRESTMapper(*rest.Config, *http.Client) (meta.RESTMapper, error) {
	m := meta.NewDefaultRESTMapper(nil)
	m.Add(discoveryv1.SchemeGroupVersion.WithKind("EndpointSlice"), meta.RESTScopeNamespace)
	m.Add(cloudv1alpha1.GroupVersion.WithKind("VPCAttachment"), meta.RESTScopeNamespace)
	m.Add(bgpv1alpha1.GroupVersion.WithKind("BGPRouter"), meta.RESTScopeNamespace)
	m.Add(authorizationv1.SchemeGroupVersion.WithKind("SelfSubjectAccessReview"), meta.RESTScopeRoot)
	return m, nil
}

// pruneInPodEncapsulation runs ingresssidecar.PruneInPodEncapsulation and
// logs its outcome. A failure is not fatal: the routed link's default route,
// which the claims path installs, is what carries the traffic.
func pruneInPodEncapsulation() {
	log := slog.Default().With("component", "in-pod-prune")
	res, err := ingresssidecar.PruneInPodEncapsulation()
	if res.Total() > 0 {
		log.Info("removed the in-pod encapsulation an earlier sidecar left", "vethLinks", res.VethLinks,
			"redirectRoutes", res.RedirectRoutes, "seg6Routes", res.Seg6Routes, "mapRows", res.MapRows)
	}
	if err != nil {
		log.Warn("could not remove all of the in-pod encapsulation an earlier sidecar left; continuing",
			"error", err)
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
				fmt.Printf("galactic-vrf version %s\n", metadata.Version)
				return nil
			}

			cfg := config.NewVRFConfig()
			cfg.BindFlags(cmd.Flags())
			if err := cfg.Validate(); err != nil {
				return err
			}
			return runCmd(cfg)
		},
	}

	cmd.Flags().IntP("metrics-port", "",
		config.DefaultVRFMetricsPort,
		"Metrics listen port")
	cmd.Flags().DurationP("teardown-grace-period", "",
		config.DefaultVRFTeardownGracePeriod,
		"Delay before tearing down a route/VRF after it drops out of desired state")
	cmd.Flags().DurationP("sweep-interval", "",
		config.DefaultVRFSweepInterval,
		"How often to re-check pending teardowns")
	cmd.Flags().Int("health-port", config.DefaultVRFHealthPort,
		"Port serving /healthz and /readyz; ready, and from then on, once each VPC's Worker claim is configured "+
			"or refused, or after 30 seconds")
	cmd.Flags().StringP("node-name", "", "",
		"This node's name, as Worker, the proxy's VPCAttachments and the node's BGPRouter record it "+
			"(env "+config.EnvVRFNodeName+" or legacy NODE_NAME); required")
	cmd.Flags().StringP("namespace", "", config.DefaultNamespace,
		"Namespace of the node's BGPRouter")
	cmd.Flags().String("pod-namespace", "",
		"The proxy pod's namespace, which holds its VPCAttachments (env "+config.EnvVRFPodNamespace+"); required")
	cmd.Flags().String("attachment-selector", "",
		"Label selector of the proxy's own VPCAttachments, one per VPC and node, which NSO creates (env "+
			config.EnvVRFAttachmentSelector+"); required")
	cmd.Flags().String("worker-socket", "",
		"Galactic Worker's unix socket (env "+config.EnvVRFWorkerSocket+")")
	cmd.Flags().String("worker-token-file", "",
		"The pod's projected token for Galactic Worker (env "+config.EnvVRFWorkerTokenFile+")")
	cmd.Flags().StringP("api-socket", "", "",
		"Absolute path to a unix socket served by a per-node proxy that forwards bytes to the Kubernetes API "+
			"server; when set, every API connection is dialed through it while TLS and credentials stay "+
			"end to end (env "+config.EnvVRFAPISocket+")")
	cmd.Flags().Bool("ready-without-api", false,
		"Report ready when the sidecar started while the Kubernetes API was unreachable and Galactic Worker "+
			"answers, so the proxy serves "+
			"traffic that needs no VPC route while VPC backends fail (env "+config.EnvVRFReadyWithoutAPI+")")
	cmd.Flags().Bool(config.FlagVRFInPodEncapsulation, config.DefaultVRFInPodEncapsulation,
		"Encapsulate traffic to backends on other nodes inside the pod, watching EndpointSlices, and route only "+
			"backends on this node over Worker's routed link (env "+config.EnvVRFInPodEncapsulation+"). Only for "+
			"nodes whose CNI forwards pod-sourced SRv6. Galactic Worker is still required; slated for removal")
	cmd.Flags().Bool("build-info", false, "Print build information and exit")
	cmd.Flags().BoolP("version", "V", false, "Print version and exit")
	logOpts.BindFlags(cmd.PersistentFlags())
	return cmd
}

// newDatapathCheck returns the readiness check for the in-pod encapsulation's
// routes. ready is the Store's check, and bypass says whether the sidecar is
// ready without the Kubernetes API, when there is no seed to wait for. Once
// the check has passed it keeps passing, like the claims check: the API
// coming back must not take a ready pod out of service while the seed that
// follows runs.
func newDatapathCheck(ready func() error, bypass func() bool) healthz.Checker {
	var passed atomic.Bool
	return func(*http.Request) error {
		if passed.Load() {
			return nil
		}
		if !bypass() {
			if err := ready(); err != nil {
				return err
			}
		}
		passed.Store(true)
		return nil
	}
}
