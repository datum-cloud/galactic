// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command tailnet-control is the tailnet coordination server. "serve"
// speaks the Tailscale control protocol to devices and tailnet provider
// pods, registers devices as TailnetDevices, and issues each Tailnet's
// EdgeService. With --external-provider it also reconciles each
// ExternalTailnet into an EdgeService and an auth key copy for that
// provider. One replica serves at a time, the leader; it serves its
// metrics at /metrics on --metrics-listen. "generate-key" prints a new
// Noise private key for --control-key-file.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"go.miloapis.com/instrumentation/metrics"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/certreload"
	"go.datum.net/galactic/internal/cloud/leaderelection"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/control"
	"go.datum.net/galactic/internal/edge/tailnet/external"
	"go.datum.net/galactic/internal/logging"
	"go.datum.net/galactic/internal/metadata"
)

func main() {
	if err := newRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCommand() *cobra.Command {
	var logOpts logging.Options
	cmd := &cobra.Command{
		Use:          "tailnet-control",
		Short:        "Coordinate Tailscale devices and tailnet provider pods",
		Version:      metadata.Version,
		SilenceUsage: true,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return logOpts.Setup()
		},
	}
	logOpts.BindFlags(cmd.PersistentFlags())
	cmd.AddCommand(newServeCommand(), newGenerateKeyCommand())
	return cmd
}

type serveOptions struct {
	listen, metricsListen, healthListen, certFile, keyFile, controlKeyFile string
	provider, providerNamespace, providerSA, audience, namespace           string
	externalProvider, externalProviderNamespace                            string
	minCapabilityVersion                                                   int
	leaderElect                                                            bool
	slots                                                                  slotOptions
}

// slotOptions are the flags that expose each provider slot through its own
// UDP EdgeListener.
type slotOptions struct {
	count                                  int
	addresses                              []string
	basePort, healthPort                   int
	namespace, ingressPolicy, egressPolicy string
}

func (o *slotOptions) bind(f *pflag.FlagSet) {
	f.IntVar(&o.count, "slots", 0,
		"Provider StatefulSet slots to expose, one UDP EdgeListener each; 0 writes none")
	f.StringSliceVar(&o.addresses, "slot-addresses", nil,
		"Public addresses every slot listener shares: one IPv6, one IPv4 or one of each")
	f.IntVar(&o.basePort, "slot-base-port", 41641, "Slot 0's UDP port; slot i serves on this port plus i")
	f.IntVar(&o.healthPort, "slot-health-port", 9191, "TCP port the gateway probes on each slot's provider pod")
	f.StringVar(&o.namespace, "slot-namespace", "galactic-system",
		"Gateway namespace holding the provider's ingress gVPC and the slots' EdgeServices and EdgeListeners")
	f.StringVar(&o.ingressPolicy, "slot-ingress-policy", "",
		"TrafficPolicy in --slot-namespace for traffic the slots deliver to the provider; empty denies all")
	f.StringVar(&o.egressPolicy, "slot-egress-policy", "",
		"TrafficPolicy in --slot-namespace for traffic the provider sends through its slot; empty denies all")
}

// config returns the slot configuration the flags describe.
func (o *slotOptions) config(provider string) (tailnet.SlotConfig, error) {
	c := tailnet.SlotConfig{Provider: provider, Namespace: o.namespace, Slots: o.count}
	if o.count == 0 {
		return c, nil
	}
	if o.count < 0 || o.basePort < 1 || o.basePort > 65535 || o.healthPort < 1 || o.healthPort > 65535 {
		return c, errors.New("--slots, --slot-base-port and --slot-health-port must be positive, the ports at most 65535")
	}
	for _, a := range o.addresses {
		addr, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			return c, fmt.Errorf("--slot-addresses: %w", err)
		}
		c.Addresses = append(c.Addresses, addr)
	}
	c.BasePort, c.HealthPort = uint16(o.basePort), uint16(o.healthPort)
	if o.ingressPolicy != "" || o.egressPolicy != "" {
		c.TrafficPolicy = &galacticv1alpha1.TrafficPolicyBindingSpec{}
		if o.ingressPolicy != "" {
			c.TrafficPolicy.IngressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: o.ingressPolicy}
		}
		if o.egressPolicy != "" {
			c.TrafficPolicy.EgressPolicyRef = &galacticv1alpha1.LocalPolicyReference{Name: o.egressPolicy}
		}
	}
	return c, c.Validate()
}

func newServeCommand() *cobra.Command {
	o := &serveOptions{}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the Tailscale control protocol and issue tailnet EdgeServices",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return serve(cmd.Context(), o) },
	}
	f := cmd.Flags()
	f.StringVar(&o.listen, "listen", ":8443", "Control protocol listen address")
	f.StringVar(&o.certFile, "tls-cert", "", "Server certificate, reread on change; empty serves plain HTTP")
	f.StringVar(&o.keyFile, "tls-key", "", "Server key, reread on change; empty serves plain HTTP")
	f.StringVar(&o.metricsListen, "metrics-listen", ":9189", "TCP address serving /metrics over plain HTTP")
	f.StringVar(&o.healthListen, "health-listen", ":8081", "TCP address serving /healthz and /readyz")
	f.StringVar(&o.controlKeyFile, "control-key-file", "/etc/tailnet-control/key/control.key",
		"File holding the server's Noise private key, as generate-key prints it")
	f.StringVar(&o.provider, "provider", "", "EdgeProvider the tailnets' EdgeServices grant (required)")
	f.StringVar(&o.providerNamespace, "provider-namespace", "",
		"Namespace of the provider's EdgeInstances and EdgeRoutes (required)")
	f.StringVar(&o.providerSA, "provider-service-account", "",
		"namespace/name of the ServiceAccount the provider pods run as (required)")
	f.StringVar(&o.externalProvider, "external-provider", "",
		"EdgeProvider the ExternalTailnets' EdgeServices grant; empty leaves ExternalTailnets unreconciled")
	f.StringVar(&o.externalProviderNamespace, "external-provider-namespace", "",
		"Namespace of the external provider's instances, reports and auth key copies")
	f.StringVar(&o.audience, "audience", control.DefaultAudience, "Audience of the provider pods' tokens")
	f.IntVar(&o.minCapabilityVersion, "min-capability-version", int(control.DefaultMinCapabilityVersion),
		"Oldest Tailscale client capability version served")
	f.BoolVar(&o.leaderElect, "leader-elect", true, "Elect one serving replica")
	f.StringVar(&o.namespace, "namespace", os.Getenv("POD_NAMESPACE"),
		"Namespace of the leader election Lease (env POD_NAMESPACE)")
	o.slots.bind(f)
	return cmd
}

func serve(ctx context.Context, o *serveOptions) error {
	saNS, saName, ok := strings.Cut(o.providerSA, "/")
	if o.provider == "" || o.providerNamespace == "" || !ok || saNS == "" || saName == "" {
		return errors.New("--provider, --provider-namespace and --provider-service-account namespace/name are required")
	}
	if o.leaderElect && o.namespace == "" {
		return errors.New("--namespace or POD_NAMESPACE is required with --leader-elect")
	}
	if (o.certFile == "") != (o.keyFile == "") {
		return errors.New("--tls-cert and --tls-key are set together")
	}
	if (o.externalProvider == "") != (o.externalProviderNamespace == "") {
		return errors.New("--external-provider and --external-provider-namespace are set together")
	}
	slots, err := o.slots.config(o.provider)
	if err != nil {
		return err
	}
	controlKey, err := readControlKey(o.controlKeyFile)
	if err != nil {
		return err
	}
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cloudv1alpha1.AddToScheme(scheme))
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme,
		// The instrumentation registry is served on --metrics-listen.
		Metrics:                       metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress:        o.healthListen,
		LeaderElection:                o.leaderElect,
		LeaderElectionID:              "tailnet-control",
		LeaderElectionNamespace:       o.namespace,
		LeaderElectionConfig:          leaderelection.RestConfig(cfg),
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		return fmt.Errorf("create manager: %w", err)
	}
	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	srv := control.New(control.Config{
		Cache:                  mgr.GetClient(),
		Direct:                 direct,
		Reviewer:               control.KubeTokenReviewer{Client: direct, Audience: o.audience},
		Key:                    controlKey,
		Provider:               o.provider,
		ProviderNamespace:      o.providerNamespace,
		ProviderServiceAccount: admission.ServiceAccount{Namespace: saNS, Name: saName},
		MinCapabilityVersion:   tailcfg.CapabilityVersion(o.minCapabilityVersion),
		Slots:                  slots,
		Log:                    slog.Default(),
	})
	if ctx == nil {
		ctx = context.Background()
	}
	if err := srv.Setup(ctx, mgr); err != nil {
		return err
	}
	if o.externalProvider != "" {
		// Controllers run on the leader only, as the control server does.
		if err := (&external.Reconciler{Client: direct, Reader: mgr.GetClient(), Provider: o.externalProvider,
			ProviderNamespace: o.externalProviderNamespace}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	cs := &controlServer{listen: o.listen, handler: srv.Handler()}
	if o.certFile != "" {
		certs := &certreload.Reloader{CertFile: o.certFile, KeyFile: o.keyFile}
		if _, err := certs.GetCertificate(nil); err != nil {
			return err
		}
		cs.tls = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate}
	} else {
		// Noise encrypts the control protocol itself, but the /key reply
		// and the upgrade are plain; terminate TLS in front of the server.
		slog.Warn("serving plain HTTP; terminate TLS in front of the control server", "listen", o.listen)
	}
	if err := mgr.Add(cs); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("serving", cs.ready); err != nil {
		return err
	}
	metricsSrv := newMetricsServer(o.metricsListen)
	go func() {
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("metrics server", "error", err)
		}
	}()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = metricsSrv.Shutdown(shutdown)
	}()
	slog.Info("starting", "listen", o.listen, "tls", cs.tls != nil, "provider", o.provider,
		"providerNamespace", o.providerNamespace, "minCapabilityVersion", o.minCapabilityVersion, "slots", slots.Slots)
	return mgr.Start(ctrl.SetupSignalHandler())
}

// controlServer serves the control protocol on the leader only, so the
// replica holding the live session state is the one clients reach. Its
// readiness check passes only while it serves.
type controlServer struct {
	listen  string
	handler http.Handler
	tls     *tls.Config
	serving atomic.Bool
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (c *controlServer) NeedLeaderElection() bool { return true }

// Start implements manager.Runnable.
func (c *controlServer) Start(ctx context.Context) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", c.listen)
	if err != nil {
		return err
	}
	if c.tls != nil {
		l = tls.NewListener(l, c.tls)
	}
	srv := &http.Server{
		Handler:           c.handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(l) }()
	c.serving.Store(true)
	defer c.serving.Store(false)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Map streams are long-polls; closing ends them, and clients reconnect
	// to the next leader.
	_ = srv.Shutdown(shutdown)
	return srv.Close()
}

func (c *controlServer) ready(*http.Request) error {
	if !c.serving.Load() {
		return errors.New("not serving: not the leader")
	}
	return nil
}

// readControlKey reads the Noise private key in path.
func readControlKey(path string) (key.MachinePrivate, error) {
	var k key.MachinePrivate
	b, err := os.ReadFile(path)
	if err != nil {
		return k, fmt.Errorf("--control-key-file: %w", err)
	}
	if err := k.UnmarshalText([]byte(strings.TrimSpace(string(b)))); err != nil || k.IsZero() {
		return k, fmt.Errorf("--control-key-file %s does not hold a key from generate-key", path)
	}
	return k, nil
}

func newGenerateKeyCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "generate-key",
		Short: "Print a new Noise private key for --control-key-file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := key.NewMachine().MarshalText()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), string(b))
			return err
		},
	}
}

// newMetricsServer serves the process's metrics at /metrics on addr.
func newMetricsServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
