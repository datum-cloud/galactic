// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

// Package service runs one MASQUE provider pod: a CONNECT-IP server over
// HTTP/3 and HTTP/2 (internal/edge/connectip) in front of the provider adapter
// (internal/edge/masque), and an HTTP server for its probes and metrics.
// cmd/masque-provider and the conformance fixture both run it, and differ
// only in their Authorizer.
package service

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	instmetrics "go.miloapis.com/instrumentation/metrics"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	restclient "k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
	"go.datum.net/galactic/internal/edge/masque/wake"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/timing"
)

// DefaultShutdownTimeout bounds releasing the routes, attachments and lease
// after the transports stop. It fits a 30 second termination grace period.
const DefaultShutdownTimeout = 20 * time.Second

// listenerStopDelay is how long the listener keeps serving after it reports
// its attachment not Ready at shutdown: about the gateway drain delay, while
// core and the gateways stop sending it new flows.
const listenerStopDelay = 5 * time.Second

// listenerStopTimeout bounds the listener's stop: reporting the attachment
// not Ready, then listenerStopDelay.
const listenerStopTimeout = 5*time.Second + listenerStopDelay

// Config configures Run.
type Config struct {
	ManagedEndpoints  bool
	LegacyCoexistence bool
	// LegacyServerName is the TLS name legacy clients send when it differs
	// from the authority host, as it must when the authority is an IP address.
	LegacyServerName string
	// Client reaches the cell's API server as the pod's ServiceAccount.
	Client client.Client
	// Provider is the EdgeProvider this pod runs as.
	Provider string
	// Authority is the host[:port] clients send as :authority.
	Authority string
	// Listen is the UDP address the HTTP/3 server listens on.
	Listen string
	// ListenTCP is the TCP address the HTTP/2 server listens on. Empty
	// serves HTTP/3 only. HTTP/2 needs the process to start with GODEBUG
	// containing http2xconnect=1; Run fails without it.
	ListenTCP string
	// ListenerService is the namespace/name of the EdgeService granting the
	// provider's public listener (PublicListener/v1). When it is set, the
	// servers listen on no pod network address: they serve on Listen's and
	// ListenTCP's ports, which must name no host, on the address of the
	// pod's attachment to that service, bound to the attachment's pod VRF
	// (masque.Listener).
	ListenerService string
	// HealthListen is the TCP address serving /healthz, /readyz and
	// /metrics. Empty serves none of them.
	HealthListen string
	// Pod is this pod's identity.
	Pod masque.Pod
	// Authorizer turns a request's credential into a grant.
	Authorizer masque.Authorizer
	// RequestContext is optional: the CONNECT-IP server's
	// connectip.Config.RequestContext, which passes Authorizer what a request
	// carries beyond its credential, such as a device's proof.
	RequestContext func(*http.Request) context.Context
	// GetCertificate returns the server certificate for each handshake.
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	// Limits bounds the CONNECT-IP server; zero fields take their defaults.
	Limits connectip.Limits
	// ShutdownTimeout is optional; see DefaultShutdownTimeout.
	ShutdownTimeout time.Duration
	// RetireGrace is how long a grant is kept after its client's last
	// request ends; see masque.Config.RetireGrace.
	RetireGrace time.Duration
	// CertificateNamespace is the namespace the managed endpoints'
	// certificate Secrets are read from. Empty means the pod's own, where
	// the endpoints are.
	CertificateNamespace string
	// Log is optional and defaults to slog.Default().
	Log *slog.Logger
}

// newEndpointController returns the controller of the managed endpoints cfg
// describes.
func newEndpointController(cfg Config, registry *endpoints.Registry) *endpoints.Controller {
	return &endpoints.Controller{Client: cfg.Client, Registry: registry, Namespace: cfg.Pod.Namespace,
		Provider: cfg.Provider, PodUID: cfg.Pod.UID, CertificateNamespace: cfg.CertificateNamespace}
}

func validateConfig(cfg Config) error {
	switch {
	case cfg.LegacyCoexistence && (!cfg.ManagedEndpoints || cfg.Authority == "" || cfg.GetCertificate == nil):
		return errors.New("legacy coexistence requires managed endpoints, authority and file certificate")
	case cfg.LegacyServerName != "" && !cfg.LegacyCoexistence:
		return errors.New("legacy server name requires legacy coexistence")
	case cfg.Client == nil || cfg.Authorizer == nil || !cfg.ManagedEndpoints && cfg.GetCertificate == nil:
		return errors.New("client, authorizer and certificate source are required")
	case !canWatch(cfg.Client):
		return errors.New("the client must be able to watch")
	case cfg.Listen == "":
		return errors.New("listen address is required")
	case cfg.ListenTCP != "" && !connectip.ExtendedConnectEnabled():
		return connectip.ErrExtendedConnectDisabled
	}
	return nil
}

func canWatch(c client.Client) bool {
	_, ok := c.(client.WithWatch)
	return ok
}

// Run serves until ctx is done or a component fails. It holds the pod's
// EdgeInstance lease through the adapter, serves CONNECT-IP over HTTP/3 on
// Listen and over HTTP/2 on ListenTCP, or on the public listener when
// ListenerService is set, and reports ready on /readyz while the listeners
// serve and the lease is held.
// On return the server has ended every session, then the adapter released
// the routes, deleted the attachments and released the lease.
func Run(ctx context.Context, cfg Config) error {
	if err := validateConfig(cfg); err != nil {
		return err
	}
	var lcfg *masque.ListenerConfig
	if cfg.ListenerService != "" {
		c, err := listenerConfig(cfg)
		if err != nil {
			return err
		}
		lcfg = &c
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	log = log.With("podName", cfg.Pod.Name)

	claims := &claim.Instance{
		ID: rand.Text(), Clock: timing.BootClock, Params: timing.Params,
		Store: provider.InstanceStore{Client: cfg.Client, Namespace: cfg.Pod.Namespace, Duration: timing.Params.Duration},
	}
	// The endpoint controller, when there is one, passes again whenever the
	// instance's Ready changes. It is created after the adapter, and set
	// before the adapter starts.
	var pokeEndpoints func()
	a, err := masque.New(masque.Config{
		Client: cfg.Client, Provider: cfg.Provider, Pod: cfg.Pod, Authorizer: cfg.Authorizer, Claims: claims,
		OpenDevice: masque.OpenTUN, Log: log, RetireGrace: cfg.RetireGrace,
		LeaseChanged: func() {
			if pokeEndpoints != nil {
				pokeEndpoints()
			}
		},
	})
	if err != nil {
		return err
	}
	serverConfig := connectip.Config{
		Authority: cfg.Authority,
		TLSConfig: &tls.Config{GetCertificate: cfg.GetCertificate, MinVersion: tls.VersionTLS13},
		Limits:    cfg.Limits, Admission: a, Backend: a, Logger: log, RequestContext: cfg.RequestContext,
	}
	var endpointController *endpoints.Controller
	if cfg.ManagedEndpoints {
		registry := endpoints.NewRegistry()
		if cfg.LegacyCoexistence {
			registry, err = endpoints.NewRegistryWithLegacy(cfg.Authority, cfg.LegacyServerName, cfg.GetCertificate)
			if err != nil {
				return err
			}
		}
		serverConfig.TLSConfig.SessionTicketsDisabled = true
		serverConfig.TLSConfig.GetCertificate = registry.GetCertificate
		serverConfig.ResolveEndpoint = registry.Resolve
		endpointController = newEndpointController(cfg, registry)
		if lcfg != nil {
			lcfg.Prepare = endpointController.Prepare
			lcfg.Invalidate = endpointController.Invalidate
			lcfg.Bound = endpointController.Poke
			lcfg.Attached = endpointController.Poke
		}
		pokeEndpoints = endpointController.Poke
	}
	srv, err := connectip.NewServer(serverConfig)
	if err != nil {
		return err
	}
	t, err := newTransports(srv, a, lcfg)
	if err != nil {
		return err
	}
	if endpointController != nil && t.l != nil {
		// The listener is Ready only while the endpoints are prepared, so
		// it looks again whenever the controller's state changes.
		endpointController.Changed = t.l.Poke
		endpointController.ListenerAttachment = t.l.AttachmentName
	}
	// Every socket opens before the instance is registered, so a port that
	// cannot be bound leaves nothing behind in the API. A listener's sockets
	// open once its attachment is programmed.
	var listening atomic.Bool
	ready := func() bool { return listening.Load() && a.Ready() && t.ready() }
	healthReady := ready
	if endpointController != nil {
		endpointController.Ready = ready
		healthReady = func() bool { return ready() && endpointController.Prepared() }
	}
	health, err := serveHealth(ctx, cfg.HealthListen, healthReady, log)
	if err != nil {
		return err
	}
	if err := t.open(ctx, cfg); err != nil {
		return errors.Join(err, health.close())
	}
	if err := a.Start(ctx); err != nil {
		return errors.Join(err, t.closeSockets(), health.close())
	}
	listening.Store(true)
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	if endpointController != nil {
		go endpointController.Run(runCtx)
		go endpointController.Registry.RunExpiry(runCtx)
	}
	t.start(runCtx)
	runErr := make(chan error, 1)
	go func() { runErr <- a.Run(runCtx) }()
	log.Info("serving CONNECT-IP", "listen", cfg.Listen, "listenTCP", cfg.ListenTCP,
		"listenerService", cfg.ListenerService, "authority", cfg.Authority, "provider", cfg.Provider)

	var stopped error
	select {
	case <-ctx.Done():
	case err := <-t.serveErr:
		stopped = fmt.Errorf("HTTP/3 server stopped: %w", err)
	case err := <-t.serveTCPErr:
		stopped = fmt.Errorf("HTTP/2 server stopped: %w", err)
	case err := <-health.errc:
		stopped = fmt.Errorf("health server stopped: %w", err)
	case err := <-runErr:
		// Run ends early only when the instance's lease can never be held.
		// The process must still exit with an error, so the pod restarts.
		if err == nil {
			err = errors.New("adapter stopped before shutdown")
		}
		runErr <- err
	}
	// The listener attachment stops taking new flows first. The server then
	// closes while the listener's sockets are still open, so every client
	// receives a close rather than waiting for its idle timeout, and each
	// request that ends retires its grant. Sessions end before the routes,
	// attachments and lease are released.
	listening.Store(false)
	a.BeginShutdown()
	t.stop()
	_ = srv.Close()
	cancelRun()
	if err := <-runErr; err != nil {
		stopped = errors.Join(stopped, fmt.Errorf("adapter stopped: %w", err))
	}
	sctx, cancel := context.WithTimeout(context.Background(), cmp.Or(cfg.ShutdownTimeout, DefaultShutdownTimeout))
	defer cancel()
	return errors.Join(stopped, t.finish(sctx), a.Shutdown(sctx), health.close())
}

// transports are what the CONNECT-IP server serves on: sockets on the pod
// network, or the public listener, which binds its own.
type transports struct {
	srv *connectip.Server
	l   *masque.Listener
	pc  net.PacketConn
	ln  net.Listener
	// serveErr and serveTCPErr receive the pod network servers' errors, so
	// that a server that stops ends the process. They are nil with a
	// listener, which rebinds its servers itself.
	serveErr, serveTCPErr chan error
	// listenerDone is closed once the listener's Run returns.
	listenerDone chan struct{}
}

func newTransports(srv *connectip.Server, a *masque.Adapter, lcfg *masque.ListenerConfig) (*transports, error) {
	t := &transports{srv: srv, listenerDone: make(chan struct{})}
	if lcfg != nil {
		lcfg.Server, lcfg.StopDelay = srv, listenerStopDelay
		l, err := masque.NewListener(a, *lcfg)
		if err != nil {
			return nil, err
		}
		t.l = l
	}
	return t, nil
}

// ready reports whether the listener, if any, is serving.
func (t *transports) ready() bool { return t.l == nil || t.l.Serving() }

// open opens the pod network sockets. With a listener it opens nothing.
func (t *transports) open(ctx context.Context, cfg Config) error {
	if t.l != nil {
		return nil
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", cfg.Listen)
	if err != nil {
		return err
	}
	t.pc = pc
	if cfg.ListenTCP != "" {
		if t.ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.ListenTCP); err != nil {
			return errors.Join(err, t.closeSockets())
		}
	}
	return nil
}

func (t *transports) closeSockets() error {
	var errs []error
	if t.pc != nil {
		errs = append(errs, t.pc.Close())
	}
	if t.ln != nil {
		errs = append(errs, t.ln.Close())
	}
	return errors.Join(errs...)
}

// start serves on the pod network sockets, or runs the listener until ctx
// ends.
func (t *transports) start(ctx context.Context) {
	if t.l != nil {
		go func() {
			defer close(t.listenerDone)
			t.l.Run(ctx)
		}()
		return
	}
	close(t.listenerDone)
	t.serveErr = make(chan error, 1)
	go func() { t.serveErr <- t.srv.Serve(t.pc) }()
	if t.ln != nil {
		t.serveTCPErr = make(chan error, 1)
		go func() { t.serveTCPErr <- t.srv.ServeTLS(t.ln) }()
	}
}

// stop reports the listener attachment not Ready, so gateways send it no new
// flows, then closes the server and, after it, the listener's sockets, so
// that the server can still send its clients a close on them.
func (t *transports) stop() {
	if t.l == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), listenerStopTimeout)
	defer cancel()
	t.l.Stop(ctx)
}

// finish waits for the listener's Run, which ends with the run context, and
// deletes its attachment. Call it before the adapter releases the lease.
func (t *transports) finish(ctx context.Context) error {
	<-t.listenerDone
	if t.l == nil {
		return nil
	}
	if err := t.l.Delete(ctx); err != nil {
		return fmt.Errorf("delete listener attachment: %w", err)
	}
	return nil
}

// listenerConfig returns the listener cfg asks for, without its server.
func listenerConfig(cfg Config) (masque.ListenerConfig, error) {
	ns, name, ok := strings.Cut(cfg.ListenerService, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return masque.ListenerConfig{}, fmt.Errorf("listener service %q is not namespace/name", cfg.ListenerService)
	}
	udp, err := portOnly(cfg.Listen)
	if err != nil {
		return masque.ListenerConfig{}, fmt.Errorf("listen address with a listener: %w", err)
	}
	var tcp uint16
	if cfg.ListenTCP != "" {
		if tcp, err = portOnly(cfg.ListenTCP); err != nil {
			return masque.ListenerConfig{}, fmt.Errorf("TCP listen address with a listener: %w", err)
		}
	}
	return masque.ListenerConfig{Namespace: ns, Name: name, UDPPort: udp, TCPPort: tcp}, nil
}

// portOnly returns the port of a ":port" address.
func portOnly(addr string) (uint16, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	if host != "" {
		return 0, fmt.Errorf("%q names a host; the listener serves on its attachment's address", addr)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("%q has no valid port", addr)
	}
	return uint16(p), nil
}

// healthServer serves the probes and metrics, or nothing when its address
// is empty.
type healthServer struct {
	srv  *http.Server
	errc chan error
}

func serveHealth(ctx context.Context, addr string, ready func() bool, log *slog.Logger) (*healthServer, error) {
	h := &healthServer{errc: make(chan error, 1)}
	if addr == "" {
		return h, nil
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	h.srv = &http.Server{Handler: HealthHandler(ready), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := h.srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			h.errc <- err
		}
	}()
	log.Info("serving probes and metrics", "listen", addr)
	return h, nil
}

func (h *healthServer) close() error {
	if h.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return h.srv.Shutdown(ctx)
}

// HealthHandler serves /healthz, which answers while the process runs,
// /readyz, which answers 200 only while ready reports true, and /metrics.
func HealthHandler(ready func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/metrics", instmetrics.Handler())
	return mux
}

// NewClient returns an uncached API client for the in-cluster or kubeconfig
// configuration, able to read, write and watch what the adapter uses.
func NewClient() (client.WithWatch, error) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		galacticv1alpha1.AddToScheme, cloudv1alpha1.AddToScheme, coordinationv1.AddToScheme, corev1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			return nil, err
		}
	}
	rest, err := ctrl.GetConfig()
	if err != nil {
		return nil, err
	}
	watcher, err := client.NewWithWatch(restclient.CopyConfig(rest), client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	// Every request gives up well before the next renewal is due. The
	// timeout would end every watch too, so they have a client without it.
	rest.Timeout = 3 * time.Second
	c, err := client.New(rest, client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	return wake.Watching(c, watcher), nil
}

// PodFromEnv reads the pod's identity from the downward API variables
// POD_NAMESPACE, POD_NAME, POD_UID and NODE_NAME, its user and group, and
// the node's boot ID.
func PodFromEnv() (masque.Pod, error) {
	return podFromEnv(os.Getenv, "/proc/sys/kernel/random/boot_id")
}

func podFromEnv(getenv func(string) string, bootIDFile string) (masque.Pod, error) {
	p := masque.Pod{
		Namespace: getenv("POD_NAMESPACE"), Name: getenv("POD_NAME"), UID: getenv("POD_UID"),
		Node: getenv("NODE_NAME"), RunAsUser: int64(os.Getuid()), RunAsGroup: int64(os.Getgid()),
	}
	if p.Namespace == "" || p.Name == "" || p.UID == "" || p.Node == "" {
		return p, errors.New("POD_NAMESPACE, POD_NAME, POD_UID and NODE_NAME must be set")
	}
	b, err := os.ReadFile(bootIDFile)
	if err != nil {
		return p, fmt.Errorf("read boot ID: %w", err)
	}
	p.BootID = strings.TrimSpace(string(b))
	return p, nil
}
