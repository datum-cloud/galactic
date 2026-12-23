// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

// Command masque-provider is the MASQUE connector service: a CONNECT-IP
// (RFC 9484) server over HTTP/3, with HTTP/2 over TLS as the fallback when
// UDP is blocked, that runs as an unprivileged Galactic Edge
// provider (internal/edge/masque/service). Every request is authorized by
// the MASQUE grant authority (cmd/masque-authority); the command accepts no
// local credential. It serves /healthz, /readyz and /metrics on
// --health-listen.
//
// SIGTERM stops the server, which ends every session, then releases the
// routes, deletes the attachments and releases the lease.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/certreload"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/authority"
	"go.datum.net/galactic/internal/edge/masque/concealed"
	"go.datum.net/galactic/internal/edge/masque/service"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
	"go.datum.net/galactic/internal/logging"
	"go.datum.net/galactic/internal/metadata"
)

func main() {
	if err := newRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}

// maxConnectionsPerSourceCeiling is the highest --max-connections-per-source
// accepted: half the pod's connection cap, so at least two sources are
// needed to fill the pod and the per-source limit can never be turned off.
// connectip.NewServer enforces the same bound; this flag check reports it
// before startup with the flag's name.
const maxConnectionsPerSourceCeiling = connectip.DefaultMaxConnections / 2

type options struct {
	managedEndpoints                       bool
	legacyCoexistence                      bool
	legacyServerName                       string
	provider, authority, listen, listenTCP string
	healthListen, listenerService          string
	certFile, keyFile                      string
	authorityURL, authorityCA, tokenFile   string
	maxConnectionsPerSource                int
	retireGrace                            time.Duration
	certificateNamespace                   string
	workloadIdentity                       bool
	maxWorkloads, maxWorkloadsPerProject   int
}

func newRootCommand() *cobra.Command {
	cmd, _ := newRootCommandOptions()
	return cmd
}

// newRootCommandOptions returns the root command and the options its flags
// set.
func newRootCommandOptions() (*cobra.Command, *options) {
	var logOpts logging.Options
	o := &options{}
	cmd := &cobra.Command{
		Use:          "masque-provider",
		Short:        "Serve MASQUE CONNECT-IP connectors into their gVPCs",
		Version:      metadata.Version,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		PreRunE: func(*cobra.Command, []string) error {
			if err := o.validate(); err != nil {
				return err
			}
			return logOpts.Setup()
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return run(cmd.Context(), o) },
	}
	logOpts.BindFlags(cmd.Flags())
	f := cmd.Flags()
	f.BoolVar(&o.managedEndpoints, "managed-endpoints", false,
		"Serve cell-local MASQUEEndpoint registrations on shared listeners")
	f.BoolVar(&o.legacyCoexistence, "legacy-coexistence", false,
		"Also serve only the configured legacy authority using the file certificate; requires managed-endpoints")
	f.StringVar(&o.legacyServerName, "legacy-server-name", "",
		"TLS server name legacy clients send, when it differs from the --authority host; "+
			"required when --authority is an IP address")
	f.StringVar(&o.provider, "provider", "", "EdgeProvider this pod runs as (required)")
	f.StringVar(&o.authority, "authority", "",
		"host[:port] clients send as :authority, the public listener's hostname when --listener-service is set (required)")
	f.StringVar(&o.listen, "listen", ":8443", "UDP address the HTTP/3 server listens on")
	f.StringVar(&o.listenTCP, "listen-tcp", ":8443",
		"TCP address the HTTP/2 server listens on; empty serves HTTP/3 only. Needs GODEBUG=http2xconnect=1")
	f.StringVar(&o.healthListen, "health-listen", ":9188", "TCP address serving /healthz, /readyz and /metrics")
	f.StringVar(&o.listenerService, "listener-service", "",
		"namespace/name of the EdgeService granting the public listener; when set, --listen and --listen-tcp "+
			"name only ports, served on the listener attachment's address in its pod VRF")
	f.StringVar(&o.certFile, "tls-cert", "/etc/masque-provider/tls/tls.crt", "Server certificate, reread on change")
	f.StringVar(&o.keyFile, "tls-key", "/etc/masque-provider/tls/tls.key", "Server key, reread on change")
	f.StringVar(&o.authorityURL, "grant-authority-url", "", "https:// base URL of the MASQUE grant authority (required)")
	f.StringVar(&o.authorityCA, "grant-authority-ca", "/etc/masque-provider/authority/ca.crt",
		"PEM roots the grant authority's certificate chains to, reread on change")
	f.StringVar(&o.tokenFile, "grant-authority-token", "/var/run/secrets/masque-authority/token",
		"Projected ServiceAccount token for the grant authority's audience, reread on every call")
	f.IntVar(&o.maxConnectionsPerSource, "max-connections-per-source", connectip.DefaultMaxConnectionsPerSource,
		"Open QUIC and TCP connections allowed from one IPv4 address or IPv6 /64, at most 64; "+
			"clients behind one NAT share it")
	f.DurationVar(&o.retireGrace, "retire-grace", masque.DefaultRetireGrace,
		"How long after a client's last request ends its grant is kept for a reconnect before it is retired; "+
			"negative retires at once, and 0 is rejected. A bearer token's grant is always retired at once")
	f.StringVar(&o.certificateNamespace, "certificate-namespace", "",
		"Namespace the endpoints' certificate Secrets are read from; empty reads them from the endpoint's own")
	f.BoolVar(&o.workloadIdentity, "workload-identity", false,
		"Also admit workloads by their own identity token, against each network's configuration and pool "+
			"(internal/edge/masque/tokenauth); other credentials still go to the grant authority")
	f.IntVar(&o.maxWorkloads, "max-workload-sessions", tokenauth.DefaultMaxSessions,
		fmt.Sprintf("With --workload-identity, workloads admitted by token at once, below the %d sessions "+
			"the provider serves", connectip.DefaultMaxSessions))
	f.IntVar(&o.maxWorkloadsPerProject, "max-workload-sessions-per-project", tokenauth.DefaultMaxSessionsPerTenant,
		"With --workload-identity, how many of those one project may have, at most --max-workload-sessions")
	return cmd, o
}

func (o *options) validate() error {
	switch {
	case o.legacyCoexistence && (!o.managedEndpoints || o.authority == ""):
		return errors.New("--legacy-coexistence requires --managed-endpoints and --authority")
	case o.legacyServerName != "" && !o.legacyCoexistence:
		return errors.New("--legacy-server-name requires --legacy-coexistence")
	case o.provider == "" || !o.managedEndpoints && o.authority == "":
		return errors.New("--provider and --authority are required")
	case !strings.HasPrefix(o.authorityURL, "https://"):
		return errors.New("--grant-authority-url must be an https:// URL")
	case o.authorityCA == "" || o.tokenFile == "" || o.certFile == "" || o.keyFile == "":
		return errors.New("--grant-authority-ca, --grant-authority-token, --tls-cert and --tls-key must not be empty")
	case o.maxConnectionsPerSource < 1 || o.maxConnectionsPerSource > maxConnectionsPerSourceCeiling:
		return fmt.Errorf("--max-connections-per-source must be between 1 and %d", maxConnectionsPerSourceCeiling)
	case o.workloadIdentity && (o.maxWorkloads < 1 || o.maxWorkloads >= connectip.DefaultMaxSessions):
		return fmt.Errorf("--max-workload-sessions must be between 1 and %d", connectip.DefaultMaxSessions-1)
	case o.workloadIdentity && (o.maxWorkloadsPerProject < 1 || o.maxWorkloadsPerProject > o.maxWorkloads):
		return errors.New("--max-workload-sessions-per-project must be between 1 and --max-workload-sessions")
	case o.retireGrace == 0:
		return errors.New("--retire-grace must not be 0; use a negative value to retire at once")
	case o.certificateNamespace != "" && len(validation.IsDNS1123Label(o.certificateNamespace)) > 0:
		return fmt.Errorf("--certificate-namespace %q is not a namespace name", o.certificateNamespace)
	case o.listenTCP != "" && !connectip.ExtendedConnectEnabled():
		return fmt.Errorf("--listen-tcp: %w", connectip.ErrExtendedConnectDisabled)
	}
	return nil
}

// limits returns the connection limits the flags set; every other limit
// takes its connectip default.
func (o *options) limits() connectip.Limits {
	return connectip.Limits{MaxConnectionsPerSource: o.maxConnectionsPerSource}
}

func run(parent context.Context, o *options) error {
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	certs := &certreload.Reloader{CertFile: o.certFile, KeyFile: o.keyFile}
	if !o.managedEndpoints || o.legacyCoexistence {
		if _, err := certs.GetCertificate(nil); err != nil {
			return err
		}
	}
	pod, err := service.PodFromEnv()
	if err != nil {
		return err
	}
	c, err := service.NewClient()
	if err != nil {
		return err
	}
	cfg := o.serviceConfig(c, pod, certs.GetCertificate)
	if cfg.Authorizer, err = authorizer(ctx, o, cfg.Authorizer); err != nil {
		return err
	}
	return service.Run(ctx, cfg)
}

// serviceConfig is the service configuration the flags describe.
func (o *options) serviceConfig(c client.Client, pod masque.Pod,
	getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) service.Config {
	return service.Config{
		ManagedEndpoints:  o.managedEndpoints,
		LegacyCoexistence: o.legacyCoexistence,
		LegacyServerName:  o.legacyServerName,
		Client:            c, Provider: o.provider, Authority: o.authority, Listen: o.listen, ListenTCP: o.listenTCP,
		HealthListen: o.healthListen, ListenerService: o.listenerService,
		Pod: pod, GetCertificate: getCertificate, RequestContext: requestContext(o),
		Limits: o.limits(), RetireGrace: o.retireGrace, CertificateNamespace: o.certificateNamespace,
		Authorizer: &authority.Client{Reader: c, URL: o.authorityURL, CAFile: o.authorityCA, TokenFile: o.tokenFile},
	}
}

// requestContext is, with --workload-identity, the request step that finds
// a device's RFC 9729 proof (concealed.Frontend), for tokenauth to check.
func requestContext(o *options) func(*http.Request) context.Context {
	if !o.workloadIdentity {
		return nil
	}
	return concealed.Frontend
}

// authorizer is grants, the grant authority's client, or, with
// --workload-identity, a router that sends workload identity tokens to
// tokenauth and every other credential to grants, unchanged. It fails when
// token admission can't start, rather than run without what the operator
// asked for.
func authorizer(ctx context.Context, o *options, grants masque.Authorizer) (masque.Authorizer, error) {
	if !o.workloadIdentity {
		return grants, nil
	}
	tokens, err := workloadIdentity(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("start workload identity admission: %w", err)
	}
	return tokenauth.Router{Tokens: tokens, Grants: grants}, nil
}

// tokenOptions are token admission's options, with the limits the flags set.
func (o *options) tokenOptions() tokenauth.Options {
	return tokenauth.Options{Unsynced: true, MaxSessions: o.maxWorkloads, MaxSessionsPerTenant: o.maxWorkloadsPerProject}
}

// workloadIdentity returns an Authorizer whose networks and configurations
// follow the cluster.
func workloadIdentity(ctx context.Context, o *options) (*tokenauth.Authorizer, error) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, galacticv1alpha1.AddToScheme, cloudv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			return nil, err
		}
	}
	rest, err := ctrl.GetConfig()
	if err != nil {
		return nil, err
	}
	c, err := client.NewWithWatch(rest, client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	auth, err := tokenauth.New(nil, o.tokenOptions())
	if err != nil {
		return nil, err
	}
	src := &tokenauth.Source{Client: c, Auth: auth, Provider: o.provider, Log: slog.Default()}
	go src.Run(ctx)
	return auth, nil
}
