// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.miloapis.com/instrumentation/instrumenttest"
	"go.miloapis.com/instrumentation/metrics"

	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/authority"
	"go.datum.net/galactic/internal/edge/masque/concealed"
	"go.datum.net/galactic/internal/edge/masque/service"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
)

// TestMetricsScrape scrapes what --health-listen serves at /metrics, the
// instrumentation library's registry, and lints it.
func TestMetricsScrape(t *testing.T) {
	_ = service.HealthHandler(func() bool { return true })
	instrumenttest.AssertScrapes(t, metrics.Handler())
	instrumenttest.Lint(t)
}

const testProviderName = "masque"

func TestFlagsRequireGrantAuthority(t *testing.T) {
	// No spare capacity, so each case's append copies base.
	base := []string{"--provider", testProviderName, "--authority", "masque.example.test"}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"NoAuthorityURL", base, "--grant-authority-url"},
		{"PlainHTTP", append(base, "--grant-authority-url", "http://authority.example.test"), "https://"},
		{"NoProvider", []string{"--authority", "masque.example.test"}, "--provider"},
		{"NoExtendedConnect", append(base, "--grant-authority-url", "https://authority.example.test"), "http2xconnect=1"},
	}
	t.Setenv("GODEBUG", "")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newRootCommand()
			cmd.SetArgs(tt.args)
			cmd.SetOut(&strings.Builder{})
			cmd.SetErr(&strings.Builder{})
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Execute = %v, want an error naming %s", err, tt.want)
			}
		})
	}
}

func TestManagedFlagsDoNotRequirePlacement(t *testing.T) {
	options := &options{managedEndpoints: true, provider: testProviderName,
		authorityURL: "https://authority.example.test", authorityCA: "ca", tokenFile: "token",
		certFile: "unused", keyFile: "unused", maxConnectionsPerSource: connectip.DefaultMaxConnectionsPerSource,
		retireGrace: masque.DefaultRetireGrace}
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	if newRootCommand().Flags().Lookup("cell") != nil {
		t.Fatal("provider exposes redundant placement flag")
	}
}

func TestLegacyCoexistenceRequiresExplicitAuthority(t *testing.T) {
	options := &options{legacyCoexistence: true, provider: testProviderName,
		authorityURL: "https://authority.example.test", authorityCA: "ca", tokenFile: "token",
		certFile: "cert", keyFile: "key", maxConnectionsPerSource: connectip.DefaultMaxConnectionsPerSource,
		retireGrace: masque.DefaultRetireGrace}
	if err := options.validate(); err == nil {
		t.Fatal("coexistence without managed mode allowed")
	}
	options.managedEndpoints = true
	if err := options.validate(); err == nil {
		t.Fatal("coexistence without legacy authority allowed")
	}
	options.authority = "legacy.example.test"
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	options.authority, options.legacyServerName = "192.0.2.10", "legacy.example.test"
	if err := options.validate(); err != nil {
		t.Fatal(err)
	}
	options.legacyCoexistence = false
	if err := options.validate(); err == nil {
		t.Fatal("legacy server name without coexistence allowed")
	}
}

func TestMaxConnectionsPerSourceFlag(t *testing.T) {
	base := []string{"--provider=" + testProviderName, "--authority=masque.example.test",
		"--grant-authority-url=https://authority.example.test", "--listen-tcp="}
	parse := func(t *testing.T, args ...string) *options {
		t.Helper()
		cmd, o := newRootCommandOptions()
		if err := cmd.ParseFlags(append(append([]string{}, base...), args...)); err != nil {
			t.Fatalf("ParseFlags: %v", err)
		}
		return o
	}

	t.Run("Default", func(t *testing.T) {
		o := parse(t)
		if got := o.limits().MaxConnectionsPerSource; got != connectip.DefaultMaxConnectionsPerSource {
			t.Fatalf("MaxConnectionsPerSource = %d, want %d", got, connectip.DefaultMaxConnectionsPerSource)
		}
	})
	t.Run("Set", func(t *testing.T) {
		o := parse(t, "--max-connections-per-source", "48")
		if err := o.validate(); err != nil {
			t.Fatal(err)
		}
		if got := o.limits().MaxConnectionsPerSource; got != 48 {
			t.Fatalf("MaxConnectionsPerSource = %d, want 48", got)
		}
	})
	t.Run("Ceiling", func(t *testing.T) {
		o := parse(t, "--max-connections-per-source", "64")
		if err := o.validate(); err != nil {
			t.Fatal(err)
		}
	})
	for _, v := range []string{"0", "-1", "65", "128"} {
		t.Run("Reject"+v, func(t *testing.T) {
			o := parse(t, "--max-connections-per-source", v)
			if err := o.validate(); err == nil || !strings.Contains(err.Error(), "--max-connections-per-source") {
				t.Fatalf("validate = %v, want an error naming --max-connections-per-source", err)
			}
		})
	}
}

// The workload session flags are checked only with --workload-identity, and
// must stay below the provider's sessions.
func TestWorkloadSessionFlags(t *testing.T) {
	parse := func(args ...string) *options {
		t.Helper()
		cmd, o := newRootCommandOptions()
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		// Every other flag stays valid, whatever the arguments.
		o.provider, o.authority, o.authorityURL, o.listenTCP = testProviderName, "masque.example",
			"https://authority.example", ""
		return o
	}
	o := parse("--workload-identity")
	if got := o.tokenOptions(); o.validate() != nil || got.MaxSessions != 32 || got.MaxSessionsPerTenant != 16 ||
		!got.Unsynced {
		t.Fatalf("defaults: %+v: %v", got, o.validate())
	}
	for _, args := range [][]string{
		{"--max-workload-sessions=63", "--max-workload-sessions-per-project=63"},
		{"--max-workload-sessions=1", "--max-workload-sessions-per-project=1"},
	} {
		if err := parse(append(args, "--workload-identity")...).validate(); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"--max-workload-sessions=0"}, {"--max-workload-sessions=64"}, {"--max-workload-sessions=8"},
		{"--max-workload-sessions-per-project=0"}, {"--max-workload-sessions-per-project=33"},
	} {
		if err := parse(append(args, "--workload-identity")...).validate(); err == nil ||
			!strings.Contains(err.Error(), "--max-workload-sessions") {
			t.Errorf("%v: %v, want it refused", args, err)
		}
		if err := parse(args...).validate(); err != nil {
			t.Errorf("%v without --workload-identity: %v", args, err)
		}
	}
}

func TestRetireGraceFlag(t *testing.T) {
	base := requiredFlags()
	parse := func(t *testing.T, args ...string) *options {
		t.Helper()
		cmd, o := newRootCommandOptions()
		if err := cmd.ParseFlags(append(append([]string{}, base...), args...)); err != nil {
			t.Fatalf("ParseFlags: %v", err)
		}
		return o
	}
	for _, v := range []string{"", "--retire-grace=30s", "--retire-grace=-1s"} {
		args := []string{}
		if v != "" {
			args = append(args, v)
		}
		if err := parse(t, args...).validate(); err != nil {
			t.Fatalf("validate with %q = %v", v, err)
		}
	}
	for _, v := range []string{"0", "0s"} {
		err := parse(t, "--retire-grace="+v).validate()
		if err == nil || !strings.Contains(err.Error(), "--retire-grace") {
			t.Fatalf("validate with --retire-grace=%s = %v, want an error naming --retire-grace", v, err)
		}
	}
}

func TestCertificateNamespaceFlag(t *testing.T) {
	base := requiredFlags()
	parse := func(t *testing.T, args ...string) *options {
		t.Helper()
		cmd, o := newRootCommandOptions()
		if err := cmd.ParseFlags(append(append([]string{}, base...), args...)); err != nil {
			t.Fatalf("ParseFlags: %v", err)
		}
		return o
	}
	if o := parse(t); o.certificateNamespace != "" || o.validate() != nil {
		t.Fatalf("the default is %q, want empty and valid", o.certificateNamespace)
	}
	if o := parse(t, "--certificate-namespace=masque-certificates"); o.validate() != nil ||
		o.certificateNamespace != "masque-certificates" {
		t.Fatalf("a namespace name was refused: %q", o.certificateNamespace)
	}
	for _, v := range []string{"Not_A_Namespace", "a/b", "-x"} {
		err := parse(t, "--certificate-namespace="+v).validate()
		if err == nil || !strings.Contains(err.Error(), "--certificate-namespace") {
			t.Fatalf("validate with %q = %v, want an error naming --certificate-namespace", v, err)
		}
	}
}

// requiredFlags are the flags a valid configuration needs.
func requiredFlags() []string {
	return []string{"--provider=" + testProviderName, "--authority=masque.example.test",
		"--grant-authority-url=https://authority.example.test", "--listen-tcp="}
}

// TestCertificateNamespaceReachesTheServiceConfig: the flag's value is what
// the service is configured with.
func TestCertificateNamespaceReachesTheServiceConfig(t *testing.T) {
	cmd, o := newRootCommandOptions()
	if err := cmd.ParseFlags(append(requiredFlags(), "--certificate-namespace=masque-certificates")); err != nil {
		t.Fatal(err)
	}
	cfg := o.serviceConfig(nil, masque.Pod{}, nil)
	if cfg.CertificateNamespace != "masque-certificates" {
		t.Fatalf("service.Config.CertificateNamespace = %q, want the flag's value", cfg.CertificateNamespace)
	}
}

// TestAuthorizer checks which Authorizer the provider admits with: the grant
// authority's client alone without --workload-identity, a router with it, and
// an error when token admission can't start, so the provider never runs
// without what the operator asked for.
func TestAuthorizer(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	grants := &authority.Client{}

	a, err := authorizer(ctx, &options{}, grants)
	if err != nil || a != grants {
		t.Fatalf("authorizer without the flag = %T, %v, want the grant authority's client", a, err)
	}

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kubeconfig)
	a, err = authorizer(ctx, &options{workloadIdentity: true}, grants)
	if router, ok := a.(tokenauth.Router); err != nil || !ok || router.Grants != grants {
		t.Fatalf("authorizer with the flag = %T, %v, want a router to the grant authority's client", a, err)
	}

	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))
	if a, err := authorizer(ctx, &options{workloadIdentity: true}, grants); err == nil {
		t.Fatalf("authorizer with the flag and no cluster to follow = %T, want an error", a)
	}
}

// TestRequestContext checks the request step the provider runs: with
// --workload-identity, one that finds a device's RFC 9729 proof and its
// connection's exporter output, so the proof verifies; without, none.
func TestRequestContext(t *testing.T) {
	if step := requestContext(&options{}); step != nil {
		t.Fatal("without --workload-identity, the provider runs a request step")
	}
	step := requestContext(&options{workloadIdentity: true})
	if step == nil {
		t.Fatal("with --workload-identity, the provider runs no request step")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, found := concealed.FromContext(step(r))
		switch {
		case !found:
			w.WriteHeader(http.StatusUnauthorized)
		case p.Verify() != nil:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	addr := srv.Listener.Addr().String()
	raw, err := (&tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}).DialContext(
		t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := raw.(*tls.Conn)
	defer func() { _ = conn.Close() }()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	credential, err := concealed.Present(&state, key, []byte("device key"), addr)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(concealed.ProxyAuthorization, credential.Header())
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	rsp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = rsp.Body.Close()
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("a request with a proof made on its connection: status %d, want 200", rsp.StatusCode)
	}
}
