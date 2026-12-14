// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package service

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
)

func TestHealthHandler(t *testing.T) {
	var ready atomic.Bool
	h := HealthHandler(ready.Load)
	get := func(path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return rec.Code
	}
	if code := get("/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", code)
	}
	if code := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before ready = %d, want 503", code)
	}
	ready.Store(true)
	if code := get("/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz once ready = %d, want 200", code)
	}
	if code := get("/metrics"); code != http.StatusOK {
		t.Fatalf("/metrics = %d, want 200", code)
	}
}

func TestPodFromEnv(t *testing.T) {
	bootID := filepath.Join(t.TempDir(), "boot_id")
	if err := os.WriteFile(bootID, []byte("boot-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"POD_NAMESPACE": "edge", "POD_NAME": "masque-0", "POD_UID": "uid-0", "NODE_NAME": "node-0"}
	p, err := podFromEnv(func(k string) string { return env[k] }, bootID)
	if err != nil {
		t.Fatal(err)
	}
	if p.Namespace != "edge" || p.Name != "masque-0" || p.UID != "uid-0" || p.Node != "node-0" || p.BootID != "boot-1" {
		t.Fatalf("pod = %+v", p)
	}
	delete(env, "NODE_NAME")
	if _, err := podFromEnv(func(k string) string { return env[k] }, bootID); err == nil {
		t.Fatal("pod without NODE_NAME was accepted")
	}
}

func TestRunRequiresExtendedConnectForTCP(t *testing.T) {
	t.Setenv("GODEBUG", "")
	err := Run(t.Context(), Config{
		Client: fake.NewClientBuilder().Build(), Authorizer: nilAuthorizer{}, Listen: "127.0.0.1:0", ListenTCP: "127.0.0.1:0",
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil },
	})
	if !errors.Is(err, connectip.ErrExtendedConnectDisabled) {
		t.Fatalf("Run = %v, want ErrExtendedConnectDisabled", err)
	}
}

// nilAuthorizer is never called: Run must fail before admitting anything.
type nilAuthorizer struct{ masque.Authorizer }

func TestClientResolvesNamedVPC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	config := `apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: http://127.0.0.1:1
contexts:
- name: test
  context:
    cluster: test
    user: test
current-context: test
users:
- name: test
  user: {}
`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
	cell, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cell.Scheme().ObjectKinds(&cloudv1alpha1.VPC{}); err != nil {
		t.Fatalf("provider cannot resolve a named VPC: %v", err)
	}
}

func TestListenerConfig(t *testing.T) {
	const port, svc = ":8443", "ns/svc"
	for _, tc := range []struct {
		name                   string
		cfg                    Config
		wantErr                bool
		wantUDP, wantTCP       uint16
		wantNamespace, wantSvc string
	}{
		{name: "both transports", cfg: Config{ListenerService: "galactic-system/masque-ingress", Listen: port,
			ListenTCP: port}, wantUDP: 8443, wantTCP: 8443, wantNamespace: "galactic-system",
			wantSvc: "masque-ingress"},
		{name: "HTTP/3 only", cfg: Config{ListenerService: svc, Listen: ":9443"}, wantUDP: 9443,
			wantNamespace: "ns", wantSvc: "svc"},
		{name: "no namespace", cfg: Config{ListenerService: "svc", Listen: port}, wantErr: true},
		{name: "extra segment", cfg: Config{ListenerService: "ns/svc/x", Listen: port}, wantErr: true},
		{name: "host in listen", cfg: Config{ListenerService: svc, Listen: "[::]:8443"}, wantErr: true},
		{name: "host in TCP listen", cfg: Config{ListenerService: svc, Listen: port,
			ListenTCP: "0.0.0.0:8443"}, wantErr: true},
		{name: "port zero", cfg: Config{ListenerService: svc, Listen: ":0"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := listenerConfig(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("accepted %+v", tc.cfg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Namespace != tc.wantNamespace || got.Name != tc.wantSvc || got.UDPPort != tc.wantUDP ||
				got.TCPPort != tc.wantTCP {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

// TestEndpointControllerReadsCertificatesFromTheConfiguredNamespace: the
// service's certificate namespace is the controller's.
func TestEndpointControllerReadsCertificatesFromTheConfiguredNamespace(t *testing.T) {
	cfg := Config{Provider: "masque", Pod: masque.Pod{Namespace: "masque-system", UID: "pod"},
		CertificateNamespace: "masque-certificates"}
	controller := newEndpointController(cfg, endpoints.NewRegistry())
	if controller.CertificateNamespace != "masque-certificates" || controller.Namespace != "masque-system" {
		t.Fatalf("controller reads from %q, endpoints from %q; want masque-certificates and masque-system",
			controller.CertificateNamespace, controller.Namespace)
	}
}
