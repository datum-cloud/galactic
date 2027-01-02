// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
)

type simulatedAdmission struct {
	authorizer *Client
	failH3     func(ctx context.Context, g masque.Grant) error
	// failed counts the HTTP/3 requests that were authorized and then failed
	// by failH3. An authority refusal ends an HTTP/3 request before that.
	failed atomic.Int64
}

// lockedBuffer collects the authority's log without writing to the test after
// it ends; the test prints it only when a precondition fails.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// tokenFallbackAttempts bounds how often the HTTP/3 step is repeated with a
// fresh token when the authority itself failed it.
const tokenFallbackAttempts = 3

func (a *simulatedAdmission) Admit(ctx context.Context, credential, vpc string) (connectip.Lease, error) {
	g, err := a.authorizer.Authorize(ctx, credential, vpc)
	if err != nil {
		return nil, err
	}
	if connectip.TransportFromContext(ctx) == transportH3 {
		a.failed.Add(1)
		return nil, a.failH3(ctx, g)
	}
	leaseCtx, cancel := context.WithCancel(ctx)
	return &managedLease{grant: Grant{Connector: g.Connector, VPC: g.VPC, Prefix: g.Prefix, Routes: g.Routes,
		Authorization: g.Authorization, Service: fromServiceRef(g.Service)}, sequence: 1, ctx: leaseCtx, cancel: cancel}, nil
}

func TestServerRefusesReusedTokenThenAdmitsNewOne(t *testing.T) {
	if !connectip.ExtendedConnectEnabled() {
		t.Skip("HTTP/2 Extended CONNECT is unavailable in this process")
	}
	for name, tc := range map[string]struct {
		retired  bool
		refusals []string
	}{
		"the grant is kept":    {false, []string{outcomeTokenInUse}},
		"the grant is retired": {true, []string{outcomeTokenInUse, ReasonPendingRelease}},
	} {
		t.Run(name, func(t *testing.T) {
			f := startKeyFixture(t)
			endpoint := scopedEndpoint()
			if err := f.admin.Get(t.Context(), client.ObjectKeyFromObject(endpoint), endpoint); err != nil {
				t.Fatal(err)
			}
			endpoint.Spec.Revision++
			secret := managedCertificate(t, endpoint)
			registry := endpoints.NewRegistry()
			applyManagedEndpoint(t, f.fixture, registry, endpoint, secret)
			key := vectorKey()
			f.create(authorizedKey("key", "", publicHex(key)))
			f.sync()

			reviewer := tokenReviewer{testPodA: {Username: providerUser,
				Extra: map[string]authenticationv1.ExtraValue{admission.PodUIDExtra: {testPodA}}}}
			var authorityLog lockedBuffer
			authorizer := tlsClient(t, (&Server{Authority: f.auth, Reviewer: reviewer,
				Log: slog.New(slog.NewTextHandler(&authorityLog, nil))}).Handler(), testPodA)
			authorizer.Reader, authorizer.Now = f.admin, f.clock
			backend := &managedBackend{opened: make(chan *managedPacketSession, 1)}
			simulated := &simulatedAdmission{authorizer: authorizer, failH3: func(ctx context.Context, g masque.Grant) error {
				if tc.retired {
					if err := authorizer.Retire(ctx, g); err != nil {
						t.Errorf("Retire = %v", err)
					}
				}
				return fmt.Errorf("%w: simulated HTTP/3 failure", masque.ErrUnavailable)
			}}
			server, err := connectip.NewServer(connectip.Config{ResolveEndpoint: registry.Resolve,
				TLSConfig: &tls.Config{GetCertificate: registry.GetCertificate, MinVersion: tls.VersionTLS13},
				Backend:   backend,
				Admission: simulated})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Close() })
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(secret.Data[corev1.TLSCertKey])
			var connections atomic.Int64
			host := endpoint.Spec.Hostname
			h3 := managedTransport(t, transportH3, server, host, roots, &connections)
			h2 := managedTransport(t, transportH2, server, host, roots, &connections)

			// The HTTP/3 request answers 503 whether the simulated failure ran
			// or the authority itself failed the call (a slow API server can
			// fail its write). Only the first leaves a grant to keep or retire,
			// so repeat with a fresh token until the simulated failure ran.
			var token string
			for attempt := 1; simulated.failed.Load() == 0; attempt++ {
				if attempt > tokenFallbackAttempts {
					t.Fatalf("the authority failed the HTTP/3 request %d times before the simulated failure ran:\n%s",
						tokenFallbackAttempts, authorityLog.String())
				}
				if attempt > 1 {
					t.Logf("the authority failed HTTP/3 attempt %d; its log:\n%s", attempt-1, authorityLog.String())
				}
				token = newToken(t, key, f.clock())
				managedRequest(t, h3, transportH3, host, token, vpcSelector, http.StatusServiceUnavailable)
			}
			for _, reason := range tc.refusals {
				header := managedRequest(t, h2, transportH2, host, token, vpcSelector, http.StatusServiceUnavailable)
				if status := header.Get("Proxy-Status"); !strings.Contains(status, "authority: "+reason) {
					t.Fatalf("Proxy-Status = %q, want reason %s", status, reason)
				}
				wait, ok := connectip.ParseRetryAfter(header.Get("Retry-After"))
				if !ok || wait > RetryWindow {
					t.Fatalf("Retry-After = %q, want at most %v", header.Get("Retry-After"), RetryWindow)
				}
				f.advance(wait)
				token = newToken(t, key, f.clock())
			}
			managedRequest(t, h2, transportH2, host, token, vpcSelector, http.StatusOK)
			requireManagedLive(t, nextManagedSession(t, backend))
		})
	}
}
