// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
)

// providerUser is the user providerSA's tokens authenticate as.
const providerUser = "system:serviceaccount:edge:masque"

// keyFixture is a fixture with a served MASQUEEndpoint and an
// AuthorizedKeyController on the fixture's clock.
type keyFixture struct {
	*fixture
	ctl         *AuthorizedKeyController
	endpointRef *galacticv1alpha1.MASQUEEndpointReference
}

func startKeyFixture(t *testing.T) *keyFixture {
	t.Helper()
	f := startFixture(t)
	endpoint := scopedEndpoint()
	f.create(endpoint)
	putFence(t, f.admin, endpoint, 0)
	return &keyFixture{fixture: f,
		ctl: &AuthorizedKeyController{Client: f.admin, Namespace: testNS, Provider: testProvider, Cell: testCell,
			Now: f.clock, Log: f.auth.Log},
		endpointRef: &galacticv1alpha1.MASQUEEndpointReference{Namespace: testNS, Name: endpoint.Name}}
}

func (f *keyFixture) sync() {
	f.t.Helper()
	if err := f.ctl.Sync(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *keyFixture) change(key *galacticv1alpha1.MASQUEAuthorizedKey,
	change func(*galacticv1alpha1.MASQUEAuthorizedKey)) {
	f.t.Helper()
	if err := f.admin.Get(context.Background(), client.ObjectKeyFromObject(key), key); err != nil {
		f.t.Fatal(err)
	}
	change(key)
	if err := f.admin.Update(context.Background(), key); err != nil {
		f.t.Fatal(err)
	}
	f.sync()
}

// TestAuthorizedKeySession follows an authorized key's authorization: it is
// issued for a signed token, renewed by Refresh long after the token
// expired, and ended by the next Refresh once the resource is disabled or
// deleted.
func TestAuthorizedKeySession(t *testing.T) { //nolint:gocyclo // one ordered scenario over one API server
	f := startKeyFixture(t)
	ctx := context.Background()
	podA := podID(testPodA)
	key := vectorKey()
	resource := authorizedKey("key", "", publicHex(key))
	f.create(resource)
	f.sync()
	if err := f.admin.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
		t.Fatal(err)
	}
	if resource.Status.Prefix == "" || resource.Status.ObservedGeneration != resource.Generation {
		t.Fatalf("status %+v", resource.Status)
	}
	authorize := func(nonce string) (Grant, error) {
		req := f.req(newToken(t, key, f.clock()), vpcSelector, nonce)
		req.Authority, req.EndpointRef = "gateway.example.com:443", f.endpointRef
		return f.auth.Authorize(ctx, podA, req)
	}
	g, err := authorize("nonceK0000000001")
	if err != nil {
		t.Fatal(err)
	}
	if g.Prefix.String() != resource.Status.Prefix || !g.NotAfter.Equal(f.deadline()) || len(g.Routes) != 1 {
		t.Fatalf("grant %+v for status %+v, want deadline %v", g, resource.Status, f.deadline())
	}
	stale := f.req(newToken(t, key, f.clock()), vpcSelector, "nonceK0000000002")
	stale.Authority, stale.EndpointRef = vectorHost, f.endpointRef

	t.Run("refresh outlives the token", func(t *testing.T) {
		for range 10 {
			f.advance(20 * time.Second)
			r, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
			if err != nil || !r.NotAfter.Equal(f.deadline()) {
				t.Fatalf("Refresh at %v = %+v, %v", f.clock(), r, err)
			}
		}
		stale.Issued = f.clock()
		_, err := f.auth.Authorize(ctx, podA, stale)
		expectErr(t, "Authorize with an expired token", err, connectip.ErrUnauthenticated)
	})
	t.Run("a route change reaches the session", func(t *testing.T) {
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.Routes = []string{changedRoute}
		})
		r, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		if err != nil || len(r.Routes) != 1 || r.Routes[0].String() != changedRoute {
			t.Fatalf("Refresh after a route change = %+v, %v", r, err)
		}
	})
	t.Run("disable ends it", func(t *testing.T) {
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a disabled key", err, connectip.ErrForbidden)
		if s := f.service(g); s == nil || !retired(s) {
			t.Fatal("the disabled key's authorization was not retired")
		}
		_, err = authorize("nonceK0000000003")
		expectErr(t, "Authorize of a disabled key", err, connectip.ErrUnauthenticated)
	})
	t.Run("reenabling admits a fresh token with the same /96", func(t *testing.T) {
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		f.change(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = true })
		previous := g
		var err error
		g, err = authorize("nonceK0000000004")
		if err != nil || g.Prefix != previous.Prefix || g.Revision == previous.Revision {
			t.Fatalf("Authorize after reenabling = %+v, %v", g, err)
		}
	})
	t.Run("delete ends it", func(t *testing.T) {
		if err := f.admin.Delete(ctx, resource); err != nil {
			t.Fatal(err)
		}
		f.sync()
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a deleted key", err, connectip.ErrForbidden)
		_, err = authorize("nonceK0000000005")
		expectErr(t, "Authorize of a deleted key", err, connectip.ErrUnauthenticated)
	})
	t.Run("the API refuses malformed resources", func(t *testing.T) {
		for name, mutate := range map[string]func(*galacticv1alpha1.MASQUEAuthorizedKey){
			"uppercase key": func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
				k.Spec.PublicKey = strings.ToUpper(k.Spec.PublicKey)
			},
			"IPv4 route":     func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Routes = []string{"10.0.0.0/8"} },
			"unmasked route": func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Routes = []string{"fd20::1/64"} },
		} {
			bad := authorizedKey("bad", "", publicHex(seededKey(9)))
			mutate(bad)
			if err := f.admin.Create(ctx, bad); err == nil {
				t.Errorf("%s accepted", name)
				_ = f.admin.Delete(ctx, bad)
			}
		}
		immutable := authorizedKey("immutable", "", publicHex(seededKey(10)))
		f.create(immutable)
		immutable.Spec.PublicKey = publicHex(seededKey(11))
		if err := f.admin.Update(ctx, immutable); err == nil {
			t.Error("public key changed in place")
		}
	})
	if strings.Contains(f.logs.String(), KeyTokenPrefix) {
		t.Fatal("a key token appears in the authority's logs")
	}
}

// TestAuthorizedKeyOverHTTPS checks the provider's Client passes the request
// host with a key token, and that the token admits only for it.
func TestAuthorizedKeyOverHTTPS(t *testing.T) {
	f := startKeyFixture(t)
	ctx := connectip.WithEndpoint(context.Background(), *f.endpointRef)
	key := vectorKey()
	f.create(authorizedKey("key", "", publicHex(key)))
	f.sync()
	reviewer := tokenReviewer{"pod-a-token": {Username: providerUser,
		Extra: map[string]authenticationv1.ExtraValue{admission.PodUIDExtra: {testPodA}}}}
	logs := &syncBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.auth.Log = log
	ts := httptest.NewUnstartedServer((&Server{Authority: f.auth, Reviewer: reviewer, Log: log}).Handler())
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	defer ts.Close()
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	ca := pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("pod-a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Client{Reader: f.admin, URL: ts.URL, TokenFile: tokenFile, CAFile: caFile, Now: f.clock}

	token := newToken(t, key, f.clock())
	if _, err := c.Authorize(connectip.WithRequestHost(ctx, "other.example.com:443"), token,
		vpcSelector); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("token sent to another gateway = %v", err)
	}
	if _, err := c.Authorize(ctx, token, vpcSelector); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("token without a request host = %v", err)
	}
	g, err := c.Authorize(connectip.WithRequestHost(ctx, "gateway.example.com:443"), token, vpcSelector)
	if err != nil || g.Prefix.Bits() != 96 || g.EndpointRef == nil || *g.EndpointRef != *f.endpointRef {
		t.Fatalf("Authorize = %+v, %v", g, err)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatal("the key token appears in the server's logs")
	}
}
