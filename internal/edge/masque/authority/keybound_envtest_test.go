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
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"

	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
)

// TestKeyBoundSession follows a key-bound connector's authorization: it is
// issued for a signed token, renewed by Refresh long after the token
// expired, and ended by the next Refresh once the grant is disabled or
// deleted.
func TestKeyBoundSession(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	podA := podID(testPodA)
	key := vectorKey()
	kb, err := f.grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: VPCRef{Namespace: tenantNS, Name: vpcName},
		PublicKey: publicHex(key), Routes: keyRoutes})
	if err != nil {
		t.Fatal(err)
	}
	authorize := func(nonce string) (Grant, error) {
		req := f.req(newToken(t, key, f.clock()), vpcSelector, nonce)
		req.Authority = "gateway.example.com:443"
		return f.auth.Authorize(ctx, podA, req)
	}
	g, err := authorize("nonceK0000000001")
	if err != nil {
		t.Fatal(err)
	}
	if g.Connector != kb.Connector || g.Prefix != kb.Prefix || g.Revision != 1 || !g.NotAfter.Equal(f.deadline()) ||
		!slices.Equal(g.Routes, keyRoutes) {
		t.Fatalf("grant %+v for %+v, want deadline %v", g, kb, f.deadline())
	}
	stale := f.req(newToken(t, key, f.clock()), vpcSelector, "nonceK0000000002")
	stale.Authority = vectorHost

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
		routes := []netip.Prefix{netip.MustParsePrefix("fd20:a1b:2c3d:1::/64")}
		if _, err := f.grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Routes: &routes}); err != nil {
			t.Fatal(err)
		}
		r, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		if err != nil || !slices.Equal(r.Routes, routes) {
			t.Fatalf("Refresh after a route change = %+v, %v", r, err)
		}
	})
	t.Run("disable ends it", func(t *testing.T) {
		disabled := false
		if _, err := f.grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &disabled}); err != nil {
			t.Fatal(err)
		}
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a disabled grant", err, connectip.ErrForbidden)
		if s := f.service(g); s == nil || !retired(s) {
			t.Fatal("the disabled grant's authorization was not retired")
		}
		_, err = authorize("nonceK0000000003")
		expectErr(t, "Authorize of a disabled grant", err, connectip.ErrForbidden)
	})
	t.Run("reenabling admits a fresh token", func(t *testing.T) {
		enabled := true
		if _, err := f.grants.UpdateKeyBound(ctx, kb.Connector, KeyBoundUpdate{Enabled: &enabled}); err != nil {
			t.Fatal(err)
		}
		f.advance(RetryWindow + maxCallerSkew + time.Second)
		var err error
		g, err = authorize("nonceK0000000004")
		if err != nil || g.Revision != 3 {
			t.Fatalf("Authorize after reenabling = %+v, %v", g, err)
		}
	})
	t.Run("delete ends it", func(t *testing.T) {
		if err := f.grants.Delete(ctx, kb.Connector); err != nil {
			t.Fatal(err)
		}
		_, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service)
		expectErr(t, "Refresh of a deleted grant", err, connectip.ErrForbidden)
		_, err = authorize("nonceK0000000005")
		expectErr(t, "Authorize of a deleted grant", err, connectip.ErrUnauthenticated)
	})
	if strings.Contains(f.logs.String(), ConnectorTokenPrefix) {
		t.Fatal("a connector token appears in the authority's logs")
	}
}

// providerUser is the user providerSA's tokens authenticate as.
const providerUser = "system:serviceaccount:edge:masque"

// TestKeyBoundOverHTTPS checks the provider's Client passes the request
// host with a connector token, and that the token admits only for it.
func TestKeyBoundOverHTTPS(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	key := vectorKey()
	kb, err := f.grants.CreateKeyBound(ctx, KeyBoundRequest{VPC: VPCRef{Namespace: tenantNS, Name: vpcName},
		PublicKey: publicHex(key)})
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil || g.Connector != kb.Connector || g.Prefix != kb.Prefix {
		t.Fatalf("Authorize = %+v, %v", g, err)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatal("the connector token appears in the server's logs")
	}
}
