// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/attachment"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/masque/tokenauth"
)

const (
	contractIssuer   = "https://issuer.example.com"
	contractAudience = "https://gateway.example.com/projects/p"
	contractRoute    = "fd20:a1b:2c3d::/48"
)

// contractConfiguration is a NetworkWorkloadIdentity's configuration with
// one rule for contractIssuer, and the issuer's key when it is listed.
func contractConfiguration(t *testing.T, key ed25519.PrivateKey, revision int, listed bool) string {
	t.Helper()
	issuers := []any{}
	if listed {
		issuers = append(issuers, map[string]any{
			"issuer": contractIssuer,
			"keys": map[string]any{"keys": []any{map[string]any{
				"kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig",
				"x": base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			}}},
			"maxTokenLifetimeSeconds": 3600,
		})
	}
	data, err := json.Marshal(map[string]any{
		"audiences": []string{contractAudience}, "revision": revision,
		"renderedAt": time.Now().UTC().Format(time.RFC3339),
		"issuers":    issuers,
		"rules": []any{map[string]any{"name": "rule-1", "subject": map[string]any{"issuer": contractIssuer},
			"grant": map[string]any{"routes": []string{contractRoute}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// contractToken is a token from contractIssuer for contractAudience, with ID
// id, signed by key.
func contractToken(t *testing.T, key ed25519.PrivateKey, id string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	now := time.Now()
	header, err := json.Marshal(map[string]any{"alg": "EdDSA", "kid": "k1", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"iss": contractIssuer, "sub": "workload-1", "aud": contractAudience,
		"jti": id, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	input := enc(header) + "." + enc(payload)
	return input + "." + enc(ed25519.Sign(key, []byte(input)))
}

// TestWorkloadIdentityContract runs the controller against the provider's
// side on one API server: the follower (tokenauth.Source) reads the pool
// and the configuration the controller wrote, and token admission
// (tokenauth.Authorizer) admits a token by them. A configuration that drops
// the token's issuer ends its session, and disabling the network ends
// admission.
func TestWorkloadIdentityContract(t *testing.T) {
	f := startWIFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := networkWorkloadIdentity("contract")
	w.Spec.Configuration = contractConfiguration(t, key, 1, true)
	f.create(w)
	f.sync()
	f.expectReason(w, ReasonApplied)

	// Core admits the pool; it doesn't run here, so the test does.
	pool, _ := f.written()
	if pool == nil {
		t.Fatal("no pool written")
		return
	}
	meta.SetStatusCondition(&pool.Status.Conditions, metav1.Condition{Type: attachment.ConditionServiceAdmitted,
		Status: metav1.ConditionTrue, Reason: "Test", ObservedGeneration: pool.Generation})
	if err := f.admin.Status().Update(ctx, pool); err != nil {
		t.Fatal(err)
	}

	watcher, err := client.NewWithWatch(f.cfg, client.Options{Scheme: testScheme()})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := tokenauth.New(nil, tokenauth.Options{Unsynced: true})
	if err != nil {
		t.Fatal(err)
	}
	go (&tokenauth.Source{Client: watcher, Auth: auth, Provider: testProvider, Resync: time.Second}).Run(ctx)
	request := connectip.WithRequestHost(ctx, "gateway.example.com")

	var g masque.Grant
	eventually(t, "a token admitted by the controller's pool and configuration", func() error {
		g, err = auth.Authorize(request, contractToken(t, key, "token-1"), vpcSelector)
		return err
	})
	pooled := netip.MustParsePrefix(wiPoolPrefix)
	if g.VPCUID != string(f.vpc.UID) || g.Service.Name != PoolName(string(f.vpc.UID)) || g.Revision != 1 ||
		!pooled.Contains(g.Prefix.Addr()) || g.Prefix.Bits() != 112 ||
		len(g.Routes) != 1 || g.Routes[0] != netip.MustParsePrefix(contractRoute) {
		t.Fatalf("grant %+v", g)
	}

	// Revocation: a new revision without the issuer ends the session.
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) {
		w.Spec.Configuration = contractConfiguration(t, key, 2, false)
	})
	f.sync()
	eventually(t, "the session ends once its issuer leaves the configuration", func() error {
		_, err := auth.Refresh(request, g)
		if errors.Is(err, connectip.ErrUnauthenticated) {
			return nil
		}
		return fmt.Errorf("refresh: %w", err)
	})

	// Disabling the network removes its pool and configuration.
	f.update(w, func(w *galacticv1alpha1.NetworkWorkloadIdentity) { w.Spec.Enabled = false })
	f.sync()
	f.expectNothingWritten("disabled")
	eventually(t, "no admission once the network is disabled", func() error {
		_, err := auth.Authorize(request, contractToken(t, key, "token-2"), vpcSelector)
		if errors.Is(err, connectip.ErrForbidden) {
			return nil
		}
		return fmt.Errorf("authorize: %w", err)
	})
}
