// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque/concealed"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

const (
	testDeviceSubject  = "device-1"
	reasonProofInvalid = "proof_invalid"
)

// testDevice is a device's own P-256 key.
type testDevice struct {
	key        *ecdsa.PrivateKey
	point      []byte
	thumbprint []byte
}

func newTestDevice(t *testing.T) testDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return testDevice{key: key, point: point, thumbprint: thumbprint}
}

// credential returns a device credential from the test issuer naming the
// device's key, living an hour.
func (f *fixture) credential(d testDevice) string {
	enc := base64.RawURLEncoding.EncodeToString
	return f.sign(map[string]any{
		"iss": testIssuer, claimSubject: testDeviceSubject, claimAudience: testAudience,
		"iat": f.now.Unix(), "exp": f.now.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": map[string]any{"kty": "EC", "crv": "P-256",
			"x": enc(d.point[1:33]), "y": enc(d.point[33:])}},
	})
}

// allowDevices lets the test issuer sign device credentials for a day.
func (f *fixture) allowDevices() {
	f.t.Helper()
	var file map[string]any
	if err := json.Unmarshal(f.configJSON(f.now.Add(-time.Minute), true, testRoute), &file); err != nil {
		f.t.Fatal(err)
	}
	file["issuers"].([]any)[0].(map[string]any)["deviceCredentialMaxLifetimeSeconds"] = 86400
	data, _ := json.Marshal(file)
	cfg, err := workloadidentity.LoadConfig(data)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.a.SetConfig(cfg); err != nil {
		f.t.Fatal(err)
	}
}

// proof returns the context of a request that carries d's RFC 9729 proof,
// on a connection whose exporter output is random, as Frontend leaves it.
func proof(t *testing.T, d testDevice) context.Context {
	t.Helper()
	return proofWith(t, d.thumbprint, d)
}

// proofWith is a proof signed by signer, naming signer's public key in "a",
// and keyID in "k".
func proofWith(t *testing.T, keyID []byte, signer testDevice) context.Context {
	t.Helper()
	exporter := make([]byte, concealed.ExporterLength)
	if _, err := rand.Read(exporter); err != nil {
		t.Fatal(err)
	}
	// What a proof signs (RFC 9729, section 3.3), written out here.
	signed := sha256.Sum256(append([]byte(strings.Repeat(" ", 64)+"HTTP Concealed Authentication\x00"),
		exporter[:32]...))
	sig, err := ecdsa.SignASN1(rand.Reader, signer.key, signed[:])
	if err != nil {
		t.Fatal(err)
	}
	p := &concealed.Presented{Exporter: exporter, Credential: concealed.Credential{KeyID: keyID,
		PublicKey: signer.point, Proof: sig, Verification: exporter[32:], SignatureScheme: concealed.ECDSAP256SHA256}}
	return concealed.WithPresented(hostContext(), p)
}

func TestADeviceJoinsWithItsProof(t *testing.T) {
	f := newFixture(t)
	f.allowDevices()
	d := newTestDevice(t)
	credential := f.credential(d)
	first, err := f.a.Authorize(proof(t, d), credential, testVPC)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if !strings.Contains(first.Principal, "device-1 key:") || !first.NotAfter.Equal(f.now.Add(time.Hour)) {
		t.Fatalf("grant: principal %q, not after %s", first.Principal, first.NotAfter)
	}
	// The credential is never spent: on another connection, with a fresh
	// proof, it joins again, under the same connector, so the adapter
	// replaces the earlier session.
	again, err := f.a.Authorize(proof(t, d), credential, testVPC)
	if err != nil || again.Connector != first.Connector {
		t.Fatalf("a second join: %v; connector %q, first %q", err, again.Connector, first.Connector)
	}
	if first.SingleRequest || again.SingleRequest {
		t.Fatal("a device's grant wouldn't be kept for its reconnect")
	}
}

func TestADeviceCredentialNeedsItsOwnProof(t *testing.T) {
	f := newFixture(t)
	f.allowDevices()
	d, other := newTestDevice(t), newTestDevice(t)
	for name, c := range map[string]struct {
		ctx    context.Context
		reason string
	}{
		"NoProof":          {hostContext(), "proof_required"},
		"AnotherKeysProof": {proof(t, newTestDevice(t)), reasonProofInvalid},
		// The credential's key ID, with another key in "a" that signed: only
		// the check of "a" against the credential's key refuses it (RFC 9729,
		// section 4.2).
		"TheKeyIDWithAnotherKey": {proofWith(t, d.thumbprint, other), reasonProofInvalid},
		// The device's key, which signed, under another key ID: only the
		// check of "k" refuses it.
		"TheKeyWithAnotherKeyID": {proofWith(t, other.thumbprint, d), reasonProofInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.a.Authorize(c.ctx, f.credential(d), testVPC)
			var refusal workloadidentity.RefusalError
			if !errors.Is(err, connectip.ErrUnauthenticated) || !errors.As(err, &refusal) || refusal.Reason != c.reason {
				t.Fatalf("Authorize: %v, want 401 %s", err, c.reason)
			}
		})
	}
}

func TestADevicesConnectorIsPerNetwork(t *testing.T) {
	device := workloadidentity.Decision{Issuer: testIssuer, Subject: testDeviceSubject, KeyThumbprint: "thumbprint"}
	if sessionName(device, "ns/a", "") == sessionName(device, "ns/b", "") {
		t.Fatal("one device's sessions in two networks share a connector name")
	}
	if first, again := sessionName(device, "ns/a", ""), sessionName(device, "ns/a", ""); first != again {
		t.Fatal("one device's sessions in one network have different connector names")
	}
	// A bearer token whose ID mimics a device's never takes its name.
	bearer := workloadidentity.Decision{Issuer: testIssuer, Subject: testDeviceSubject, TokenID: "key:thumbprint"}
	if sessionName(bearer, "ns/a", "") == sessionName(device, "ns/a", "") {
		t.Fatal("a bearer token took a device's connector name")
	}
}

// A device has one session in a network on each managed endpoint, as a grant
// authority's key does: joining through another endpoint doesn't replace its
// session on the first, and rejoining through the same one does.
func TestADevicesConnectorIsPerEndpoint(t *testing.T) {
	f := newFixture(t)
	f.allowDevices()
	d := newTestDevice(t)
	through := func(name string) context.Context {
		return connectip.WithEndpoint(proof(t, d),
			galacticv1alpha1.MASQUEEndpointReference{Namespace: "masque-system", Name: name})
	}
	one, err := f.a.Authorize(through("one"), f.credential(d), testVPC)
	if err != nil {
		t.Fatalf("Authorize through one: %v", err)
	}
	two, err := f.a.Authorize(through("two"), f.credential(d), testVPC)
	if err != nil {
		t.Fatalf("Authorize through two: %v", err)
	}
	again, err := f.a.Authorize(through("one"), f.credential(d), testVPC)
	if err != nil {
		t.Fatalf("Authorize through one again: %v", err)
	}
	none, err := f.a.Authorize(proof(t, d), f.credential(d), testVPC)
	if err != nil {
		t.Fatalf("Authorize through no endpoint: %v", err)
	}
	switch {
	case one.Connector == two.Connector:
		t.Fatal("one device's sessions on two endpoints share a connector name")
	case again.Connector != one.Connector:
		t.Fatal("rejoining through the same endpoint took another connector name")
	case none.Connector == one.Connector:
		t.Fatal("a session through no endpoint shares an endpoint's connector name")
	}
}

// A device that reconnects while its project is at its limit gets in: it has
// one place, while no more than two of its sessions are still ending. Another
// device doesn't.
func TestADeviceKeepsItsPlace(t *testing.T) {
	f := newFixture(t)
	f.limit(2, 1)
	f.allowDevices()
	d, another := newTestDevice(t), newTestDevice(t)
	for i := range 3 {
		if _, err := f.a.Authorize(proof(t, d), f.credential(d), testVPC); err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
	}
	_, err := f.a.Authorize(proof(t, d), f.credential(d), testVPC)
	noPlace(t, "the device's fourth connection", err, refusedConnectorBusy)
	_, err = f.a.Authorize(proof(t, another), f.credential(another), testVPC)
	noPlace(t, "another device", err, refusedTenantFull)
}
