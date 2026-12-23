// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"maps"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// deviceKey is a device's own key, and how a credential names it.
type deviceKey struct {
	key        *ecdsa.PrivateKey
	jwk        map[string]any
	thumbprint []byte
}

func newDeviceKey(t *testing.T) deviceKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return deviceKey{key: key, thumbprint: thumbprint,
		jwk: map[string]any{"kty": "EC", "crv": "P-256", "x": enc(point[1:33]), "y": enc(point[33:])}}
}

// deviceClaims are a device credential's claims: no token ID, the device's
// key in "cnf", and half an hour to live, past a bearer token's five minutes.
func deviceClaims(d deviceKey) map[string]any {
	claims := with(testClaims(""), claimTokenID, removed{})
	claims[claimExpiry] = testNow + 1800
	claims[claimConfirm] = map[string]any{memberConfirmedKey: d.jwk}
	return claims
}

// deviceConfig allows the test issuer's device credentials for an hour.
func deviceConfig(t *testing.T, s *testSigner) *Config {
	t.Helper()
	file := testConfigFile(s.jwk())
	hour := int64(3600)
	file.Issuers[0].DeviceCredentialMaxLifetimeSeconds = &hour
	return mustLoad(t, file)
}

func TestVerifyAcceptsADeviceCredentialWithItsProof(t *testing.T) {
	s := newSigner(t, "ES256", "kid-1")
	d := newDeviceKey(t)
	var proved ConfirmedKey
	decision, err := Verify(deviceConfig(t, s), Request{
		Host: testHost, Credential: s.token(deviceClaims(d)), Now: at(testNow),
		ProveKey: func(k ConfirmedKey) error { proved = k; return nil },
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if public, ok := proved.Public.(*ecdsa.PublicKey); !ok || !public.Equal(&d.key.PublicKey) ||
		!bytes.Equal(proved.Thumbprint, d.thumbprint) {
		t.Fatalf("ProveKey was asked about %+v, want the device's key", proved)
	}
	if decision.TokenID != "" || decision.KeyThumbprint != base64.RawURLEncoding.EncodeToString(d.thumbprint) {
		t.Fatalf("decision: token ID %q, key thumbprint %q", decision.TokenID, decision.KeyThumbprint)
	}
}

func TestVerifyRefusesDeviceCredentialsThatFailAnyCheck(t *testing.T) {
	s := newSigner(t, "ES256", "kid-1")
	d := newDeviceKey(t)
	prove := func(ConfirmedKey) error { return nil }
	scalar, err := d.key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	private := maps.Clone(d.jwk)
	private["d"] = base64.RawURLEncoding.EncodeToString(scalar)
	for name, c := range map[string]struct {
		cfg    *Config
		claims map[string]any
		prove  func(ConfirmedKey) error
		want   error
	}{
		"NoProofCheck":         {deviceConfig(t, s), deviceClaims(d), nil, errProofRequired},
		"IssuerRefusesDevices": {mustLoad(t, testConfigFile(s.jwk())), deviceClaims(d), prove, errNoDeviceCredentials},
		"ProofFails": {deviceConfig(t, s), deviceClaims(d), func(ConfirmedKey) error { return errors.New("no") },
			errProofInvalid},
		"LongerThanTheDeviceMaximum": {deviceConfig(t, s), with(deviceClaims(d), claimExpiry, testNow+3600), prove,
			errLifetimeTooLong},
		"ConfirmationNotAnObject": {deviceConfig(t, s), with(deviceClaims(d), claimConfirm, "key"), prove,
			errMalformed},
		"ThumbprintOnly": {deviceConfig(t, s), with(deviceClaims(d), claimConfirm, map[string]any{"jkt": "x"}), prove,
			errMalformed},
		"AnotherMember": {deviceConfig(t, s),
			with(deviceClaims(d), claimConfirm, map[string]any{memberConfirmedKey: d.jwk, "kid": "x"}), prove,
			errMalformed},
		"PrivateKey": {deviceConfig(t, s),
			with(deviceClaims(d), claimConfirm, map[string]any{memberConfirmedKey: private}), prove, errMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Verify(c.cfg, Request{Host: testHost, Credential: s.token(c.claims), Now: at(testNow), ProveKey: c.prove})
			if !errors.Is(err, c.want) {
				t.Fatalf("Verify: %v, want %v", err, c.want)
			}
		})
	}
}

func TestABearerTokenNeverAsksForAProof(t *testing.T) {
	s := newSigner(t, "ES256", "kid-1")
	decision, err := Verify(deviceConfig(t, s), Request{
		Host: testHost, Credential: s.token(testClaims("id-1")), Now: at(testNow),
		ProveKey: func(ConfirmedKey) error { t.Fatal("ProveKey called for a bearer token"); return nil },
	})
	if err != nil || decision.TokenID != "id-1" || decision.KeyThumbprint != "" {
		t.Fatalf("Verify = %+v, %v", decision, err)
	}
}
