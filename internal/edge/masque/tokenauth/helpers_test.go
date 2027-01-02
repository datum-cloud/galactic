// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/netip"
	"testing"
	"time"

	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
	"go.datum.net/galactic/internal/edge/workloadidentity"
)

const (
	testNamespace = "project-1"
	testVPCName   = "default"
	testVPC       = testNamespace + "/" + testVPCName
	testVPCID     = "vpc1"
	testVPCUID    = "vpc-uid-1"
	testIssuer    = "https://issuer.example"
	testAlg       = "EdDSA"
	testSubject   = "sandbox-1"
	testAudience  = "https://gateway.example/projects/project-1"
	testRoute     = "fd20:a1b:2c3d::/48"
	testOther     = "fd20:a1b:2c3d:10::/64"
	// testPool holds four /112s.
	testPool = "fd0d:1:0:1::/110"
	// testLifetime is both the issuer's maximum and the tokens' lifetime.
	testLifetime = 2 * time.Hour
	// claimAudience and claimSubject name a token's audience and subject claims.
	claimAudience = "aud"
	claimSubject  = "sub"
	// The refusal reasons the tests check by name.
	reasonReused   = "reused"
	reasonNoConfig = "no_configuration"
)

var testNow = time.Unix(1_800_000_000, 0).UTC()

// fixture is an Authorizer for one network, with a test issuer and a clock
// the test moves.
type fixture struct {
	t   *testing.T
	a   *Authorizer
	key ed25519.PrivateKey
	// keys, when set, replaces the issuer's key set in what setConfig installs.
	keys []any
	// claims are the issuer's required claims in what setConfig installs.
	claims map[string]string
	// rules, when set, name the rules setConfig installs, one per name, each
	// granting the routes; else one rule, WorkloadIdentityIssuer/test.
	rules []string
	now   time.Time
}

func testNetwork() Network {
	return Network{
		VPC:     testVPC,
		VPCUID:  testVPCUID,
		VPCID:   testVPCID,
		Service: masque.ServiceRef{Namespace: testNamespace, Name: testPoolName, UID: testServiceUID},
		Pool:    netip.MustParsePrefix(testPool),
	}
}

// newFixture returns a fixture whose network has a configuration rendered a
// minute before testNow, granting testRoute to testIssuer.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, key: key, now: testNow}
	if f.a, err = New([]Network{testNetwork()}, Options{Now: func() time.Time { return f.now }}); err != nil {
		t.Fatalf("New: %v", err)
	}
	f.setConfig(testNow.Add(-time.Minute), true, testRoute)
	return f
}

// setConfig installs a configuration rendered at renderedAt, listing the test
// issuer when listed, with one rule granting routes when there are any.
func (f *fixture) setConfig(renderedAt time.Time, listed bool, routes ...string) {
	f.t.Helper()
	cfg, err := workloadidentity.LoadConfig(f.configJSON(renderedAt, listed, routes...))
	if err != nil {
		f.t.Fatalf("LoadConfig: %v", err)
	}
	if err := f.a.SetConfig(cfg); err != nil {
		f.t.Fatalf("SetConfig: %v", err)
	}
}

// keySet is the issuer's key set setConfig installs: f.keys when set, else
// the fixture's signing key under kid k1.
func (f *fixture) keySet() []any {
	if f.keys != nil {
		return f.keys
	}
	return []any{publicJWK("k1", f.key.Public().(ed25519.PublicKey))}
}

// publicJWK is an Ed25519 public key for a key set, under kid.
func publicJWK(kid string, public ed25519.PublicKey) map[string]any {
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": testAlg, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(public)}
}

// configJSON is the configuration setConfig installs, serialized.
func (f *fixture) configJSON(renderedAt time.Time, listed bool, routes ...string) []byte {
	f.t.Helper()
	issuers, rules := []any{}, []any{}
	if listed {
		issuer := map[string]any{
			"uid":                     "issuer-uid-1",
			"issuer":                  testIssuer,
			"keys":                    map[string]any{"keys": f.keySet()},
			"maxTokenLifetimeSeconds": int64(testLifetime / time.Second),
		}
		if len(f.claims) > 0 {
			issuer["requiredClaims"] = f.claims
		}
		issuers = append(issuers, issuer)
	}
	names := f.rules
	if names == nil {
		names = []string{"WorkloadIdentityIssuer/test"}
	}
	for _, name := range names {
		if listed && len(routes) > 0 {
			rules = append(rules, map[string]any{
				"name":    name,
				"subject": map[string]any{"issuer": testIssuer},
				"grant":   map[string]any{"routes": routes},
			})
		}
	}
	data, err := json.Marshal(map[string]any{
		"network":    map[string]any{"namespace": testNamespace, "name": testVPCName, "uid": testVPCUID},
		"audience":   testAudience,
		"revision":   1,
		"renderedAt": renderedAt,
		"issuers":    issuers,
		"rules":      rules,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return data
}

// token returns a token from the test issuer with ID id, issued now and
// living testLifetime.
func (f *fixture) token(id string) string {
	return f.tokenExpiring(id, f.now.Add(testLifetime))
}

// tokenExpiring returns a token from the test issuer with ID id, issued now
// and expiring at exp.
func (f *fixture) tokenExpiring(id string, exp time.Time) string {
	return f.tokenIssued(id, f.now, exp)
}

// tokenIssued returns a token from the test issuer with ID id, issued at iat
// and expiring at exp.
func (f *fixture) tokenIssued(id string, iat, exp time.Time) string {
	return f.tokenWith(id, iat, exp, nil)
}

// tokenWith returns a token from the test issuer with ID id, issued at iat,
// expiring at exp, and carrying extra's claims too.
func (f *fixture) tokenWith(id string, iat, exp time.Time, extra map[string]any) string {
	claims := map[string]any{
		"iss": testIssuer, claimSubject: testSubject, claimAudience: testAudience, "jti": id,
		"iat": iat.Unix(), "exp": exp.Unix(),
	}
	maps.Copy(claims, extra)
	return f.sign(claims)
}

// sign returns a token with claims, signed by the test issuer's key.
func (f *fixture) sign(claims map[string]any) string {
	enc := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(map[string]any{"alg": testAlg, "kid": "k1", "typ": "JWT"})
	if err != nil {
		f.t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		f.t.Fatal(err)
	}
	input := enc(header) + "." + enc(payload)
	return input + "." + enc(ed25519.Sign(f.key, []byte(input)))
}

// testHost is testAudience's host, which test requests are sent to.
const testHost = "gateway.example"

// hostContext is the context of a request sent to testHost, as the CONNECT-IP
// server gives every request the host it was sent to.
func hostContext() context.Context {
	return connectip.WithRequestHost(context.Background(), testHost)
}

// configFor returns the fixture's configuration for the VPC incarnation with
// UID uid, at revision.
func (f *fixture) configFor(uid string, revision int) *workloadidentity.Config {
	f.t.Helper()
	var file map[string]any
	if err := json.Unmarshal(f.configJSON(f.now.Add(-time.Minute), true, testRoute), &file); err != nil {
		f.t.Fatal(err)
	}
	file["network"].(map[string]any)["uid"] = uid
	file["revision"] = revision
	data, err := json.Marshal(file)
	if err != nil {
		f.t.Fatal(err)
	}
	cfg, err := workloadidentity.LoadConfig(data)
	if err != nil {
		f.t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

// The pool's EdgeService.
const (
	testPoolName   = "masque-pool"
	testServiceUID = "service-uid-1"
)

// A VPC re-created under testVPC's name, and its pool's EdgeService.
const (
	testRecreatedVPCUID     = "vpc-uid-2"
	testRecreatedVPCID      = "vpc2"
	testRecreatedServiceUID = "service-uid-2"
)
