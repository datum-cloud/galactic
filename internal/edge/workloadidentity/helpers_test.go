// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"testing"
	"time"
)

const (
	testIssuer   = "https://issuer.example"
	testAudience = "https://gateway.example/projects/project-1"
	testSubject  = "workload-a"
	testRoute    = "fd20:a1b:2c3d::/48"
	testRule     = "WorkloadIdentityIssuer/test-issuer"
	testKID      = "k1"
	testProject  = "project-1"
	testClaim    = "project"
	// testNow is the time every test checks tokens at.
	testNow = 1_800_000_000
)

// removed marks a claim or header member that with deletes.
type removed struct{}

// testSigner holds one private key, standing in for an issuer.
type testSigner struct {
	alg    string
	kid    string
	edKey  ed25519.PrivateKey
	ecKey  *ecdsa.PrivateKey
	rsaKey *rsa.PrivateKey
}

func newSigner(t *testing.T, alg, kid string) *testSigner {
	t.Helper()
	s := &testSigner{alg: alg, kid: kid}
	var err error
	switch alg {
	case algEdDSA:
		_, s.edKey, err = ed25519.GenerateKey(rand.Reader)
	case algES256:
		s.ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case algRS256:
		s.rsaKey, err = rsa.GenerateKey(rand.Reader, minRSABits)
	default:
		t.Fatalf("no test signer for %s", alg)
	}
	if err != nil {
		t.Fatalf("generate a %s key: %v", alg, err)
	}
	return s
}

// jwk returns the signer's public key as a JSON Web Key.
func (s *testSigner) jwk() map[string]any {
	enc := base64.RawURLEncoding.EncodeToString
	key := map[string]any{memberKeyID: s.kid, memberAlgorithm: s.alg, memberUse: "sig"}
	switch s.alg {
	case algEdDSA:
		key[memberKeyType], key[memberCurve] = keyTypeOKP, curveEd25519
		key["x"] = enc(s.edKey.Public().(ed25519.PublicKey))
	case algES256:
		point, err := s.ecKey.PublicKey.Bytes()
		if err != nil {
			panic(err)
		}
		key[memberKeyType], key[memberCurve] = keyTypeEC, curveP256
		key["x"], key["y"] = enc(point[1:33]), enc(point[33:])
	case algRS256:
		key[memberKeyType] = keyTypeRSA
		key["n"] = enc(s.rsaKey.N.Bytes())
		key["e"] = enc([]byte{1, 0, 1})
	}
	return key
}

// with returns a copy of m with name set to value, or deleted when value is
// removed{}.
func with(m map[string]any, name string, value any) map[string]any {
	out := maps.Clone(m)
	if _, ok := value.(removed); ok {
		delete(out, name)
	} else {
		out[name] = value
	}
	return out
}

// testIssuerFile returns a listed issuer with keys, a five-minute maximum
// lifetime and one required claim.
func testIssuerFile(name string, keys ...map[string]any) issuerFile {
	return issuerFile{
		UID:                     "uid-" + name,
		Issuer:                  name,
		Keys:                    mustJSON(map[string]any{"keys": keys}),
		MaxTokenLifetimeSeconds: 300,
		RequiredClaims:          map[string]string{testClaim: testProject},
	}
}

func testRuleFile(name, issuerName string, routes ...string) ruleFile {
	return ruleFile{Name: name, Subject: subjectFile{Issuer: issuerName}, Grant: grantFile{Routes: routes}}
}

// testConfigFile returns a configuration rendered a minute before testNow,
// with one issuer and one rule.
func testConfigFile(keys ...map[string]any) configFile {
	return configFile{
		Network:    NetworkRef{Namespace: testProject, Name: "default", UID: "network-uid"},
		Audience:   testAudience,
		Revision:   1,
		RenderedAt: time.Unix(testNow-60, 0).UTC(),
		Issuers:    []issuerFile{testIssuerFile(testIssuer, keys...)},
		Rules:      []ruleFile{testRuleFile(testRule, testIssuer, testRoute)},
	}
}

func mustLoad(t *testing.T, file configFile) *Config {
	t.Helper()
	cfg, err := LoadConfig(mustJSON(file))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func mustJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}
