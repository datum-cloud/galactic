// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"testing"
	"time"
)

const (
	testIssuer   = "https://issuer.example"
	testAudience = "https://gateway.example/projects/project-1"
	// testHost is testAudience's host, which test requests are sent to.
	testHost    = "gateway.example"
	testSubject = "workload-a"
	testRoute   = "fd20:a1b:2c3d::/48"
	testRule    = "WorkloadIdentityIssuer/test-issuer"
	testKID     = "k1"
	testProject = "project-1"
	testClaim   = "project"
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

// sign returns a compact JWS of claims, with header.
func (s *testSigner) sign(header, claims map[string]any) string {
	return s.signBytes(mustJSON(header), mustJSON(claims))
}

// signBytes returns a compact JWS of a payload, with a header, both as given.
func (s *testSigner) signBytes(header, payload []byte) string {
	enc := base64.RawURLEncoding.EncodeToString
	input := enc(header) + "." + enc(payload)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	switch {
	case s.edKey != nil:
		signature = ed25519.Sign(s.edKey, []byte(input))
	case s.ecKey != nil:
		r, sv, err := ecdsa.Sign(rand.Reader, s.ecKey, digest[:])
		if err != nil {
			panic(err)
		}
		signature = append(r.FillBytes(make([]byte, 32)), sv.FillBytes(make([]byte, 32))...)
	case s.rsaKey != nil:
		var err error
		if signature, err = rsa.SignPKCS1v15(rand.Reader, s.rsaKey, crypto.SHA256, digest[:]); err != nil {
			panic(err)
		}
	}
	return input + "." + enc(signature)
}

// token signs claims with the signer's own algorithm and key ID.
func (s *testSigner) token(claims map[string]any) string {
	return s.sign(s.header(), claims)
}

func (s *testSigner) header() map[string]any {
	return map[string]any{memberAlgorithm: s.alg, memberKeyID: s.kid, "typ": "JWT"}
}

// testClaims returns claims that every check accepts, with token ID id.
func testClaims(id string) map[string]any {
	return map[string]any{
		claimIssuer:   testIssuer,
		claimSubject:  testSubject,
		claimAudience: testAudience,
		claimIssuedAt: testNow - 10,
		claimExpiry:   testNow + 290,
		claimTokenID:  id,
		testClaim:     testProject,
	}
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

func at(seconds int64) time.Time {
	return time.Unix(seconds, 0)
}
