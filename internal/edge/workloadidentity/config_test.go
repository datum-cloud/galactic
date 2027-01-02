// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigAcceptsEachKeyType(t *testing.T) {
	for _, alg := range []string{algEdDSA, algES256, algRS256} {
		t.Run(alg, func(t *testing.T) {
			signer := newSigner(t, alg, testKID)
			cfg := mustLoad(t, testConfigFile(signer.jwk()))
			iss := cfg.issuers[testIssuer]
			if iss == nil || len(iss.keys) != 1 || iss.keys[0].alg != alg {
				t.Fatalf("issuer = %+v, want one %s key", iss, alg)
			}
			if !slices.Equal(cfg.Audiences, []string{testAudience}) || cfg.Revision != 1 || len(cfg.rules) != 1 {
				t.Fatalf("config = %+v", cfg)
			}
		})
	}
}

func TestLoadConfigAcceptsKeysWithDistinctIDs(t *testing.T) {
	cfg := mustLoad(t, testConfigFile(newSigner(t, algEdDSA, testKID).jwk(), newSigner(t, algES256, "k2").jwk()))
	if got := len(cfg.issuers[testIssuer].keys); got != 2 {
		t.Fatalf("loaded %d keys, want 2", got)
	}
}

func TestLoadConfigAcceptsNoIssuers(t *testing.T) {
	file := testConfigFile()
	file.Issuers, file.Rules = nil, nil
	cfg := mustLoad(t, file)
	if len(cfg.issuers) != 0 || len(cfg.rules) != 0 {
		t.Fatalf("config = %+v, want no issuers or rules", cfg)
	}
}

func TestLoadConfigAcceptsADayForDeviceCredentials(t *testing.T) {
	file := testConfigFile(newSigner(t, algEdDSA, testKID).jwk())
	day := int64(24 * 60 * 60)
	file.Issuers[0].DeviceCredentialMaxLifetimeSeconds = &day
	mustLoad(t, file)
}

func TestLoadConfigAcceptsADayForTokens(t *testing.T) {
	file := testConfigFile(newSigner(t, algEdDSA, testKID).jwk())
	file.Issuers[0].MaxTokenLifetimeSeconds = 24 * 60 * 60
	mustLoad(t, file)
}

// A required subject is a legitimate pin, which the issuer API allows.
func TestLoadConfigAcceptsARequiredSubject(t *testing.T) {
	file := testConfigFile(newSigner(t, algEdDSA, testKID).jwk())
	file.Issuers[0].RequiredClaims = map[string]string{"sub": testSubject}
	mustLoad(t, file)
}

func TestLoadConfigAcceptsADefaultRoute(t *testing.T) {
	file := testConfigFile(newSigner(t, algEdDSA, testKID).jwk())
	file.Rules[0].Grant.Routes = []string{"::/0"}
	mustLoad(t, file)
}

func TestLoadConfigAcceptsRSAKeysUpTo8192Bits(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	for _, bits := range []int{minRSABits, 4097, maxRSABits} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			// An odd modulus of exactly this many bits: loading checks its
			// size, not its factors.
			n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
			n.SetBit(n, 0, 1)
			key := map[string]any{memberKeyType: keyTypeRSA, "n": enc(n.Bytes()), "e": enc([]byte{1, 0, 1})}
			mustLoad(t, testConfigFile(key))
		})
	}
}

func TestVerifyAcceptsAnRSAKeyOver4096Bits(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 4608)
	if err != nil {
		t.Fatal(err)
	}
	signer := &testSigner{alg: algRS256, kid: testKID, rsaKey: key}
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	got, err := Verify(cfg, Request{Host: testHost, Credential: signer.token(testClaims("one")), Now: at(testNow)})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Issuer != testIssuer || got.TokenID != "one" {
		t.Fatalf("Verify = %+v", got)
	}
}

func TestLoadConfigRefusesUnusableKeys(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	enc := base64.RawURLEncoding.EncodeToString
	// A 2040-bit modulus: 255 bytes with the top bit set.
	shortModulus := append([]byte{0x80}, bytes.Repeat([]byte{0x01}, 254)...)
	// A 2047-bit modulus: 256 bytes, the first holding seven bits.
	modulus2047 := append([]byte{0x40}, bytes.Repeat([]byte{0x01}, 255)...)
	// A 2048-bit modulus, for the exponent cases.
	modulus := append([]byte{0x80}, bytes.Repeat([]byte{0x01}, 255)...)
	// The same, made even.
	evenModulus := append(append([]byte{0x80}, bytes.Repeat([]byte{0x01}, 254)...), 0x00)
	// An 8193-bit modulus: 1025 bytes, the first holding one bit.
	longModulus := bytes.Repeat([]byte{0x01}, 1025)
	rsaKey := func(n, e []byte) map[string]any {
		return map[string]any{memberKeyType: keyTypeRSA, "n": enc(n), "e": enc(e)}
	}
	ecKey := func(crv string, x, y []byte) map[string]any {
		return map[string]any{memberKeyType: keyTypeEC, memberCurve: crv, "x": enc(x), "y": enc(y)}
	}
	ones := bytes.Repeat([]byte{1}, 32)
	cases := map[string][]map[string]any{
		"NoKeys":              {},
		"APrivateMember":      {with(signer.jwk(), "d", enc(make([]byte, 32)))},
		"ASymmetricKey":       {{memberKeyType: "oct", "k": enc(make([]byte, 32))}},
		"AnUnknownKeyType":    {{memberKeyType: "oct"}},
		"AnotherCurve":        {with(signer.jwk(), memberCurve, "Ed448")},
		"P384":                {ecKey("P-384", make([]byte, 48), make([]byte, 48))},
		"APointOffTheCurve":   {ecKey(curveP256, ones, ones)},
		"AnAlgForAnotherType": {with(signer.jwk(), memberAlgorithm, algRS256)},
		"AnEncryptionKey":     {with(signer.jwk(), memberUse, "enc")},
		"AShortEd25519Key":    {with(signer.jwk(), "x", enc(make([]byte, 31)))},
		"PaddedBase64URL":     {with(signer.jwk(), "x", base64.URLEncoding.EncodeToString(make([]byte, 32)))},
		"AKIDThatIsANumber":   {with(signer.jwk(), memberKeyID, 7)},
		"AnEmptyKID":          {with(signer.jwk(), memberKeyID, "")},
		"ADuplicateKID":       {signer.jwk(), newSigner(t, algEdDSA, testKID).jwk()},
		"NoKeyType":           {with(signer.jwk(), memberKeyType, removed{})},
		"RSAOf2040Bits":       {rsaKey(shortModulus, []byte{1, 0, 1})},
		"RSAOf2047Bits":       {rsaKey(modulus2047, []byte{1, 0, 1})},
		"RSAOf8193Bits":       {rsaKey(longModulus, []byte{1, 0, 1})},
		"AnEvenRSAModulus":    {rsaKey(evenModulus, []byte{1, 0, 1})},
		"AnEvenRSAExponent":   {rsaKey(modulus, []byte{1, 0, 0})},
		"AnRSAExponentOf1":    {rsaKey(modulus, []byte{1})},
		"A32BitRSAExponent":   {rsaKey(modulus, []byte{0x80, 0, 0, 1})},
		"AnRSAKeyWithoutE":    {with(rsaKey(modulus, []byte{1, 0, 1}), "e", removed{})},
		"AnRSAKeyWithoutN":    {with(rsaKey(modulus, []byte{1, 0, 1}), "n", removed{})},
	}
	for name, keys := range cases {
		t.Run(name, func(t *testing.T) {
			file := testConfigFile(keys...)
			if _, err := LoadConfig(mustJSON(file)); err == nil {
				t.Fatal("LoadConfig accepted an unusable key set")
			}
			if err := CheckIssuer(mustJSON(file.Issuers[0])); err == nil {
				t.Fatal("CheckIssuer accepted an unusable key set")
			}
		})
	}
}

func TestLoadConfigRefusesUnusableConfiguration(t *testing.T) {
	key := newSigner(t, algEdDSA, testKID).jwk()
	zero, overADay := int64(0), int64(24*60*60+1)
	cases := map[string]func(*configFile){
		"NoNetworkNamespace":     func(f *configFile) { f.Network.Namespace = "" },
		"NoNetworkName":          func(f *configFile) { f.Network.Name = "" },
		"NoNetworkUID":           func(f *configFile) { f.Network.UID = "" },
		"ANegativeRevision":      func(f *configFile) { f.Revision = -1 },
		"AnEmptyAudience":        func(f *configFile) { f.Audience = "" },
		"AnAudienceThatIsNoURL":  func(f *configFile) { f.Audiences = []string{"gateway.example"} },
		"AnHTTPAudience":         func(f *configFile) { f.Audiences = []string{"http://gateway.example/projects/p"} },
		"AudiencesOfTwoProjects": func(f *configFile) { f.Audiences = []string{"https://second.example/projects/p"} },
		"AnAudienceListedTwice":  func(f *configFile) { f.Audiences = []string{testAudience} },
		"NoRenderedAt":           func(f *configFile) { f.RenderedAt = time.Time{} },
		"AnEmptyIssuer":          func(f *configFile) { f.Issuers[0].Issuer = "" },
		"AnIssuerThatIsNoURL":    func(f *configFile) { f.Issuers[0].Issuer = "issuer.example" },
		"AnHTTPIssuer":           func(f *configFile) { f.Issuers[0].Issuer = "http://issuer.example" },
		"ATokenLifetimeOverADay": func(f *configFile) {
			f.Issuers[0].MaxTokenLifetimeSeconds = overADay
		},
		"ARequiredClaimWithoutAName": func(f *configFile) {
			f.Issuers[0].RequiredClaims = map[string]string{"": testProject}
		},
		"AnIssuerListedTwice": func(f *configFile) {
			f.Issuers = append(f.Issuers, f.Issuers[0])
		},
		"AZeroMaximumLifetime": func(f *configFile) { f.Issuers[0].MaxTokenLifetimeSeconds = 0 },
		"AZeroDeviceCredentialLifetime": func(f *configFile) {
			f.Issuers[0].DeviceCredentialMaxLifetimeSeconds = &zero
		},
		"ADeviceCredentialLifetimeOverADay": func(f *configFile) {
			f.Issuers[0].DeviceCredentialMaxLifetimeSeconds = &overADay
		},
		"AKeySetWithAnUnknownMember": func(f *configFile) {
			f.Issuers[0].Keys = mustJSON(map[string]any{"keys": []any{key}, "extra": true})
		},
		"ARuleWithoutAName": func(f *configFile) { f.Rules[0].Name = "" },
		"ARuleListedTwice":  func(f *configFile) { f.Rules = append(f.Rules, f.Rules[0]) },
		"ARuleOnClaims": func(f *configFile) {
			f.Rules[0].Subject.Claims = append(f.Rules[0].Subject.Claims, mustJSON(map[string]any{"path": "/x"}))
		},
		"ARuleNamingNoIssuer":    func(f *configFile) { f.Rules[0].Subject.Issuer = "" },
		"ARuleWithoutRoutes":     func(f *configFile) { f.Rules[0].Grant.Routes = nil },
		"ARouteThatIsNotAPrefix": func(f *configFile) { f.Rules[0].Grant.Routes = []string{"fd20::1"} },
		"ARouteWithHostBits":     func(f *configFile) { f.Rules[0].Grant.Routes = []string{"fd20:a1b:2c3d::1/48"} },
		"AnIPv4Route":            func(f *configFile) { f.Rules[0].Grant.Routes = []string{"10.0.0.0/8"} },
		"AnIPv4MappedRoute":      func(f *configFile) { f.Rules[0].Grant.Routes = []string{"::ffff:10.0.0.0/104"} },
	}
	for name := range reservedClaims {
		cases["ARequiredClaimOn_"+name] = func(f *configFile) {
			f.Issuers[0].RequiredClaims = map[string]string{name: "x"}
		}
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			file := testConfigFile(maps.Clone(key))
			before := mustJSON(file.Issuers[0])
			mutate(&file)
			if _, err := LoadConfig(mustJSON(file)); err == nil {
				t.Fatal("LoadConfig accepted an unusable configuration")
			}
			// A case that makes the issuer itself unusable is refused alone too.
			if entry := mustJSON(file.Issuers[0]); !bytes.Equal(entry, before) && CheckIssuer(entry) == nil {
				t.Fatal("CheckIssuer accepted an unusable issuer")
			}
		})
	}
}

func TestLoadConfigRefusesMalformedInput(t *testing.T) {
	valid := mustJSON(testConfigFile(newSigner(t, algEdDSA, testKID).jwk()))
	if _, err := LoadConfig(valid); err != nil {
		t.Fatalf("LoadConfig refused the valid configuration: %v", err)
	}
	cases := map[string][]byte{
		"AnUnknownField": append([]byte(`{"unknown":1,`), valid[1:]...),
		"TrailingData":   append(append([]byte{}, valid...), []byte(` {}`)...),
		"NotJSON":        []byte("network: default"),
		"OverTheSizeCap": append(append([]byte{}, valid...), []byte(strings.Repeat(" ", MaxConfigBytes))...),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig(data); err == nil {
				t.Fatal("LoadConfig accepted malformed input")
			}
		})
	}
}

func TestCheckIssuerAcceptsWhatLoadConfigLoads(t *testing.T) {
	day := int64(24 * 60 * 60)
	for _, alg := range []string{algEdDSA, algES256, algRS256} {
		t.Run(alg, func(t *testing.T) {
			file := testConfigFile(newSigner(t, alg, testKID).jwk())
			file.Issuers[0].DeviceCredentialMaxLifetimeSeconds = &day
			mustLoad(t, file)
			if err := CheckIssuer(mustJSON(file.Issuers[0])); err != nil {
				t.Fatalf("CheckIssuer: %v", err)
			}
		})
	}
}

func TestCheckIssuerRefusesMalformedInput(t *testing.T) {
	valid := mustJSON(testIssuerFile(testIssuer, newSigner(t, algEdDSA, testKID).jwk()))
	if err := CheckIssuer(valid); err != nil {
		t.Fatalf("CheckIssuer refused the valid issuer: %v", err)
	}
	cases := map[string][]byte{
		"AnUnknownField": append([]byte(`{"unknown":1,`), valid[1:]...),
		"TrailingData":   append(append([]byte{}, valid...), []byte(` {}`)...),
		"YAML":           []byte("issuer: x"),
		"Null":           []byte("null"),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if err := CheckIssuer(data); err == nil {
				t.Fatal("CheckIssuer accepted malformed input")
			}
		})
	}
}

// testRendered is a configuration as its writer renders it, without network.
const testRendered = `{"audiences": ["https://gateway.example/projects/project-1"], "revision": 3,
 "renderedAt": "2026-12-01T10:00:00Z", "issuers": [], "rules": []}`

var testNetwork = NetworkRef{Namespace: "tenant", Name: "vpc", UID: "vpc-uid"}

func TestLoadWithNetworkKeepsTheWritersBytes(t *testing.T) {
	want := `{"network":{"namespace":"tenant","name":"vpc","uid":"vpc-uid"},` + testRendered[1:]
	for _, configuration := range []string{testRendered, "\n\t " + testRendered} {
		data, cfg, err := LoadWithNetwork([]byte(configuration), testNetwork)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != want {
			t.Fatalf("configuration\n%s\nwant\n%s", data, want)
		}
		if cfg.Network != testNetwork || cfg.Revision != 3 {
			t.Fatalf("loaded network %+v revision %d", cfg.Network, cfg.Revision)
		}
	}
}

func TestLoadWithNetworkRefuses(t *testing.T) {
	const notAnObject, namesItsNetwork = "not a JSON object", "names its network"
	for _, tc := range []struct{ name, configuration, want string }{
		{"NotAnObject", `["a"]`, notAnObject},
		{"Null", `null`, notAnObject},
		{"YAML", `revision: 1`, notAnObject},
		{"NamesItsNetwork", `{"network": {}, "revision": 1}`, namesItsNetwork},
		// encoding/json matches member names in any letter case, including
		// the Kelvin sign for "k".
		{"NamesItsNetworkInAnotherCase", `{"Network": {"namespace": "a", "name": "b", "uid": "c"}}`, namesItsNetwork},
		{"NamesItsNetworkWithAKelvinSign", `{"networ` + "\u212a" + `": {}}`, namesItsNetwork},
		{"Unloadable", `{"revision": 1}`, "audience"},
		{"Empty", `{}`, "audience"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := LoadWithNetwork([]byte(tc.configuration), testNetwork)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
