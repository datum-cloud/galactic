// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestVerifyAcceptsEachAlgorithm(t *testing.T) {
	for _, alg := range []string{algEdDSA, algES256, algRS256} {
		t.Run(alg, func(t *testing.T) {
			signer := newSigner(t, alg, testKID)
			cfg := mustLoad(t, testConfigFile(signer.jwk()))
			got, err := Verify(cfg, Request{Host: testHost, Credential: signer.token(testClaims("one")), Now: at(testNow)})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			want := Decision{
				Issuer:     testIssuer,
				Subject:    testSubject,
				TokenID:    "one",
				SigningKey: thumbprintOf(t, signer.jwk()),
				Routes:     []netip.Prefix{netip.MustParsePrefix(testRoute)},
				Rules:      []string{testRule},
				Deadline:   at(testNow + 290).UTC(),
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Verify = %+v, want %+v", got, want)
			}
		})
	}
}

func TestVerifyRefusesTokensThatFailAnyCheck(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	other := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	claims := testClaims("id")
	headerWith := func(name string, value any) map[string]any { return with(signer.header(), name, value) }
	cases := []struct {
		name  string
		token string
		want  error
	}{
		{"AnotherKeysSignature", other.token(claims), errBadSignature},
		{"AnUnknownKID", signer.sign(headerWith(memberKeyID, "k2"), claims), errUnknownKey},
		{"AnotherAlgorithm", signer.sign(headerWith(memberAlgorithm, algES256), claims), errBadSignature},
		{"AlgNone", signer.sign(headerWith(memberAlgorithm, "none"), claims), errBadSignature},
		{"NoAlg", signer.sign(headerWith(memberAlgorithm, removed{}), claims), errMalformed},
		{"ACritHeader", signer.sign(headerWith("crit", []string{"b64"}), claims), errMalformed},
		{"AProofsType", signer.sign(headerWith(memberType, "dpop+jwt"), claims), errWrongType},
		{"AnEventsType", signer.sign(headerWith(memberType, "secevent+jwt"), claims), errWrongType},
		{"ANumericType", signer.sign(headerWith(memberType, 7), claims), errMalformed},
		{"AnUnknownIssuer", signer.token(with(claims, claimIssuer, "https://other.example")), errUnknownIssuer},
		{"NoIssuer", signer.token(with(claims, claimIssuer, removed{})), errUnknownIssuer},
		{"AnotherAudience", signer.token(with(claims, claimAudience, "https://other.example")), errWrongAudience},
		{"AnAudienceListWithoutOurs", signer.token(with(claims, claimAudience, []string{"a", "b"})), errWrongAudience},
		{"AnAudienceListWithANonString", signer.token(with(claims, claimAudience, []any{7, testAudience})), errWrongAudience},
		{"NoAudience", signer.token(with(claims, claimAudience, removed{})), errWrongAudience},
		{"Expired", signer.token(with(with(claims, claimIssuedAt, testNow-100), claimExpiry, testNow-31)), errExpired},
		{"IssuedInTheFuture", signer.token(with(claims, claimIssuedAt, testNow+31)), errNotYetValid},
		{"NotYetValid", signer.token(with(claims, claimNotBefore, testNow+31)), errNotYetValid},
		{"TooLongALifetime", signer.token(with(claims, claimExpiry, testNow+700)), errLifetimeTooLong},
		{"ExpBeforeIAT", signer.token(with(claims, claimExpiry, testNow-20)), errMalformed},
		{"NoExp", signer.token(with(claims, claimExpiry, removed{})), errMissingClaim},
		{"NoIAT", signer.token(with(claims, claimIssuedAt, removed{})), errMissingClaim},
		{"AFractionalExp", signer.token(with(claims, claimExpiry, json.Number("1800000290.0"))), errMalformed},
		{"AnExponentExp", signer.token(with(claims, claimExpiry, json.Number("1.80000029e9"))), errMalformed},
		{"AnExpString", signer.token(with(claims, claimExpiry, "1800000290")), errMalformed},
		{"ANegativeIAT", signer.token(with(claims, claimIssuedAt, -1)), errMalformed},
		{"AnotherRequiredValue", signer.token(with(claims, testClaim, "project-2")), errClaimMismatch},
		{"ANullRequiredValue", signer.token(with(claims, testClaim, nil)), errClaimMismatch},
		{"NoRequiredClaim", signer.token(with(claims, testClaim, removed{})), errMissingClaim},
		{"NoTokenID", signer.token(with(claims, claimTokenID, removed{})), errMissingClaim},
		{"AnEmptyTokenID", signer.token(with(claims, claimTokenID, "")), errMalformed},
		{"ANumericTokenID", signer.token(with(claims, claimTokenID, 7)), errMalformed},
		{"TooLongATokenID", signer.token(with(claims, claimTokenID, strings.Repeat("i", 257))), errMalformed},
		{"ANumericSubject", signer.token(with(claims, claimSubject, 7)), errMalformed},
		{"AKeyToProve", signer.token(with(claims, claimConfirm, map[string]any{memberConfirmedKey: signer.jwk()})),
			errProofRequired},
		{"APayloadThatIsAList", signer.signBytes(mustJSON(signer.header()), []byte(`[1]`)), errMalformed},
		{"APayloadWithTrailingData", signer.signBytes(mustJSON(signer.header()), []byte(`{} {}`)), errMalformed},
		{"TwoParts", "e30.e30", errMalformed},
		{"FourParts", "e30.e30.e30.e30", errMalformed},
		{"PaddedSegments", "e30=.e30=.", errMalformed},
		{"ALineBreak", "e30\n.e30.", errMalformed},
		{"OverTheSizeLimit", signer.token(with(claims, "pad", strings.Repeat("p", MaxTokenBytes))), errMalformed},
		{"Empty", "", errMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(cfg, Request{Host: testHost, Credential: tc.token, Now: at(testNow)})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyAcceptsEachVariation(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	claims := testClaims("id")
	for name, token := range map[string]string{
		"ExpiredWithinTheLeeway": signer.token(with(with(claims, claimIssuedAt, testNow-100), claimExpiry, testNow-30)),
		"IssuedWithinTheLeeway":  signer.token(with(claims, claimIssuedAt, testNow+30)),
		"ValidWithinTheLeeway":   signer.token(with(claims, claimNotBefore, testNow+30)),
		"AnAudienceListWithOurs": signer.token(with(claims, claimAudience, []string{"a", testAudience})),
		"NoSubject":              signer.token(with(claims, claimSubject, removed{})),
		"AnAccessTokensType":     signer.sign(with(signer.header(), memberType, "at+jwt"), claims),
		"AMediaType":             signer.sign(with(signer.header(), memberType, "application/jwt"), claims),
		"NoType":                 signer.sign(with(signer.header(), memberType, removed{}), claims),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(cfg, Request{Host: testHost, Credential: token, Now: at(testNow)}); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestVerifySelectsTheKeyByKID(t *testing.T) {
	first := newSigner(t, algEdDSA, "k1")
	second := newSigner(t, algES256, "k2")
	cfg := mustLoad(t, testConfigFile(first.jwk(), second.jwk()))
	req := Request{Host: testHost, Credential: second.token(testClaims("a")), Now: at(testNow)}
	if _, err := Verify(cfg, req); err != nil {
		t.Fatalf("Verify with the second key: %v", err)
	}
	withoutKID := first.sign(with(first.header(), memberKeyID, removed{}), testClaims("b"))
	req = Request{Host: testHost, Credential: withoutKID, Now: at(testNow)}
	if _, err := Verify(cfg, req); !errors.Is(err, errUnknownKey) {
		t.Fatalf("Verify without a kid among two keys: %v, want %v", err, errUnknownKey)
	}

	single := mustLoad(t, testConfigFile(first.jwk()))
	if _, err := Verify(single, Request{Host: testHost, Credential: withoutKID, Now: at(testNow)}); err != nil {
		t.Fatalf("Verify without a kid and a single key: %v", err)
	}
}

func TestVerifyGrantsTheUnionOfMatchingRules(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	file := testConfigFile(signer.jwk())
	file.Issuers = append(file.Issuers, testIssuerFile("https://other.example", newSigner(t, algEdDSA, "o1").jwk()))
	file.Rules = []ruleFile{
		testRuleFile("WorkloadIdentityIssuer/b", testIssuer, "fd20:a1b:2c3d:10::/64", testRoute),
		testRuleFile("WorkloadIdentityIssuer/other", "https://other.example", "fd99::/64"),
		testRuleFile("WorkloadIdentityIssuer/a", testIssuer, testRoute),
	}
	got, err := Verify(mustLoad(t, file), Request{
		Host: testHost, Credential: signer.token(testClaims("id")), Now: at(testNow),
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	wantRoutes := []netip.Prefix{netip.MustParsePrefix(testRoute), netip.MustParsePrefix("fd20:a1b:2c3d:10::/64")}
	wantRules := []string{"WorkloadIdentityIssuer/b", "WorkloadIdentityIssuer/a"}
	if !reflect.DeepEqual(got.Routes, wantRoutes) || !reflect.DeepEqual(got.Rules, wantRules) {
		t.Fatalf("Verify routes %v and rules %v, want %v and %v", got.Routes, got.Rules, wantRoutes, wantRules)
	}
}

func TestVerifyRefusesWithoutAUsableConfiguration(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	token := signer.token(testClaims("id"))
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	noRules := testConfigFile(signer.jwk())
	noRules.Rules = nil
	// A render that dropped an issuer before its rule still loads, and the
	// remaining rule matches nothing.
	unlisted := testConfigFile(signer.jwk())
	unlisted.Rules[0].Subject.Issuer = "https://dropped.example"
	cases := []struct {
		name string
		cfg  *Config
		now  time.Time
		want error
	}{
		{"NoConfiguration", nil, at(testNow), errNoConfiguration},
		{"AConfigurationLoadConfigDidNotBuild", &Config{Audiences: []string{testAudience}}, at(testNow), errNoConfiguration},
		{"AStaleConfiguration", cfg, cfg.RenderedAt.Add(MaxConfigAge + time.Second), errStaleConfiguration},
		{"AConfigurationFromTheFuture", cfg, cfg.RenderedAt.Add(-Leeway - time.Second), errStaleConfiguration},
		{"NoRuleForTheIssuer", mustLoad(t, noRules), at(testNow), errNoMatchingRule},
		{"ARuleOnlyForAnUnlistedIssuer", mustLoad(t, unlisted), at(testNow), errNoMatchingRule},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Verify(tc.cfg, Request{Host: testHost, Credential: token, Now: tc.now}); !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
		})
	}
	last := cfg.RenderedAt.Add(MaxConfigAge)
	late := signer.token(with(with(testClaims("late"), claimIssuedAt, last.Unix()-10), claimExpiry, last.Unix()+290))
	if _, err := Verify(cfg, Request{Host: testHost, Credential: late, Now: last}); err != nil {
		t.Fatalf("Verify at the configuration's last usable moment: %v", err)
	}
}

func TestRefusalsCarryFixedReasonsOnly(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	secret := "secret-token-id"
	tokens := []string{
		signer.token(with(testClaims(secret), claimAudience, secret)),
		signer.token(with(testClaims(secret), testClaim, secret)),
		signer.token(with(testClaims(secret), claimIssuer, secret)),
		signer.token(with(testClaims(secret), claimExpiry, testNow-60)),
		newSigner(t, algEdDSA, testKID).token(testClaims(secret)),
		secret,
	}
	for _, token := range tokens {
		_, err := Verify(cfg, Request{Host: testHost, Credential: token, Now: at(testNow)})
		var refusal RefusalError
		if !errors.As(err, &refusal) {
			t.Fatalf("Verify error = %v, want a RefusalError", err)
		}
		if refusal.Status != http.StatusUnauthorized {
			t.Errorf("status = %d, want %d", refusal.Status, http.StatusUnauthorized)
		}
		if msg := err.Error(); strings.Contains(msg, secret) || strings.Contains(msg, testSubject) {
			t.Errorf("refusal %q carries token content", msg)
		}
	}
}

func TestIssuerRoutes(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	routes, listed := cfg.IssuerRoutes(testIssuer)
	if !listed || !reflect.DeepEqual(routes, []netip.Prefix{netip.MustParsePrefix(testRoute)}) {
		t.Fatalf("IssuerRoutes(listed issuer) = %v, %v", routes, listed)
	}
	if _, listed := cfg.IssuerRoutes("https://other.example"); listed {
		t.Fatal("IssuerRoutes reported an unlisted issuer as listed")
	}
	if _, listed := (&Config{}).IssuerRoutes(testIssuer); listed {
		t.Fatal("IssuerRoutes reported an issuer in a configuration LoadConfig did not build")
	}
}

func TestIsToken(t *testing.T) {
	cases := map[string]bool{
		"eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJ4In0.c2ln": true,
		// Only the header is read: an empty payload or signature is Verify's
		// to refuse.
		"eyJhbGciOiJFZERTQSJ9..":                      true,
		"q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq83": false,
		"one.dot":          false,
		"four.parts.in.it": false,
		"":                 false,
		strings.Repeat("a", MaxTokenBytes) + "..": false,
		// Three parts, but the first is no JWS header.
		"header.payload.":                   false,
		"dck1.eyJrZXkiOiJhYiJ9.c2ln":        false, // the grant authority's key token
		"e30.eyJpc3MiOiJ4In0.c2ln":          false, // {}: no "alg"
		"eyJhbGciOjF9.eyJpc3MiOiJ4In0.c2ln": false, // {"alg":1}
		"eyJhbGciOiJFZERTQSJ9=.e30.c2ln":    false, // padded
	}
	for credential, want := range cases {
		if got := IsToken(credential); got != want {
			t.Errorf("IsToken(%.20q) = %v, want %v", credential, got, want)
		}
	}
}

// TestVerifyChecksTheAudienceOnTheRequestsHost checks a network served on two
// endpoints: a token counts only on the host its audience names, and a host
// the configuration doesn't list, or no host at all, admits nothing.
func TestVerifyChecksTheAudienceOnTheRequestsHost(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	second := "https://second.example/projects/project-1"
	file := testConfigFile(signer.jwk())
	file.Audiences = []string{second}
	cfg := mustLoad(t, file)
	if !slices.Equal(cfg.Audiences, []string{testAudience, second}) {
		t.Fatalf("audiences %q", cfg.Audiences)
	}
	first := signer.token(testClaims("first"))
	both := signer.token(with(testClaims("both"), claimAudience, []string{testAudience, second}))
	cases := []struct {
		name, token, host string
		want              error
	}{
		{"OnItsOwnHost", first, "gateway.example", nil},
		{"OnItsOwnHostInAnotherCase", first, "Gateway.Example", nil},
		{"WithNoHost", first, "", errWrongAudience},
		{"OnTheOtherEndpoint", first, "second.example", errWrongAudience},
		{"OnAHostTheConfigurationDoesNotList", first, "unlisted.example", errWrongAudience},
		{"NamingBothOnTheOtherEndpoint", both, "second.example", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(cfg, Request{Credential: tc.token, Host: tc.host, Now: at(testNow)})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestVerifyAcceptsAnyAudienceOnlyWhenAsked checks that a request with no host
// is refused unless the caller explicitly accepts any audience, as conformance
// runners do for cases that name no host.
func TestVerifyAcceptsAnyAudienceOnlyWhenAsked(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	token := signer.token(testClaims("no-host"))
	if _, err := Verify(cfg, Request{Credential: token, Now: at(testNow)}); !errors.Is(err, errWrongAudience) {
		t.Fatalf("Verify with no host: %v, want %v", err, errWrongAudience)
	}
	if _, err := Verify(cfg, Request{Credential: token, AnyAudience: true, Now: at(testNow)}); err != nil {
		t.Fatalf("Verify with no host and AnyAudience: %v", err)
	}
}

// TestVerifyReadsADuplicatedMember pins how a member that appears twice is
// read, as RFC 7515 and RFC 7519 allow either way: in the header it refuses
// the token, since the JWS library refuses such a header; in the claims the
// last one counts.
func TestVerifyReadsADuplicatedMember(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	claims := mustJSON(testClaims("dup"))
	header := []byte(`{"alg":"EdDSA","kid":"another","kid":"` + testKID + `","typ":"JWT"}`)
	_, err := Verify(cfg, Request{Host: testHost, Credential: signer.signBytes(header, claims), Now: at(testNow)})
	if !errors.Is(err, errBadSignature) {
		t.Fatalf("Verify with a duplicated header member: %v, want %v", err, errBadSignature)
	}
	payload := append([]byte(`{"sub":"another",`), claims[1:]...)
	token := signer.signBytes(mustJSON(signer.header()), payload)
	got, err := Verify(cfg, Request{Host: testHost, Credential: token, Now: at(testNow)})
	if err != nil {
		t.Fatalf("Verify with a duplicated claim: %v", err)
	}
	if got.Subject != testSubject {
		t.Fatalf("subject = %q, want the last one, %q", got.Subject, testSubject)
	}
}

// TestVerifyUsesOnlyTheConfiguredKeys checks that a key, or a link to one,
// carried in a token's own header is never used: the token is checked with
// the configured key its kid names, and fails.
func TestVerifyUsesOnlyTheConfiguredKeys(t *testing.T) {
	signer := newSigner(t, algEdDSA, testKID)
	cfg := mustLoad(t, testConfigFile(signer.jwk()))
	forger := newSigner(t, algEdDSA, testKID)
	header := forger.header()
	header["jwk"] = forger.jwk()
	header["jku"] = "https://forger.example/keys"
	token := forger.sign(header, testClaims("forged"))
	_, err := Verify(cfg, Request{Host: testHost, Credential: token, Now: at(testNow)})
	if !errors.Is(err, errBadSignature) {
		t.Fatalf("Verify of a token carrying its own key: %v, want %v", err, errBadSignature)
	}
}

// Verify names the key that signed a token by its RFC 7638 thumbprint, and
// IssuerKeyListed finds that key in a configuration by its material, whatever
// its kid there, so the holder of a session can recheck it after the issuer's
// key set changes.
func TestVerifyNamesTheSigningKeyForRechecks(t *testing.T) {
	first := newSigner(t, algEdDSA, "k1")
	second := newSigner(t, algES256, "k2")
	cfg := mustLoad(t, testConfigFile(first.jwk(), second.jwk()))
	d, err := Verify(cfg, Request{Host: testHost, Credential: second.token(testClaims("a")), Now: at(testNow)})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if d.SigningKey == "" || !cfg.IssuerKeyListed(testIssuer, d.SigningKey) {
		t.Fatalf("SigningKey %q is not listed in the configuration that admitted it", d.SigningKey)
	}
	renamed := second.jwk()
	renamed[memberKeyID] = "k3"
	if !mustLoad(t, testConfigFile(first.jwk(), renamed)).IssuerKeyListed(testIssuer, d.SigningKey) {
		t.Fatal("the signing key under another kid is not listed")
	}
	if mustLoad(t, testConfigFile(first.jwk())).IssuerKeyListed(testIssuer, d.SigningKey) {
		t.Fatal("a key set without the signing key lists it")
	}
	if cfg.IssuerKeyListed("https://other.example", d.SigningKey) || cfg.IssuerKeyListed(testIssuer, "") ||
		(*Config)(nil).IssuerKeyListed(testIssuer, d.SigningKey) {
		t.Fatal("IssuerKeyListed lists a key for another issuer, an empty thumbprint, or no configuration")
	}

	// RFC 7638, section 3.1: the example RSA key's thumbprint, built here
	// without go-jose's parser.
	rfc := map[string]any{"kty": "RSA", "kid": "rfc7638", "e": "AQAB", "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFb" +
		"WhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5" +
		"w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4" +
		"vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}
	if !mustLoad(t, testConfigFile(rfc)).IssuerKeyListed(testIssuer, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs") {
		t.Fatal("the RFC 7638 example key's thumbprint is not the one the RFC gives")
	}
}

// IssuerClaimsDigest is the same for the same required claims, and differs
// for any other set of them, including two whose names and values would
// read the same run together. IssuerRules names the rules that select the
// issuer, in configuration order, and no other issuer's.
func TestIssuerClaimsDigestAndRulesForRechecks(t *testing.T) {
	const claimTenant, claimEnv, envProd = "tenant", "env", "prod"
	signer := newSigner(t, algEdDSA, "k1")
	withClaims := func(claims map[string]string) *Config {
		file := testConfigFile(signer.jwk())
		file.Issuers[0].RequiredClaims = claims
		return mustLoad(t, file)
	}
	digest := func(cfg *Config) string {
		d, ok := cfg.IssuerClaimsDigest(testIssuer)
		if !ok || d == "" {
			t.Fatalf("IssuerClaimsDigest = %q, %v for a listed issuer", d, ok)
		}
		return d
	}
	base := digest(withClaims(map[string]string{claimTenant: "a", claimEnv: envProd}))
	if again := digest(withClaims(map[string]string{claimEnv: envProd, claimTenant: "a"})); again != base {
		t.Fatal("the same required claims have two digests")
	}
	for _, other := range []map[string]string{
		nil,
		{claimTenant: "a"},
		{claimTenant: "b", claimEnv: envProd},
		{claimTenant: "a", claimEnv: envProd, "region": "us"},
	} {
		if digest(withClaims(other)) == base {
			t.Fatalf("required claims %v share a digest with another set", other)
		}
	}
	if digest(withClaims(map[string]string{"ab": "c"})) == digest(withClaims(map[string]string{"a": "bc"})) {
		t.Fatal("two claims that read the same run together share a digest")
	}
	if d, ok := withClaims(nil).IssuerClaimsDigest("https://other.example"); ok || d != "" {
		t.Fatalf("IssuerClaimsDigest for an unlisted issuer = %q, %v", d, ok)
	}
	if _, ok := (*Config)(nil).IssuerClaimsDigest(testIssuer); ok {
		t.Fatal("IssuerClaimsDigest lists an issuer without a configuration")
	}

	file := testConfigFile(signer.jwk())
	file.Issuers = append(file.Issuers, testIssuerFile("https://other.example", newSigner(t, algES256, "k2").jwk()))
	file.Rules = []ruleFile{
		testRuleFile("second", testIssuer, testRoute),
		testRuleFile("other", "https://other.example", testRoute),
		testRuleFile("first", testIssuer, testRoute),
	}
	cfg := mustLoad(t, file)
	if names, ok := cfg.IssuerRules(testIssuer); !ok || !reflect.DeepEqual(names, []string{"second", "first"}) {
		t.Fatalf("IssuerRules = %v, %v; want [second first], true", names, ok)
	}
	if names, ok := cfg.IssuerRules("https://unlisted.example"); ok || names != nil {
		t.Fatalf("IssuerRules for an unlisted issuer = %v, %v", names, ok)
	}
	if _, ok := (*Config)(nil).IssuerRules(testIssuer); ok {
		t.Fatal("IssuerRules lists an issuer without a configuration")
	}
}

// thumbprintOf is the RFC 7638 thumbprint, base64url, of a key set member, as
// go-jose computes it from the member's JSON.
func thumbprintOf(t *testing.T, key map[string]any) string {
	t.Helper()
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(mustJSON(key)); err != nil {
		t.Fatal(err)
	}
	sum, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sum)
}
