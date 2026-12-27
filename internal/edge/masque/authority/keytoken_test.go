// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The interoperability vector: a client signing these claims with the key
// of seed 0x00, 0x01, ... 0x1f must produce vectorToken byte for byte
// (Ed25519 signatures are deterministic). Its payload is the JSON
//
//	{"key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
//	 "vpc":"tenant/vpc","aud":"gateway.example.com","iat":1798761600,
//	 "exp":1798761900,"nonce":"AAECAwQFBgcICQoLDA0ODw"}
//
// with no whitespace, in that member order.
const (
	vectorPublicKey = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
	vectorPayload   = `{"key":"` + vectorPublicKey + `","vpc":"tenant/vpc","aud":"gateway.example.com",` +
		`"iat":1798761600,"exp":1798761900,"nonce":"AAECAwQFBgcICQoLDA0ODw"}`
	vectorToken = "dck1.eyJrZXkiOiIwM2ExMDdiZmYzY2UxMGJlMWQ3MGRkMThlNzRiYzA5OTY3ZTRkNjMwOWJhNTBkNWYxZGRjODY2NDEy" +
		"NTUzMWI4IiwidnBjIjoidGVuYW50L3ZwYyIsImF1ZCI6ImdhdGV3YXkuZXhhbXBsZS5jb20iLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5" +
		"ODc2MTkwMCwibm9uY2UiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3In0.1TBwQ76HHWymcrDmHg3FeDXkHe369HGsFjrs4gC01zcuyOn4T2tz" +
		"b_ji6-fZ6NO-It4xHjVawODt9E8pk8L3DQ"
	vectorHost = "gateway.example.com"
	vectorVPC  = "tenant/vpc"
)

var vectorIssued = time.Unix(1798761600, 0)

func vectorKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func otherKey() ed25519.PrivateKey { return seededKey(0) }

// seededKey returns the key whose seed is b repeated.
func seededKey(b byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = b
	}
	return ed25519.NewKeyFromSeed(seed)
}

func publicHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// signToken signs payload with key as a key token.
func signToken(key ed25519.PrivateKey, payload string) string {
	signed := KeyTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(payload))
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed)))
}

// claimsJSON returns the payload of claims, with overrides applied: a nil
// override removes the member.
func claimsJSON(t *testing.T, key ed25519.PrivateKey, vpc string, iat time.Time, lifetime time.Duration,
	overrides map[string]any) string {
	t.Helper()
	claims := map[string]any{claimKey: publicHex(key), claimVPC: vpc, claimAud: vectorHost, claimIAT: iat.Unix(),
		claimExp: iat.Add(lifetime).Unix(), claimNonce: "AAECAwQFBgcICQoLDA0ODw"}
	for name, v := range overrides {
		if v == nil {
			delete(claims, name)
		} else {
			claims[name] = v
		}
	}
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// newToken signs a valid token for vectorVPC and vectorHost issued at iat.
func newToken(t *testing.T, key ed25519.PrivateKey, iat time.Time) string {
	t.Helper()
	nonce := make([]byte, minTokenNonce)
	_, _ = rand.Read(nonce)
	return signToken(key, claimsJSON(t, key, vectorVPC, iat, time.Minute,
		map[string]any{claimNonce: base64.RawURLEncoding.EncodeToString(nonce)}))
}

func verifyToken(token string, key ed25519.PublicKey, vpc, host string, now time.Time) error {
	parsed, err := parseKeyToken(token)
	if err != nil {
		return err
	}
	return parsed.verify(key, vpc, host, now)
}

func TestKeyTokenVector(t *testing.T) {
	key := vectorKey()
	if got := publicHex(key); got != vectorPublicKey {
		t.Fatalf("public key %s, want %s", got, vectorPublicKey)
	}
	if got := signToken(key, vectorPayload); got != vectorToken {
		t.Fatalf("signed vector\n%s\nwant\n%s", got, vectorToken)
	}
	parsed, err := parseKeyToken(vectorToken)
	if err != nil {
		t.Fatal(err)
	}
	want := keyClaims{Key: vectorPublicKey, VPC: vectorVPC, Aud: vectorHost, Nonce: "AAECAwQFBgcICQoLDA0ODw",
		IssuedAt: 1798761600, Expires: 1798761900}
	if parsed.claims != want {
		t.Fatalf("claims %+v, want %+v", parsed.claims, want)
	}
	if err := parsed.verify(publicKeyBytes(vectorPublicKey), vectorVPC, vectorHost, vectorIssued); err != nil {
		t.Fatal(err)
	}
}

func TestKeyTokenVerify(t *testing.T) {
	key := vectorKey()
	pub := key.Public().(ed25519.PublicKey)
	now := vectorIssued
	valid := newToken(t, key, now)
	if err := verifyToken(valid, pub, vectorVPC, vectorHost, now); err != nil {
		t.Fatal(err)
	}
	_, signature, _ := strings.Cut(strings.TrimPrefix(valid, KeyTokenPrefix), ".")
	altered := claimsJSON(t, key, "tenant/other", now, time.Minute, nil)
	for name, tc := range map[string]struct {
		token     string
		key       ed25519.PublicKey
		vpc, host string
		now       time.Time
	}{
		"wrong key": {valid, otherKey().Public().(ed25519.PublicKey), vectorVPC, vectorHost, now},
		"altered payload": {KeyTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(altered)) + "." +
			signature, pub, "tenant/other", vectorHost, now},
		"wrong vpc":       {valid, pub, "tenant/other", vectorHost, now},
		"wrong aud":       {valid, pub, vectorVPC, otherHost, now},
		"no request host": {valid, pub, vectorVPC, "", now},
		"expired":         {valid, pub, vectorVPC, vectorHost, now.Add(time.Minute + KeyTokenSkew)},
		"not yet valid":   {valid, pub, vectorVPC, vectorHost, now.Add(-KeyTokenSkew - time.Second)},
		"truncated key":   {valid, pub[:16], vectorVPC, vectorHost, now},
	} {
		if err := verifyToken(tc.token, tc.key, tc.vpc, tc.host, tc.now); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// The skew allowance holds on both sides.
	for name, at := range map[string]time.Time{
		"issued in the future within skew": now.Add(-KeyTokenSkew),
		"expired within skew":              now.Add(time.Minute + KeyTokenSkew - time.Second),
	} {
		if err := verifyToken(valid, pub, vectorVPC, vectorHost, at); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeyTokenForm(t *testing.T) {
	key := vectorKey()
	now := vectorIssued
	sign := func(overrides map[string]any, lifetime time.Duration) string {
		return signToken(key, claimsJSON(t, key, vectorVPC, now, lifetime, overrides))
	}
	if _, err := parseKeyToken(sign(nil, MaxKeyTokenLifetime)); err != nil {
		t.Fatalf("a %v token: %v", MaxKeyTokenLifetime, err)
	}
	valid := sign(nil, time.Minute)
	payload, signature, _ := strings.Cut(strings.TrimPrefix(valid, KeyTokenPrefix), ".")
	member := func(payload string) string { return signToken(key, payload) }
	base := claimsJSON(t, key, vectorVPC, now, time.Minute, nil)
	edited := func(old, replacement string) string { return member(strings.Replace(base, old, replacement, 1)) }
	vectorPart, vectorSignature, _ := strings.Cut(strings.TrimPrefix(vectorToken, KeyTokenPrefix), ".")
	for name, token := range map[string]string{
		"lifetime over 300s": sign(nil, MaxKeyTokenLifetime+time.Second),
		"exp before iat":     sign(nil, -time.Minute),
		"exp equals iat":     sign(nil, 0),
		"unknown member":     sign(map[string]any{"sub": "x"}, time.Minute),
		"missing key":        sign(map[string]any{claimKey: nil}, time.Minute),
		"missing nonce":      sign(map[string]any{claimNonce: nil}, time.Minute),
		"missing exp":        sign(map[string]any{claimExp: nil}, time.Minute),
		"uppercase key hex":  sign(map[string]any{claimKey: strings.ToUpper(publicHex(key))}, time.Minute),
		"short key":          sign(map[string]any{claimKey: publicHex(key)[:62]}, time.Minute),
		"aud with port":      sign(map[string]any{claimAud: vectorHost + ":443"}, time.Minute),
		"uppercase aud":      sign(map[string]any{claimAud: "Gateway.example.com"}, time.Minute),
		"empty vpc":          sign(map[string]any{claimVPC: ""}, time.Minute),
		"short nonce":        sign(map[string]any{claimNonce: "AAECAwQFBgcICQoLDA0O"}, time.Minute),
		"padded nonce":       sign(map[string]any{claimNonce: "AAECAwQFBgcICQoLDA0ODw=="}, time.Minute),
		"string iat":         sign(map[string]any{claimIAT: "1798761600"}, time.Minute),
		"numeric vpc":        sign(map[string]any{claimVPC: 7}, time.Minute),
		"fractional iat":     edited(`"iat":1798761600`, `"iat":1798761600.0`),
		"exponent exp":       edited(`"exp":1798761660`, `"exp":1.79876166e9`),
		"case-folded member": edited(`"key"`, `"KEY"`),
		"repeated member":    edited(`{`, `{"vpc":"tenant/vpc",`),
		"trailing content":   member(base + "{}"),
		"array payload":      member(`["key"]`),
		"not json":           member("dck1"),
		"no prefix":          strings.TrimPrefix(valid, KeyTokenPrefix),
		"other version":      "dck2." + strings.TrimPrefix(valid, KeyTokenPrefix),
		"no signature":       KeyTokenPrefix + payload,
		"empty signature":    KeyTokenPrefix + payload + ".",
		"third part":         valid + ".x",
		"padded payload": KeyTokenPrefix + base64.URLEncoding.EncodeToString(mustDecode(t, payload)) + "." +
			signature,
		"standard alphabet sig": KeyTokenPrefix + vectorPart + "." +
			base64.RawStdEncoding.EncodeToString(mustDecode(t, vectorSignature)),
		"short signature":      KeyTokenPrefix + payload + "." + signature[:40],
		"bad payload encoding": KeyTokenPrefix + "!!!!" + "." + signature,
		"too long":             KeyTokenPrefix + strings.Repeat("A", maxKeyToken) + "." + signature,
	} {
		if _, err := parseKeyToken(token); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
