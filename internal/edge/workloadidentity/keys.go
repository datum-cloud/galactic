// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	jose "github.com/go-jose/go-jose/v4"
)

// The signing algorithms accepted. Each key fixes its own, so a token can
// never choose another.
const (
	algEdDSA = string(jose.EdDSA)
	algES256 = string(jose.ES256)
	algRS256 = string(jose.RS256)
)

// The JSON Web Key members read, and the header members that share their
// names.
const (
	memberKeyType   = "kty"
	memberCurve     = "crv"
	memberKeyID     = "kid"
	memberAlgorithm = "alg"
	memberUse       = "use"
	memberType      = "typ"
	memberModulus   = "n"
	memberExponent  = "e"
)

// The key types and curves accepted.
const (
	keyTypeOKP   = "OKP"
	keyTypeEC    = "EC"
	keyTypeRSA   = "RSA"
	curveEd25519 = "Ed25519"
	curveP256    = "P-256"
)

const (
	minRSABits = 2048
	maxRSABits = 8192
)

// secretMembers are the JSON Web Key members that hold private or symmetric
// key material. A key carrying any of them is refused.
var secretMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// keyMaterialMembers are the public key members, which must be canonical
// unpadded base64url.
var keyMaterialMembers = []string{"x", "y", "n", "e"}

// base64URL decodes base64url without padding, refusing non-zero trailing
// bits so that each value has one encoding.
var base64URL = base64.RawURLEncoding.Strict()

// verifyingKey is one issuer key, checked when the configuration loads.
type verifyingKey struct {
	kid    string
	hasKID bool
	alg    string
	public crypto.PublicKey
	// thumbprint is the key's RFC 7638 thumbprint, base64url: what a session
	// records of the key that signed its token, and rechecks.
	thumbprint string
}

// loadKeySet parses a JSON Web Key Set. One unusable key refuses the set.
func loadKeySet(data json.RawMessage) ([]verifyingKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := decodeStrict(data, &set); err != nil {
		return nil, fmt.Errorf("decode the key set: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("the key set has no keys")
	}
	keys := make([]verifyingKey, 0, len(set.Keys))
	kids := make(map[string]bool, len(set.Keys))
	for i, raw := range set.Keys {
		key, err := parseKey(raw)
		if err != nil {
			return nil, fmt.Errorf("load key %d: %w", i, err)
		}
		if key.hasKID {
			if kids[key.kid] {
				return nil, fmt.Errorf("load key %d: its kid is not unique", i)
			}
			kids[key.kid] = true
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// parseKey parses one public JSON Web Key: OKP Ed25519, EC P-256, or RSA of
// 2048 to 8192 bits. go-jose decodes OKP and EC key material and checks it;
// the checks here narrow what it accepts.
func parseKey(data json.RawMessage) (verifyingKey, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return verifyingKey{}, fmt.Errorf("decode the key: %w", err)
	}
	for _, name := range secretMembers {
		if _, ok := members[name]; ok {
			return verifyingKey{}, fmt.Errorf("the key carries the private or secret member %q", name)
		}
	}
	for _, name := range keyMaterialMembers {
		if encoded, ok, err := stringMember(members, name); err != nil || (ok && !isBase64URL(encoded)) {
			return verifyingKey{}, fmt.Errorf("%q must be unpadded base64url", name)
		}
	}
	kty, ok, err := stringMember(members, memberKeyType)
	if err != nil || !ok {
		return verifyingKey{}, errors.New(`the key has no "kty"`)
	}
	crv, _, err := stringMember(members, memberCurve)
	if err != nil {
		return verifyingKey{}, err
	}
	if !supportedKeyType(kty, crv) {
		return verifyingKey{}, errors.New("supported keys are OKP Ed25519, EC P-256 and RSA")
	}
	if use, ok, err := stringMember(members, memberUse); err != nil || (ok && use != "sig") {
		return verifyingKey{}, errors.New(`the key's "use" must be "sig" when present`)
	}
	var key verifyingKey
	if key.kid, key.hasKID, err = stringMember(members, memberKeyID); err != nil {
		return verifyingKey{}, err
	}
	if key.hasKID && key.kid == "" {
		return verifyingKey{}, errors.New(`the key's "kid" is empty`)
	}

	if kty == keyTypeRSA {
		// go-jose's parser caps RSA moduli at 4096 bits, through a
		// process-wide setting (MaxRSAModulusBits) left as it is, so RSA keys
		// are built here. Verifying their signatures has no such cap.
		key.alg = algRS256
		if key.public, err = rsaPublicKey(members); err != nil {
			return verifyingKey{}, err
		}
	} else if key.alg, key.public, err = curveKey(data); err != nil {
		return verifyingKey{}, err
	}
	if alg, ok, err := stringMember(members, memberAlgorithm); err != nil || (ok && alg != key.alg) {
		return verifyingKey{}, errors.New(`the key's "alg" must match its type when present`)
	}
	thumbprint, err := (&jose.JSONWebKey{Key: key.public}).Thumbprint(crypto.SHA256)
	if err != nil {
		return verifyingKey{}, fmt.Errorf("the key's thumbprint: %w", err)
	}
	key.thumbprint = base64.RawURLEncoding.EncodeToString(thumbprint)
	return key, nil
}

// rsaPublicKey builds an RSA key from its "n" and "e" members, which are
// unpadded base64url when present: an odd modulus of minRSABits to
// maxRSABits bits, and an odd exponent of at least 3 that fits in 31 bits.
// crypto/rsa refuses an even modulus when it verifies, so such a key could
// never verify a token.
func rsaPublicKey(members map[string]json.RawMessage) (*rsa.PublicKey, error) {
	encodedN, hasN, err := stringMember(members, memberModulus)
	if err != nil || !hasN {
		return nil, errors.New(`an RSA key needs "n"`)
	}
	encodedE, hasE, err := stringMember(members, memberExponent)
	if err != nil || !hasE {
		return nil, errors.New(`an RSA key needs "e"`)
	}
	nBytes, err := decodeBase64URL(encodedN)
	if err != nil {
		return nil, errors.New(`"n" must be unpadded base64url`)
	}
	eBytes, err := decodeBase64URL(encodedE)
	if err != nil {
		return nil, errors.New(`"e" must be unpadded base64url`)
	}
	n := new(big.Int).SetBytes(nBytes)
	if bits := n.BitLen(); bits < minRSABits || bits > maxRSABits {
		return nil, fmt.Errorf("an RSA key must have %d to %d bits", minRSABits, maxRSABits)
	}
	if n.Bit(0) == 0 {
		return nil, errors.New("an RSA key's modulus must be odd")
	}
	e := new(big.Int).SetBytes(eBytes)
	if e.BitLen() > 31 || e.Cmp(big.NewInt(3)) < 0 || e.Bit(0) == 0 {
		return nil, errors.New("an RSA key's exponent must be odd, at least 3, and fit in 31 bits")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// curveKey parses an OKP Ed25519 or EC P-256 key with go-jose, which decodes
// its material and checks it, including that a point is on its curve.
func curveKey(data json.RawMessage) (string, crypto.PublicKey, error) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(data); err != nil {
		return "", nil, fmt.Errorf("parse the key: %w", err)
	}
	if !jwk.IsPublic() {
		return "", nil, errors.New("the key is not a public key")
	}
	switch public := jwk.Key.(type) {
	case ed25519.PublicKey:
		return algEdDSA, public, nil
	case *ecdsa.PublicKey:
		if public.Curve != elliptic.P256() {
			return "", nil, errors.New("an EC key must be on P-256")
		}
		return algES256, public, nil
	default:
		return "", nil, errors.New("supported keys are OKP Ed25519, EC P-256 and RSA")
	}
}

// supportedKeyType reports whether a key type and curve are accepted. go-jose
// also parses other curves and symmetric keys, which are not.
func supportedKeyType(kty, crv string) bool {
	switch kty {
	case keyTypeOKP:
		return crv == curveEd25519
	case keyTypeEC:
		return crv == curveP256
	default:
		return kty == keyTypeRSA
	}
}

// verify reports whether this key signed the compact JWS, with the key's own
// algorithm. go-jose refuses any other algorithm the token names.
func (k *verifyingKey) verify(compact string) bool {
	jws, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(k.alg)})
	if err != nil {
		return false
	}
	_, err = jws.Verify(k.public)
	return err == nil
}

// stringMember returns a member that must be a JSON string when present.
func stringMember(members map[string]json.RawMessage, name string) (string, bool, error) {
	raw, ok := members[name]
	if !ok {
		return "", false, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false, fmt.Errorf("%q must be a string", name)
	}
	return value, true, nil
}

// isBase64URL reports whether s uses only the base64url alphabet, with no
// padding or line breaks, and decodes canonically.
func isBase64URL(s string) bool {
	_, err := decodeBase64URL(s)
	return err == nil
}

// decodeBase64URL decodes unpadded base64url, refusing any character outside
// its alphabet, including the line breaks the standard decoder skips.
func decodeBase64URL(s string) ([]byte, error) {
	for i := range len(s) {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return nil, errors.New("a character is outside the base64url alphabet")
		}
	}
	return base64URL.DecodeString(s)
}
