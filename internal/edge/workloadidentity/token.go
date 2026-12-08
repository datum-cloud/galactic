// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"bytes"
	"encoding/json"
	"strings"
)

// MaxTokenBytes is the longest token Verify reads.
const MaxTokenBytes = 8 << 10

// The claims Verify reads.
const (
	claimIssuer    = "iss"
	claimSubject   = "sub"
	claimAudience  = "aud"
	claimExpiry    = "exp"
	claimIssuedAt  = "iat"
	claimNotBefore = "nbf"
	claimTokenID   = "jti"
	claimConfirm   = "cnf"
	// memberConfirmedKey is the "cnf" member that holds a public key (RFC 7800).
	memberConfirmedKey = "jwk"
)

// IsToken reports whether credential has the shape of a signed JWT: three
// parts joined by exactly two dots, the first a JWS header, the base64url
// encoding of a JSON object with a string "alg". It reads nothing else, so it
// can route a credential among admission paths before any of them checks it.
// Credentials that carry no dots, such as random bearer secrets, are never
// tokens, and neither are other dotted credentials whose first part is no
// JWS header, such as the grant authority's key tokens
// ("dck1.<payload>.<signature>").
func IsToken(credential string) bool {
	if len(credential) > MaxTokenBytes || strings.Count(credential, ".") != 2 {
		return false
	}
	first, _, _ := strings.Cut(credential, ".")
	headerJSON, err := decodeBase64URL(first)
	if err != nil {
		return false
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return false
	}
	_, ok, err := stringMember(header, memberAlgorithm)
	return err == nil && ok
}

// token is a JWS compact serialization, decoded but not yet verified.
type token struct {
	compact string
	alg     string
	kid     string
	hasKID  bool
	claims  map[string]any
}

// parseToken decodes a signed JWT, before go-jose checks its signature. It is
// stricter than go-jose about the encoding, and every failure is errMalformed,
// so nothing about the token's content reaches the caller.
func parseToken(s string) (*token, error) {
	if len(s) > MaxTokenBytes {
		return nil, errMalformed
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errMalformed
	}
	headerJSON, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, errMalformed
	}
	payloadJSON, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, errMalformed
	}
	if _, err := decodeBase64URL(parts[2]); err != nil {
		return nil, errMalformed
	}

	var header map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &header); err != nil || header == nil {
		return nil, errMalformed
	}
	// No extension is understood, so a token that marks one critical is
	// refused (RFC 7515, section 4.1.11).
	if _, ok := header["crit"]; ok {
		return nil, errMalformed
	}
	alg, ok, err := stringMember(header, memberAlgorithm)
	if err != nil || !ok {
		return nil, errMalformed
	}
	kid, hasKID, err := stringMember(header, memberKeyID)
	if err != nil {
		return nil, errMalformed
	}
	typ, hasType, err := stringMember(header, memberType)
	if err != nil {
		return nil, errMalformed
	}
	if hasType && !credentialType(typ) {
		return nil, errWrongType
	}

	dec := json.NewDecoder(bytes.NewReader(payloadJSON))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil || expectEnd(dec) != nil {
		return nil, errMalformed
	}
	return &token{compact: s, alg: alg, kid: kid, hasKID: hasKID, claims: claims}, nil
}

// credentialType reports whether a "typ" header names a token that may be a
// credential: a JWT or an access token. Other types, such as proofs and
// events, are refused, so that another kind of JWT can't stand in for a
// credential (RFC 8725, section 3.11). Platform tokens often carry no "typ",
// so none is required.
func credentialType(typ string) bool {
	switch strings.TrimPrefix(strings.ToLower(typ), "application/") {
	case "jwt", "at+jwt":
		return true
	}
	return false
}
