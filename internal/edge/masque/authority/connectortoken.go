// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// A connector token is a short-lived bearer token a connector signs with
// the Ed25519 key its key-bound grant record holds, in place of an opaque
// credential:
//
//	dck1.<P>.<S>
//
// P is the base64url encoding, without padding, of a UTF-8 JSON object, and
// S is the same encoding of the Ed25519 signature over the ASCII bytes of
// "dck1.<P>". The object has exactly these members, each once:
//
//	key    lowercase hex of the 32-byte Ed25519 public key
//	vpc    the Galactic-VPC header value of the request
//	aud    the gateway hostname the client dialed, lowercase, no port
//	iat    issue time, Unix seconds
//	exp    expiry, Unix seconds; 0 < exp-iat <= 300
//	nonce  base64url without padding of at least 16 random bytes
//
// The authority accepts a token from iat less 60 s until exp plus 60 s.
// Member order is free: the signature covers P as sent.
const (
	// ConnectorTokenPrefix starts every connector token.
	ConnectorTokenPrefix = "dck1."
	// MaxConnectorTokenLifetime bounds exp less iat.
	MaxConnectorTokenLifetime = 300 * time.Second
	// ConnectorTokenSkew is the clock error allowed on either side of a
	// token's validity.
	ConnectorTokenSkew = 60 * time.Second

	// Payload member names.
	claimKey   = "key"
	claimVPC   = "vpc"
	claimAud   = "aud"
	claimIAT   = "iat"
	claimExp   = "exp"
	claimNonce = "nonce"

	maxConnectorToken = 2048
	minTokenNonce     = 16
	maxTokenNonce     = 64
	maxTokenField     = 512
)

// tokenEncoding is base64url without padding, refusing noncanonical
// trailing bits so that one token has one encoding.
var tokenEncoding = base64.RawURLEncoding.Strict()

// connectorClaims is the payload of a connector token.
type connectorClaims struct {
	Key, VPC, Aud, Nonce string
	IssuedAt, Expires    int64
}

// connectorToken is a parsed, not yet verified, connector token.
type connectorToken struct {
	claims    connectorClaims
	signed    []byte
	signature []byte
}

// isConnectorToken reports whether credential is meant as a connector token
// rather than an opaque credential.
func isConnectorToken(credential string) bool {
	return strings.HasPrefix(credential, ConnectorTokenPrefix)
}

// parseConnectorToken decodes token and checks its form. It verifies
// neither the signature nor the claims' times and scope.
func parseConnectorToken(token string) (*connectorToken, error) {
	if len(token) > maxConnectorToken {
		return nil, errors.New("token too long")
	}
	rest, ok := strings.CutPrefix(token, ConnectorTokenPrefix)
	if !ok {
		return nil, errors.New("not a dck1 token")
	}
	encodedPayload, encodedSignature, ok := strings.Cut(rest, ".")
	if !ok || encodedPayload == "" || encodedSignature == "" {
		return nil, errors.New("token is not dck1.<payload>.<signature>")
	}
	payload, err := tokenEncoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, fmt.Errorf("payload encoding: %w", err)
	}
	signature, err := tokenEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errors.New("signature is not a base64url Ed25519 signature")
	}
	claims, err := decodeClaims(payload)
	if err != nil {
		return nil, err
	}
	return &connectorToken{claims: claims, signature: signature,
		signed: []byte(ConnectorTokenPrefix + encodedPayload)}, nil
}

// decodeClaims decodes a payload that holds every claim exactly once and
// nothing else.
func decodeClaims(payload []byte) (connectorClaims, error) {
	var c connectorClaims
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if t, err := decoder.Token(); err != nil || t != json.Delim('{') {
		return c, errors.New("payload is not a JSON object")
	}
	seen := map[string]bool{}
	for decoder.More() {
		t, err := decoder.Token()
		if err != nil {
			return c, fmt.Errorf("payload: %w", err)
		}
		name, _ := t.(string)
		if seen[name] {
			return c, fmt.Errorf("payload repeats %q", name)
		}
		seen[name] = true
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return c, fmt.Errorf("payload member %q: %w", name, err)
		}
		switch name {
		case claimKey:
			err = tokenString(raw, &c.Key)
		case claimVPC:
			err = tokenString(raw, &c.VPC)
		case claimAud:
			err = tokenString(raw, &c.Aud)
		case claimNonce:
			err = tokenString(raw, &c.Nonce)
		case claimIAT:
			c.IssuedAt, err = tokenTime(raw)
		case claimExp:
			c.Expires, err = tokenTime(raw)
		default:
			return c, fmt.Errorf("payload has unknown member %q", name)
		}
		if err != nil {
			return c, fmt.Errorf("payload member %q: %w", name, err)
		}
	}
	if t, err := decoder.Token(); err != nil || t != json.Delim('}') {
		return c, errors.New("payload is not one JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return c, errors.New("payload has trailing content")
	}
	for _, name := range []string{claimKey, claimVPC, claimAud, claimIAT, claimExp, claimNonce} {
		if !seen[name] {
			return c, fmt.Errorf("payload lacks %q", name)
		}
	}
	return c, c.validate()
}

func tokenString(raw json.RawMessage, out *string) error {
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("not a string")
	}
	if *out == "" || len(*out) > maxTokenField {
		return errors.New("empty or too long")
	}
	return nil
}

// tokenTime accepts only a JSON integer: no fraction or exponent.
func tokenTime(raw json.RawMessage) (int64, error) {
	v, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, errors.New("not a positive integer")
	}
	return v, nil
}

// validate checks the form of each claim and the token lifetime.
func (c connectorClaims) validate() error {
	if !validPublicKey(c.Key) {
		return errors.New("key is not a lowercase hex Ed25519 public key")
	}
	if c.Aud != strings.ToLower(c.Aud) || strings.ContainsAny(c.Aud, ":/[]") {
		return errors.New("aud is not a lowercase hostname without port")
	}
	if n, err := tokenEncoding.DecodeString(c.Nonce); err != nil || len(n) < minTokenNonce || len(n) > maxTokenNonce {
		return fmt.Errorf("nonce is not base64url of %d to %d bytes", minTokenNonce, maxTokenNonce)
	}
	if lifetime := c.Expires - c.IssuedAt; lifetime <= 0 || lifetime > int64(MaxConnectorTokenLifetime/time.Second) {
		return fmt.Errorf("lifetime %ds is not within (0, %v]", lifetime, MaxConnectorTokenLifetime)
	}
	return nil
}

// verify checks t's signature with publicKey, the key of a grant record,
// and its claims against a request for vpc sent to host at now.
func (t *connectorToken) verify(publicKey ed25519.PublicKey, vpc, host string, now time.Time) error {
	if len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(publicKey, t.signed, t.signature) {
		return errors.New("signature does not verify")
	}
	c := t.claims
	skew := int64(ConnectorTokenSkew / time.Second)
	switch unix := now.Unix(); {
	case c.IssuedAt > unix+skew:
		return errors.New("token is not yet valid")
	case unix >= c.Expires+skew:
		return errors.New("token expired")
	}
	if c.VPC != vpc {
		return errors.New("token is for another VPC")
	}
	if host == "" {
		return errors.New("the gateway did not say which host the request was sent to")
	}
	if c.Aud != host {
		return errors.New("token is for another gateway")
	}
	return nil
}

// validPublicKey reports whether key is lowercase hex of an Ed25519 public
// key.
func validPublicKey(key string) bool {
	if len(key) != 2*ed25519.PublicKeySize || key != strings.ToLower(key) {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}

// publicKeyBytes decodes a key validPublicKey accepted.
func publicKeyBytes(key string) ed25519.PublicKey {
	b, err := hex.DecodeString(key)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}
