// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package concealed

import (
	"encoding/base64"
	"strconv"
	"strings"
)

// Scheme is the authentication scheme's name (RFC 9729, section 2).
const Scheme = "Concealed"

// verificationLength is the v parameter's length: the exporter output's last
// 16 bytes.
const verificationLength = ExporterLength - 32

// base64URLAlphabet is every character a byte-sequence parameter may hold.
const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// Credential is a Concealed credential's parameters (RFC 9729, section 4).
type Credential struct {
	KeyID, PublicKey, Proof, Verification []byte
	SignatureScheme                       uint16
	// Realm is the realm parameter, empty when absent.
	Realm string
}

// Binding returns what c's exporter output is bound to, for a request to
// the origin scheme://host:port.
func (c Credential) Binding(scheme, host string, port uint16) Binding {
	return Binding{SignatureScheme: c.SignatureScheme, KeyID: c.KeyID, PublicKey: c.PublicKey, Scheme: scheme,
		Host: host, Port: port, Realm: c.Realm}
}

// Header returns c as an Authorization or Proxy-Authorization value. Its
// realm, if any, must hold no quote, backslash or comma, which Parse refuses.
func (c Credential) Header() string {
	enc := base64.RawURLEncoding.EncodeToString
	h := Scheme + " k=" + enc(c.KeyID) + ", a=" + enc(c.PublicKey) + ", p=" + enc(c.Proof) +
		", s=" + strconv.Itoa(int(c.SignatureScheme)) + ", v=" + enc(c.Verification)
	if c.Realm != "" {
		h += `, realm="` + c.Realm + `"`
	}
	return h
}

// Parse reads a Concealed credential from an Authorization or
// Proxy-Authorization value. It reports false unless every required
// parameter is present once and well formed (RFC 9729, section 6.1: the
// field is then ignored). Byte sequences are base64url without quotes or
// padding, so a quoted value is malformed (section 4). A realm holding a
// quote, backslash or comma is not supported.
func Parse(value string) (Credential, bool) {
	scheme, params, _ := strings.Cut(strings.TrimSpace(value), " ")
	if !strings.EqualFold(scheme, Scheme) {
		return Credential{}, false
	}
	seen := map[string]string{}
	for param := range strings.SplitSeq(params, ",") {
		if strings.TrimSpace(param) == "" {
			continue // an empty list element (RFC 9110, section 5.6.1.2)
		}
		name, val, ok := strings.Cut(param, "=")
		name, val = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(val)
		if _, dup := seen[name]; !ok || name == "" || dup {
			return Credential{}, false
		}
		seen[name] = val
	}
	var c Credential
	for name, dst := range map[string]*[]byte{"k": &c.KeyID, "a": &c.PublicKey, "p": &c.Proof, "v": &c.Verification} {
		b, ok := byteSequence(seen[name])
		if !ok {
			return Credential{}, false
		}
		*dst = b
	}
	s, ok := integer(seen["s"])
	if !ok || len(c.Verification) != verificationLength {
		return Credential{}, false
	}
	c.SignatureScheme = s
	if realm, ok := seen["realm"]; ok {
		if len(realm) < 2 || realm[0] != '"' || realm[len(realm)-1] != '"' {
			return Credential{}, false
		}
		c.Realm = realm[1 : len(realm)-1]
		if strings.ContainsAny(c.Realm, `"\,`) {
			return Credential{}, false
		}
	}
	return c, true
}

// byteSequence decodes a non-empty base64url value without padding: only
// letters, digits, "-" and "_" (RFC 9729, section 4).
func byteSequence(value string) ([]byte, bool) {
	if value == "" || strings.TrimLeft(value, base64URLAlphabet) != "" {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return b, err == nil
}

// integer decodes a signature scheme: digits, with no leading zero, from 0 to
// 65535 (RFC 9729, sections 4 and 4.4).
func integer(value string) (uint16, bool) {
	if value == "" || (len(value) > 1 && value[0] == '0') || strings.TrimLeft(value, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(value, 10, 16)
	return uint16(n), err == nil
}
