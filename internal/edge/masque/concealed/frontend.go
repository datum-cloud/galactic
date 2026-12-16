// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package concealed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const (
	// ECDSAP256SHA256 is the TLS signature scheme ecdsa_secp256r1_sha256,
	// s=1027, which a TPM's P-256 key can sign with. It is the only scheme
	// this profile accepts.
	ECDSAP256SHA256 uint16 = 0x0403
	// requestScheme is every CONNECT-IP request's scheme.
	requestScheme = "https"
	defaultPort   = 443
	// ProxyAuthorization is the request field a Concealed proof travels in.
	ProxyAuthorization = "Proxy-Authorization"
)

// signedPrefix comes before the signature input in what a proof signs (RFC
// 9729, section 3.3).
var signedPrefix = strings.Repeat(" ", 64) + "HTTP Concealed Authentication\x00"

// Presented is a Concealed credential a request carried, and the exporter
// output of its connection, bound to the credential and the request's
// origin.
type Presented struct {
	Credential
	Exporter []byte
}

type presentedKey struct{}

// Frontend is RFC 9729's frontend (section 6.1), for
// connectip.Config.RequestContext. When exactly one of the request's
// Proxy-Authorization fields is a well-formed Concealed credential, on a
// TLS 1.3 connection, it adds the credential and its exporter output to the
// request's context, bound to the request's :authority with its host in
// lowercase. Otherwise it returns the request's context.
func Frontend(r *http.Request) context.Context {
	ctx := r.Context()
	c, ok := oneCredential(r.Header.Values(ProxyAuthorization))
	if !ok {
		return ctx
	}
	host, port, ok := origin(r.Host)
	if !ok {
		return ctx
	}
	out, err := Export(r.TLS, c.Binding(requestScheme, host, port))
	if err != nil {
		return ctx
	}
	return WithPresented(ctx, &Presented{Credential: c, Exporter: out})
}

// oneCredential returns the one Concealed credential among values, a
// request's Proxy-Authorization fields. None, or more than one, is no
// credential: which one would count is ambiguous.
func oneCredential(values []string) (Credential, bool) {
	var found Credential
	n := 0
	for _, value := range values {
		if c, ok := Parse(value); ok {
			found = c
			n++
		}
	}
	return found, n == 1
}

// WithPresented puts a credential and its exporter output in a context, as
// Frontend does, for a caller that has them from elsewhere, such as RFC
// 9729's Concealed-Auth-Export from a frontend (section 6.2). That header
// must be ignored unless its sender is trusted, and a frontend must strip
// any copy a client sent.
func WithPresented(ctx context.Context, p *Presented) context.Context {
	return context.WithValue(ctx, presentedKey{}, p)
}

// FromContext returns the credential Frontend found in a request, if any.
func FromContext(ctx context.Context) (*Presented, bool) {
	p, ok := ctx.Value(presentedKey{}).(*Presented)
	return p, ok
}

// Verify checks that the proof shows possession of the credential's public
// key on this connection: the verification matches the exporter output, and
// the signature verifies (RFC 9729, section 6.3). Matching the key ID and the
// key to a known key is the caller's.
func (p *Presented) Verify() error {
	if len(p.Exporter) != ExporterLength ||
		subtle.ConstantTimeCompare(p.Verification, p.Exporter[32:]) != 1 {
		return errors.New("the verification doesn't match this connection")
	}
	if p.SignatureScheme != ECDSAP256SHA256 {
		return fmt.Errorf("signature scheme %d isn't supported", p.SignatureScheme)
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p.PublicKey)
	if err != nil {
		return fmt.Errorf("parse the public key: %w", err)
	}
	if !ecdsa.VerifyASN1(key, signedDigest(p.Exporter), p.Proof) {
		return errors.New("the proof's signature doesn't verify")
	}
	return nil
}

// Present is RFC 9729's client side: it returns a Concealed credential for a
// request with :authority authority on the connection state describes,
// proving possession of key under keyID. It splits authority as Frontend
// does, so both ends bind to the same host and port.
func Present(state *tls.ConnectionState, key *ecdsa.PrivateKey, keyID []byte, authority string) (Credential, error) {
	host, port, ok := origin(authority)
	if !ok {
		return Credential{}, fmt.Errorf("authority %q has no host, or a bad port", authority)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		return Credential{}, fmt.Errorf("encode the public key: %w", err)
	}
	c := Credential{KeyID: keyID, PublicKey: public, SignatureScheme: ECDSAP256SHA256}
	out, err := Export(state, c.Binding(requestScheme, host, port))
	if err != nil {
		return Credential{}, err
	}
	if c.Proof, err = ecdsa.SignASN1(rand.Reader, key, signedDigest(out)); err != nil {
		return Credential{}, fmt.Errorf("sign: %w", err)
	}
	c.Verification = out[32:]
	return c, nil
}

// signedContent is what a proof signs over exporter output out (RFC 9729,
// section 3.3).
func signedContent(out []byte) []byte {
	return append([]byte(signedPrefix), out[:32]...)
}

// signedDigest is signedContent's SHA-256 digest, which ECDSA signs.
func signedDigest(out []byte) []byte {
	sum := sha256.Sum256(signedContent(out))
	return sum[:]
}

// origin splits a request's :authority into its host, as a URI writes it, in
// lowercase, and its port, which defaults to 443. URI hosts are
// case-insensitive (RFC 3986, section 3.2.2), and RFC 9729's Host is a URI
// host, so a client and a frontend always bind to the same one.
func origin(authority string) (string, uint16, bool) {
	if authority == "" {
		return "", 0, false
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		// No port.
		return strings.ToLower(authority), defaultPort, true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" {
		return "", 0, false
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 literal, as a URI's host writes it
	}
	return strings.ToLower(host), uint16(n), true
}
