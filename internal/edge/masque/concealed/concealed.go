// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package concealed computes the TLS keying material a device's proof is
// bound to, as the Concealed HTTP authentication scheme defines it (RFC 9729,
// section 3). The server that terminates TLS computes it for each request,
// as RFC 9729's frontend (section 6.1), so a proof made on one connection is
// useless on another.
package concealed

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/quic-go/quic-go/quicvarint"
)

const (
	// ExporterLabel is RFC 9729's TLS keying material exporter label.
	ExporterLabel = "EXPORTER-HTTP-Concealed-Authentication"
	// ExporterLength is the exporter output's length: 32 bytes of signature
	// input, then 16 bytes of verification (RFC 9729, section 3.2).
	ExporterLength = 48
)

// Binding is what an exporter output is bound to besides the connection:
// the proof's key and signature scheme, and the request's origin. Realm
// stays empty unless the client was configured with one.
type Binding struct {
	SignatureScheme uint16
	KeyID           []byte
	PublicKey       []byte
	Scheme          string
	Host            string
	Port            uint16
	Realm           string
}

// Context returns the exporter context of b (RFC 9729, section 3.1): the
// scheme and the port as 16-bit integers, and every other field preceded by
// its length as a minimal QUIC variable-length integer.
func (b Binding) Context() []byte {
	out := make([]byte, 0, 32+len(b.KeyID)+len(b.PublicKey)+len(b.Scheme)+len(b.Host)+len(b.Realm))
	out = append(out, byte(b.SignatureScheme>>8), byte(b.SignatureScheme))
	for _, field := range [][]byte{b.KeyID, b.PublicKey, []byte(b.Scheme), []byte(b.Host)} {
		out = quicvarint.Append(out, uint64(len(field)))
		out = append(out, field...)
	}
	out = append(out, byte(b.Port>>8), byte(b.Port))
	out = quicvarint.Append(out, uint64(len(b.Realm)))
	return append(out, b.Realm...)
}

// Export returns the exporter output of the connection state describes,
// bound to b. It refuses a connection before TLS 1.3, where the exporter
// isn't bound to the session without the extended master secret (RFC 9729,
// section 7).
func Export(state *tls.ConnectionState, b Binding) ([]byte, error) {
	switch {
	case state == nil:
		return nil, errors.New("not a TLS connection")
	case state.Version < tls.VersionTLS13:
		return nil, fmt.Errorf("TLS version %#x is before 1.3", state.Version)
	}
	out, err := state.ExportKeyingMaterial(ExporterLabel, b.Context(), ExporterLength)
	if err != nil {
		return nil, fmt.Errorf("export keying material: %w", err)
	}
	return out, nil
}
