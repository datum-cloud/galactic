// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package concealed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
)

// TestAProofHoldsOnlyOnItsConnection presents a device's proof as a client
// does, and checks it as admission will, after Frontend: it verifies on its
// own connection, and fails when replayed on another, tampered with, bound to
// another host, or made with another key.
func TestAProofHoldsOnlyOnItsConnection(t *testing.T) {
	servers := startServers(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(Frontend(r))
		if !ok {
			http.Error(w, "no credential", http.StatusUnauthorized)
			return
		}
		if err := p.Verify(); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	key := mustKey(t)
	keyID := []byte("device-1 thumbprint")
	present := func(c *testConn, host string) Credential {
		t.Helper()
		cred, err := Present(&c.state, key, keyID, host)
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	header := func(c Credential) http.Header {
		return http.Header{ProxyAuthorization: {c.Header()}}
	}
	for _, transport := range []string{transportH3, transportH2} {
		t.Run(transport, func(t *testing.T) {
			conn := servers.dial(t, transport)
			defer conn.close()
			cred := present(conn, testHost)
			conn.get(t, header(cred))

			other := servers.dial(t, transport)
			defer other.close()
			tampered := present(conn, testHost)
			tampered.Proof[len(tampered.Proof)-1] ^= 1
			swapped := present(conn, testHost)
			swapped.PublicKey, _ = mustKey(t).PublicKey.Bytes()
			for name, c := range map[string]struct {
				conn   *testConn
				header http.Header
				status int
			}{
				"ReplayedOnAnotherConnection": {other, header(cred), http.StatusForbidden},
				"TamperedSignature":           {conn, header(tampered), http.StatusForbidden},
				"BoundToAnotherHost":          {conn, header(present(conn, "other.example")), http.StatusForbidden},
				"BoundToTheHostInAnotherCase": {conn, header(present(conn, strings.ToUpper(testHost))), http.StatusOK},
				"InASecondField": {conn, http.Header{ProxyAuthorization: {"Basic Zm9vOmJhcg==", cred.Header()}},
					http.StatusOK},
				"TwoCredentials": {conn, http.Header{ProxyAuthorization: {cred.Header(), cred.Header()}},
					http.StatusUnauthorized},
				"AnotherKey":   {conn, header(swapped), http.StatusForbidden},
				"NoCredential": {conn, http.Header{}, http.StatusUnauthorized},
				"Malformed": {conn, http.Header{ProxyAuthorization: {"Concealed k=x"}},
					http.StatusUnauthorized},
			} {
				if status, body := c.conn.do(t, c.header); status != c.status {
					t.Errorf("%s: status %d (%s), want %d", name, status, body, c.status)
				}
			}
		})
	}
}

func TestPresentRefusesABadAuthority(t *testing.T) {
	state := &tls.ConnectionState{Version: tls.VersionTLS13}
	for _, authority := range []string{"", testHost + ":x"} {
		if _, err := Present(state, mustKey(t), []byte("k"), authority); err == nil {
			t.Errorf("Present accepted authority %q", authority)
		}
	}
}

func TestOrigin(t *testing.T) {
	for authority, want := range map[string]struct {
		host string
		port uint16
		ok   bool
	}{
		testHost:               {testHost, 443, true},
		testHost + ":8443":     {testHost, 8443, true},
		"Gateway.EXAMPLE:8443": {"gateway.example", 8443, true},
		"[FD00::1]":            {"[fd00::1]", 443, true},
		"[fd00::1]:443":        {"[fd00::1]", 443, true},
		"gateway.example:x":    {"", 0, false},
		":443":                 {"", 0, false},
		"":                     {"", 0, false},
	} {
		host, port, ok := origin(authority)
		if host != want.host || port != want.port || ok != want.ok {
			t.Errorf("origin(%q) = %q, %d, %v; want %q, %d, %v", authority, host, port, ok, want.host, want.port,
				want.ok)
		}
	}
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
