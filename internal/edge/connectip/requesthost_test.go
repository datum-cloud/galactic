// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"sync"
	"testing"
)

const (
	testGatewayHost = "gateway.example.com"
	testLoopback    = "127.0.0.1"
)

func TestRequestHost(t *testing.T) {
	for authority, want := range map[string]string{
		"Gateway.Example.COM:443": testGatewayHost,
		testGatewayHost:           testGatewayHost,
		"[2001:DB8::1]:8443":      "2001:db8::1",
		"[2001:db8::1]":           "2001:db8::1",
		testLoopback + ":443":     testLoopback,
		"":                        "",
	} {
		if got := RequestHost(authority); got != want {
			t.Errorf("RequestHost(%q) = %q, want %q", authority, got, want)
		}
	}
	if got := RequestHostFromContext(context.Background()); got != "" {
		t.Fatalf("empty context carries host %q", got)
	}
}

// TestAdmitSeesRequestHost checks both transports pass the host a request
// was sent to, without its port, to Admit.
func TestAdmitSeesRequestHost(t *testing.T) {
	adm := newTestAdmission()
	var mu sync.Mutex
	var hosts []string
	env := startServer(t, func(c *Config) {
		c.Admission = admissionFunc(func(ctx context.Context, token, vpc string) (Lease, error) {
			mu.Lock()
			hosts = append(hosts, RequestHostFromContext(ctx))
			mu.Unlock()
			return adm.Admit(ctx, token, vpc)
		})
	})
	open(t, newClientConn(t, env.dialQUIC(t)), env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
	env.backend.nextOpened(t)
	env.dialH2(t).request(t, env.addr, authHeaders(tokenBob, vpcGreen))
	mu.Lock()
	defer mu.Unlock()
	if len(hosts) != 2 || hosts[0] != testLoopback || hosts[1] != testLoopback {
		t.Fatalf("Admit saw hosts %q, want 127.0.0.1 over HTTP/3 and HTTP/2", hosts)
	}
}
