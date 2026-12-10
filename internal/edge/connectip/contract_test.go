// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
)

// latestContract is the newest supported contract version.
const latestContract = "0.3"

func TestSupportedContract(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"Missing", nil, true},
		{"Supported", []string{latestContract}, true},
		{"OlderSupported", []string{"0.1"}, true},
		{"PatchOfSupported", []string{"0.2.4"}, true},
		{"Whitespace", []string{" 0.2 "}, true},
		{"NewerMinor", []string{"0.4"}, false},
		{"NewerMajor", []string{"1.0"}, false},
		{"Empty", []string{""}, false},
		{"MajorOnly", []string{"0"}, false},
		{"NotANumber", []string{"0.x"}, false},
		{"LeadingZero", []string{"0.03"}, false},
		{"List", []string{"0.2, 0.3"}, false},
		{"Repeated", []string{"0.2", latestContract}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://example.test"+TemplatePath, nil)
			for _, v := range tt.values {
				r.Header.Add(ContractVersionHeader, v)
			}
			if got := supportedContract(r); got != tt.want {
				t.Errorf("supportedContract(%q) = %v, want %v", tt.values, got, tt.want)
			}
		})
	}
}

// TestRefusesUnsupportedContract answers a request with an unsupported
// Galactic-Contract-Version 400 with Galactic-Contract-Versions listing the
// supported ones, before admission, and admits one with a supported version.
func TestRefusesUnsupportedContract(t *testing.T) {
	adm := newTestAdmission()
	var calls atomic.Int32
	env := startServer(t, func(c *Config) {
		c.Admission = admissionFunc(func(ctx context.Context, token, vpc string) (Lease, error) {
			calls.Add(1)
			return adm.Admit(ctx, token, vpc)
		})
	})
	cc := newClientConn(t, env.dialQUIC(t))

	h := authHeaders(tokenAlice, vpcBlue)
	h.Set(ContractVersionHeader, "0.9")
	before := requests(transportH3, outcomeIncompatible)
	conn, rsp, err := cc.Dial(env.newRequest(t, h))
	if err == nil {
		_ = conn.Close()
		t.Fatal("request with an unsupported contract version was accepted")
	}
	if rsp == nil || rsp.StatusCode != http.StatusBadRequest {
		t.Fatalf("response = %v (err %v), want 400", rsp, err)
	}
	if got, want := rsp.Header.Get(ContractVersionsHeader), "0.1, 0.2, 0.3"; got != want {
		t.Errorf("%s = %q, want %q", ContractVersionsHeader, got, want)
	}
	if got, want := rsp.Header.Get("Proxy-Status"),
		`galactic-connectip; error=http_request_error; details="unsupported contract version"`; got != want {
		t.Errorf("Proxy-Status = %q, want %q", got, want)
	}
	if got := requests(transportH3, outcomeIncompatible) - before; got != 1 {
		t.Errorf("incompatible requests rose by %v, want 1", got)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("Admit ran %d times for a refused version", n)
	}

	c := env.dialH2(t)
	if _, status := c.request(t, env.addr, h); status != http.StatusBadRequest {
		t.Errorf("HTTP/2 status = %d, want 400", status)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("Admit ran %d times for a refused version", n)
	}

	h.Set(ContractVersionHeader, latestContract)
	s := open(t, cc, env.newRequest(t, h))
	_ = s.conn.Close()
}
