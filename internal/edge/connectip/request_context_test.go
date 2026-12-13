// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// TestRequestContextReachesAdmission checks that what Config.RequestContext
// takes from a request, here a header, reaches Admission in its context.
func TestRequestContextReachesAdmission(t *testing.T) {
	type proofKey struct{}
	authority := newTestAdmission()
	env := startServer(t, func(c *Config) {
		c.RequestContext = func(r *http.Request) context.Context {
			if r.TLS == nil {
				return r.Context()
			}
			return context.WithValue(r.Context(), proofKey{}, r.Header.Get("Proxy-Authorization"))
		}
		c.Admission = admissionFunc(func(ctx context.Context, token, vpc string) (Lease, error) {
			if proof, _ := ctx.Value(proofKey{}).(string); proof != "Concealed test" {
				return nil, ErrUnauthenticated
			}
			return authority.Admit(ctx, token, vpc)
		})
	})
	cc := newClientConn(t, env.dialQUIC(t))
	withProof := authHeaders(tokenAlice, vpcBlue)
	withProof.Set("Proxy-Authorization", "Concealed test")
	open(t, cc, env.newRequest(t, withProof))

	conn, rsp, err := cc.Dial(env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
	if err == nil {
		_ = conn.Close()
		t.Fatal("a request without the header was admitted")
	}
	if rsp == nil || rsp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("response = %v, %v; want 401", rsp, err)
	}

	// The same over HTTP/2.
	h2 := env.dialH2(t)
	if _, status := h2.request(t, env.addr, withProof); status != http.StatusOK {
		t.Fatalf("over HTTP/2 with the header: status %d, want 200", status)
	}
	if _, status := h2.request(t, env.addr, authHeaders(tokenAlice, vpcBlue)); status != http.StatusUnauthorized {
		t.Fatalf("over HTTP/2 without the header: status %d, want 401", status)
	}
}

// TestRequestContextRunsOnTheResolvedEndpoint checks that, with both
// ResolveEndpoint and RequestContext set, Admission sees both: the endpoint
// ResolveEndpoint put in the request's context, and what RequestContext added
// on top of it. RequestContext runs after ResolveEndpoint, on the request it
// returns, so the endpoint isn't lost.
func TestRequestContextRunsOnTheResolvedEndpoint(t *testing.T) {
	type proofKey struct{}
	endpoint := galacticv1alpha1.MASQUEEndpointReference{Namespace: "masque-system", Name: "shared"}
	authority := newTestAdmission()
	env := startServer(t, func(c *Config) {
		c.ResolveEndpoint = func(r *http.Request) (context.Context, func(), error) {
			return WithEndpoint(r.Context(), endpoint), func() {}, nil
		}
		c.RequestContext = func(r *http.Request) context.Context {
			return context.WithValue(r.Context(), proofKey{}, r.Header.Get("Proxy-Authorization"))
		}
		c.Admission = admissionFunc(func(ctx context.Context, token, vpc string) (Lease, error) {
			got := EndpointFromContext(ctx)
			proof, _ := ctx.Value(proofKey{}).(string)
			if got == nil || *got != endpoint || proof != "Concealed device" {
				return nil, ErrUnauthenticated
			}
			return authority.Admit(ctx, token, vpc)
		})
	})
	withProof := authHeaders(tokenAlice, vpcBlue)
	withProof.Set("Proxy-Authorization", "Concealed device")
	cc := newClientConn(t, env.dialQUIC(t))
	open(t, cc, env.newRequest(t, withProof))

	h2 := env.dialH2(t)
	if _, status := h2.request(t, env.addr, withProof); status != http.StatusOK {
		t.Fatalf("over HTTP/2: status %d, want 200", status)
	}
}

// TestRequestContextMustDeriveFromTheRequest checks that a RequestContext
// hook returning a context not derived from the request's, which would drop
// its cancellation and what endpoint resolution added, refuses the request
// before admission.
func TestRequestContextMustDeriveFromTheRequest(t *testing.T) {
	var admitted atomic.Bool
	env := startServer(t, func(c *Config) {
		c.RequestContext = func(*http.Request) context.Context { return context.Background() }
		c.Admission = admissionFunc(func(context.Context, string, string) (Lease, error) {
			admitted.Store(true)
			return nil, ErrUnauthenticated
		})
	})
	cc := newClientConn(t, env.dialQUIC(t))
	conn, rsp, err := cc.Dial(env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
	if err == nil {
		_ = conn.Close()
		t.Fatal("a request whose context the hook replaced was admitted")
	}
	if rsp == nil || rsp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("response = %v, %v; want 503", rsp, err)
	}
	if admitted.Load() {
		t.Fatal("admission ran on a context not derived from the request")
	}
}
