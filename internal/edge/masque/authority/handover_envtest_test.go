// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"testing"
	"time"
)

// TestHandoverAfterProviderRetires covers a provider pod that shuts down and
// retires the authorization of a connector it served for longer than
// RetryWindow. Once core released the connector's addresses, another pod
// admits the connector at once: no retry of the call that issued the old
// authorization can still be accepted, so nothing needs it kept. The
// authority used to keep it RetryWindow after its retirement and answer 503
// meanwhile.
func TestHandoverAfterProviderRetires(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	podA, podB := podID(testPodA), podID("pod-b")
	c := f.connector()
	g := f.authorize(podA, c.Credential, "nonceH0000000001")
	f.set(f.clock().Add(RetryWindow + maxCallerSkew + time.Second))
	if _, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service); err != nil {
		t.Fatalf("Refresh while serving: %v", err)
	}
	if err := f.auth.Retire(ctx, podA, g.Authorization, g.Service); err != nil {
		t.Fatalf("Retire at shutdown: %v", err)
	}
	gb, err := f.tryAuthorize(podB, c.Credential, "nonceH0000000002")
	if err != nil {
		t.Fatalf("Authorize on another pod right after the retirement = %v, want a successor", err)
	}
	if gb.Service.UID == g.Service.UID || gb.Prefix != g.Prefix || f.service(g) != nil {
		t.Fatalf("handover = %+v, want a new service for the same /96 with the old one deleted", gb.Service)
	}
	_, err = f.tryAuthorize(podA, c.Credential, "nonceH0000000001")
	expectErr(t, "a retry of the retired authorization's call", err, ErrInvalid)
}

// TestHandoverWaitsForCore checks that an authorization retired long after
// its issue is still kept while core holds an address of it.
func TestHandoverWaitsForCore(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	podA, podB := podID(testPodA), podID("pod-b")
	c := f.connector()
	g := f.authorize(podA, c.Credential, "nonceW0000000001")
	f.set(f.clock().Add(RetryWindow + maxCallerSkew + time.Second))
	if _, err := f.auth.Refresh(ctx, podA, g.Authorization, g.Revision, g.Service); err != nil {
		t.Fatalf("Refresh while serving: %v", err)
	}
	f.holdPool(g)
	if err := f.auth.Retire(ctx, podA, g.Authorization, g.Service); err != nil {
		t.Fatal(err)
	}
	_, err := f.tryAuthorize(podB, c.Credential, "nonceW0000000002")
	expectErr(t, "Authorize while core holds the retired service's address", err, ErrUnavailable)
	f.releasePool(g)
	if gb := f.authorize(podB, c.Credential, "nonceW0000000002"); gb.Service.UID == g.Service.UID {
		t.Fatal("the successor reused the retired service")
	}
}

// TestReapKeepsChangedService covers core recording an address in a retired
// service after the authority read it with none: an admission core began
// before the retirement may still do so. The delete must not remove the
// service from under that address.
func TestReapKeepsChangedService(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	podA := podID(testPodA)
	c := f.connector()
	g := f.authorize(podA, c.Credential, "nonceR0000000001")
	if err := f.auth.Retire(ctx, podA, g.Authorization, g.Service); err != nil {
		t.Fatal(err)
	}
	f.set(f.clock().Add(RetryWindow + maxCallerSkew + time.Second))
	stale := f.service(g)
	f.holdPool(g)
	released, err := f.auth.reap(ctx, stale)
	if err != nil || released {
		t.Fatalf("reap of a service read before core recorded an address = %v, %v; want kept", released, err)
	}
	if f.service(g) == nil {
		t.Fatal("reap deleted a service core holds an address of")
	}
}
