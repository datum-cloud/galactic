// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
)

// Two networks the platform allocated from testNetworkPool, and the prefix of
// each of their locations. A cell holds only its own location's.
const (
	testNetworkPool = "3fff::/20"

	networkA      = "3fff:a1b:2c3d::/48"
	networkAHere  = "3fff:a1b:2c3d::/64"
	networkAThere = "3fff:a1b:2c3d:1::/64"
	networkAPart  = "3fff:a1b:2c3d::/56"
	networkB      = "3fff:a1b:2c3e::/48"
	networkBHere  = "3fff:a1b:2c3e::/64"

	networkResolver = "2001:db8::53/128"
)

// newSiteEnv is newKeyEnv for a cell whose VPC holds networks. The VPC has no
// ledger, so its keys need assigned ranges.
func newSiteEnv(t *testing.T, networks ...cloudv1alpha1.Network) *keyEnv {
	t.Helper()
	vpc, endpoint := testVPC(), scopedEndpoint()
	vpc.Spec.Networks = networks
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(vpc, endpoint).
		WithStatusSubresource(&galacticv1alpha1.MASQUEAuthorizedKey{}).Build()
	putFence(t, c, endpoint, 0)
	return &keyEnv{t: t, c: c, endpoint: endpoint, vpcUID: string(vpc.UID),
		ctl: &AuthorizedKeyController{Client: c, Namespace: testNS, Provider: testProvider, Cell: testCell}}
}

// siteKey is a key with routes and ranges assigned inside location, a /64.
func siteKey(location string, routes ...string) *galacticv1alpha1.MASQUEAuthorizedKey {
	base := strings.TrimSuffix(location, "::/64")
	if strings.Count(base, ":") == 2 {
		base += ":0"
	}
	key := assign(authorizedKey("device", "ffffffff-0000-4000-8000-000000000001", publicHex(vectorKey())),
		base+":0:1::/96", base+":0:2::/96")
	key.Spec.Routes = routes
	return key
}

func prefixes(in ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// TestNetworkPrefixRoute checks which routes a key may carry in a cell that
// holds only its own location of a network spanning several.
func TestNetworkPrefixRoute(t *testing.T) {
	type networks = []cloudv1alpha1.Network
	for name, tc := range map[string]struct {
		vpc  networks
		pool string
		// assigned is the location the key's ranges are in, by default the
		// VPC's first network.
		assigned string
		routes   []string
		// outside are the routes the refusal names, or nil for an admitted key.
		outside string
	}{
		"its network": {vpc: networks{networkAHere}, pool: testNetworkPool, routes: []string{networkA}},
		"its network, in another location": {vpc: networks{networkAThere}, pool: testNetworkPool,
			routes: []string{networkA}},
		"another network's key in that network's VPC": {vpc: networks{networkBHere}, pool: testNetworkPool,
			routes: []string{networkB}},
		"its network and the resolver": {vpc: networks{networkAHere}, pool: testNetworkPool,
			routes: []string{networkA, networkResolver}},
		"its location only": {vpc: networks{networkAHere}, pool: testNetworkPool, routes: []string{networkAHere}},
		"its network, with two prefixes in the location": {vpc: networks{networkAHere, networkAThere},
			pool: testNetworkPool, routes: []string{networkA}},
		"its network, beside an IPv4 network": {vpc: networks{networkAHere, "192.0.2.0/24"},
			pool: testNetworkPool, routes: []string{networkA}},

		"its network, without a pool":  {vpc: networks{networkAHere}, routes: []string{networkA}, outside: networkA},
		"its location, without a pool": {vpc: networks{networkAHere}, routes: []string{networkAHere}},
		"another network": {vpc: networks{networkAHere}, pool: testNetworkPool, routes: []string{networkB},
			outside: networkB},
		"its network and another": {vpc: networks{networkAHere}, pool: testNetworkPool,
			routes: []string{networkA, networkB}, outside: networkB},
		"its network and the resolver's neighbour": {vpc: networks{networkAHere}, pool: testNetworkPool,
			routes: []string{networkA, networkResolver, "2001:db8::54/128"}, outside: "2001:db8::54/128"},
		"wider than its network": {vpc: networks{networkAHere}, pool: testNetworkPool,
			routes: []string{"3fff:a1b:2c3c::/47"}, outside: "3fff:a1b:2c3c::/47"},
		"the pool": {vpc: networks{networkAHere}, pool: testNetworkPool, routes: []string{testNetworkPool},
			outside: testNetworkPool},
		"part of its network": {vpc: networks{networkAHere}, pool: testNetworkPool,
			routes: []string{networkAPart}, outside: networkAPart},
		"another location alone": {vpc: networks{networkAHere}, pool: testNetworkPool,
			routes: []string{networkAThere}, outside: networkAThere},
		"a VPC outside the pool": {vpc: networks{"2001:db8:2c3d::/64"}, pool: testNetworkPool,
			routes: []string{"2001:db8:2c3d::/48"}, outside: "2001:db8:2c3d::/48"},
		"a VPC holding more than a location's prefix": {vpc: networks{networkAPart}, pool: testNetworkPool,
			assigned: networkAHere, routes: []string{networkA}, outside: networkA},
		"a VPC holding less than a location's prefix": {vpc: networks{"3fff:a1b:2c3d::/80"}, pool: testNetworkPool,
			assigned: networkAHere, routes: []string{networkA}, outside: networkA},
		"a VPC whose prefix has host bits": {vpc: networks{"3fff:a1b:2c3d:0:1::/64"}, pool: testNetworkPool,
			assigned: networkAHere, routes: []string{networkA}, outside: networkA},
		"a VPC without IPv6": {vpc: networks{"192.0.2.0/24"}, pool: testNetworkPool,
			assigned: networkAHere, routes: []string{networkA}, outside: networkA},
		"a VPC of two networks": {vpc: networks{networkAHere, networkBHere}, pool: testNetworkPool,
			routes: []string{networkA}, outside: networkA},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSiteEnv(t, tc.vpc...)
			e.ctl.ResolverAddresses = []netip.Addr{netip.MustParseAddr("2001:db8::53")}
			var err error
			if e.ctl.NetworkPool, err = ParseNetworkPool(tc.pool); err != nil {
				t.Fatal(err)
			}
			if tc.assigned == "" {
				tc.assigned = string(tc.vpc[0])
			}
			key := siteKey(tc.assigned, tc.routes...)
			e.create(key)
			e.sync()
			r := e.record(key.Spec.PublicKey)
			if tc.outside == "" {
				e.wantReason(key, metav1.ConditionTrue, ReasonAuthorized)
				if r == nil || !slices.Equal(r.Routes, prefixes(tc.routes...)) {
					t.Fatalf("record %+v, want routes %v", r, tc.routes)
				}
				return
			}
			e.wantReason(key, metav1.ConditionFalse, ReasonInvalidSpec)
			if c := e.ready(key); !strings.HasPrefix(c.Message, "routes "+tc.outside+" are outside") {
				t.Fatalf("message %q, want it to name %s only", c.Message, tc.outside)
			}
			if r != nil {
				t.Fatalf("a refused key has the record %+v", r)
			}
		})
	}
}

// TestNetworkPrefixKeepsAssignedRangesLocal checks that the network's prefix
// widens a key's routes only: its ranges must still be this location's.
func TestNetworkPrefixKeepsAssignedRangesLocal(t *testing.T) {
	there := siteKey(networkAThere, networkA)
	for name, change := range map[string]func(*galacticv1alpha1.MASQUEAuthorizedKey){
		"prefix":      func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = there.Spec.Prefix },
		"client pool": func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.ClientPool = there.Spec.ClientPool },
	} {
		t.Run(name, func(t *testing.T) {
			e := newSiteEnv(t, networkAHere)
			e.ctl.NetworkPool = netip.MustParsePrefix(testNetworkPool)
			key := siteKey(networkAHere, networkA)
			change(key)
			e.create(key)
			e.sync()
			e.wantReason(key, metav1.ConditionFalse, ReasonInvalidSpec)
			if c := e.ready(key); !strings.Contains(c.Message, "is outside the VPC's networks") {
				t.Fatalf("message %q", c.Message)
			}
			if r := e.record(key.Spec.PublicKey); r != nil {
				t.Fatalf("a refused key has the record %+v", r)
			}
		})
	}
}

// TestNetworkPrefixRecovery restarts the authority of a cell that refused a
// key for its network's prefix: with the pool it accepts the key's tokens, and
// without it again the key loses its record and is refused.
func TestNetworkPrefixRecovery(t *testing.T) {
	e := newSiteEnv(t, networkAHere)
	device := siteKey(networkAHere, networkA)
	e.create(device)
	a := &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
	now := vectorIssued
	open := func() error {
		_, _, err := a.matchKey(context.Background(), AuthorizeRequest{Credential: newToken(t, vectorKey(), now),
			VPC: vectorVPC, Authority: vectorHost}, now)
		return err
	}
	restart := func(pool netip.Prefix) {
		e.ctl = &AuthorizedKeyController{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell,
			NetworkPool: pool}
		e.sync()
	}
	refused := func() {
		t.Helper()
		e.wantReason(device, metav1.ConditionFalse, ReasonInvalidSpec)
		if r := e.record(device.Spec.PublicKey); r != nil {
			t.Fatalf("a refused key has the record %+v", r)
		}
		expectErr(t, "token of a refused key", open(), connectip.ErrUnauthenticated)
	}

	restart(netip.Prefix{})
	refused()

	restart(netip.MustParsePrefix(testNetworkPool))
	e.wantReason(device, metav1.ConditionTrue, ReasonAuthorized)
	if err := open(); err != nil {
		t.Fatalf("token of a recovered key: %v", err)
	}
	revision := e.record(device.Spec.PublicKey).Revision
	restart(netip.MustParsePrefix(testNetworkPool))
	if r := e.record(device.Spec.PublicKey); r == nil || r.Revision != revision {
		t.Fatalf("record %+v after another restart, want revision %d", r, revision)
	}

	restart(netip.Prefix{})
	refused()
}

// TestNetworkPrefixSession opens a session in a cell whose VPC holds only its
// own location: the grant carries the whole network's prefix as its route, and
// ranges of the location. Without the pool the session isn't renewed.
func TestNetworkPrefixSession(t *testing.T) {
	f := startKeyFixture(t)
	ctx := context.Background()
	const name, selector = "one-location", tenantNS + "/one-location"
	vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: name},
		Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{networkAHere}}}
	f.create(vpc)
	vpc.Status.VPC = "2"
	if err := f.admin.Status().Update(ctx, vpc); err != nil {
		t.Fatal(err)
	}
	f.ctl.NetworkPool = netip.MustParsePrefix(testNetworkPool)
	device := siteKey(networkAHere, networkA)
	device.UID, device.Spec.VPCRef.Name = "", name
	f.create(device)
	f.sync()
	f.wantReason(device, ReasonAuthorized)
	token := signToken(vectorKey(), claimsJSON(t, vectorKey(), selector, f.clock(), time.Minute, nil))
	req := f.req(token, selector, "nonceA0000000001")
	req.Authority, req.EndpointRef = gatewayAuthority, f.endpointRef
	g, err := f.auth.Authorize(ctx, podID(testPodA), req)
	if err != nil {
		t.Fatal(err)
	}
	s := f.service(g)
	if s == nil {
		t.Fatalf("grant %+v has no service", g)
	}
	got := append(prefixes(s.Spec.Prefixes...), prefixes(s.Spec.ClientPool)...)
	if want := prefixes(device.Spec.Prefix, device.Spec.ClientPool); !slices.Equal(got, want) || g.Prefix != want[0] ||
		!slices.Equal(g.Routes, prefixes(networkA)) {
		t.Fatalf("grant %+v with the service's ranges %v, want route %s and ranges %v", g, got, networkA, want)
	}
	if _, err := f.auth.Refresh(ctx, podID(testPodA), g.Authorization, g.Revision, g.Service); err != nil {
		t.Fatalf("Refresh = %v", err)
	}
	f.ctl.NetworkPool = netip.Prefix{}
	f.sync()
	f.wantReason(device, ReasonInvalidSpec)
	_, err = f.auth.Refresh(ctx, podID(testPodA), g.Authorization, g.Revision, g.Service)
	expectErr(t, "renewing a refused key's session", err, connectip.ErrForbidden)
}

// TestParseNetworkPool keeps the pool to a prefix networks can be allocated
// from.
func TestParseNetworkPool(t *testing.T) {
	for in, want := range map[string]netip.Prefix{"": {}, testNetworkPool: netip.MustParsePrefix(testNetworkPool),
		networkA: netip.MustParsePrefix(networkA)} {
		if got, err := ParseNetworkPool(in); err != nil || got != want {
			t.Errorf("ParseNetworkPool(%q) = %v, %v, want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"3fff::", "3fff::1/20", "3fff:a1b:2c3d::/49", networkAHere, "::/0", "fe80::/10",
		"ff00::/8", "198.51.100.0/24", "::ffff:192.0.2.0/120", "pool"} {
		if _, err := ParseNetworkPool(bad); err == nil {
			t.Errorf("ParseNetworkPool accepted %q", bad)
		}
	}
}
