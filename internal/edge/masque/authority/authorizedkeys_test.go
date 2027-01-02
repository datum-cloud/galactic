// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
)

const (
	testRoute    = "fd20:a1b:2c3d::/48"
	changedRoute = "fd20:a1b:2c3d:1::/64"
	// resolverRoute is the /128 of the test private DNS resolver, fd53::35.
	resolverRoute = "fd53::35/128"
	otherHost     = "other.example.com"
	// fenceKey is the ConfigMap key of an endpoint fence.
	fenceKey = "fence.json"
)

// putFence writes endpoint's grant fence with revoked as its revoked
// revision, as the fence controller would.
func putFence(t *testing.T, c client.Client, endpoint *galacticv1alpha1.MASQUEEndpoint, revoked int64) {
	t.Helper()
	ctx := context.Background()
	encoded, err := json.Marshal(endpoints.Fence{Name: endpoint.Name, ObjectUID: string(endpoint.UID),
		Spec: endpoint.Spec, RevokedRevision: revoked})
	if err != nil {
		t.Fatal(err)
	}
	fence := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: endpoint.Namespace, Name: endpoints.FenceName(endpoint.Spec.Hostname)}
	err = c.Get(ctx, key, fence)
	fence.Name, fence.Namespace = key.Name, key.Namespace
	fence.Data = map[string]string{fenceKey: string(encoded)}
	switch {
	case apierrors.IsNotFound(err):
		err = c.Create(ctx, fence)
	case err == nil:
		err = c.Update(ctx, fence)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func authorizedKey(name, uid, publicKey string) *galacticv1alpha1.MASQUEAuthorizedKey {
	return &galacticv1alpha1.MASQUEAuthorizedKey{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name, UID: types.UID(uid)},
		Spec: galacticv1alpha1.MASQUEAuthorizedKeySpec{
			EndpointRef: galacticv1alpha1.MASQUEAuthorizedKeyEndpointReference{Name: scopedEndpoint().Name},
			PublicKey:   publicKey,
			VPCRef:      galacticv1alpha1.MASQUEAuthorizedKeyVPCReference{Namespace: tenantNS, Name: vpcName},
			Routes:      []string{testRoute}, Enabled: true,
		},
	}
}

type keyEnv struct {
	t        *testing.T
	c        client.Client
	ctl      *AuthorizedKeyController
	endpoint *galacticv1alpha1.MASQUEEndpoint
	vpcUID   string
}

func newKeyEnv(t *testing.T) *keyEnv {
	t.Helper()
	vpc, endpoint := testVPC(), scopedEndpoint()
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(vpc, endpoint).
		WithStatusSubresource(&galacticv1alpha1.MASQUEAuthorizedKey{}).Build()
	putFence(t, c, endpoint, 0)
	ref := VPCRef{Namespace: tenantNS, Name: vpcName, UID: string(vpc.UID)}
	ledgers := Ledgers{Client: c, Namespace: testNS, Now: time.Now}
	if err := ledgers.Init(context.Background(), ref, testCell, testConnectors, testPools); err != nil {
		t.Fatal(err)
	}
	return &keyEnv{t: t, c: c, endpoint: endpoint, vpcUID: string(vpc.UID),
		ctl: &AuthorizedKeyController{Client: c, Namespace: testNS, Provider: testProvider, Cell: testCell}}
}

func (e *keyEnv) sync() {
	e.t.Helper()
	if err := e.ctl.Sync(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *keyEnv) create(obj client.Object) {
	e.t.Helper()
	if err := e.c.Create(context.Background(), obj); err != nil {
		e.t.Fatal(err)
	}
}

// read returns the current state of key.
func (e *keyEnv) read(key *galacticv1alpha1.MASQUEAuthorizedKey) *galacticv1alpha1.MASQUEAuthorizedKey {
	e.t.Helper()
	var out galacticv1alpha1.MASQUEAuthorizedKey
	if err := e.c.Get(context.Background(), client.ObjectKeyFromObject(key), &out); err != nil {
		e.t.Fatal(err)
	}
	return &out
}

// ready returns key's Ready condition.
func (e *keyEnv) ready(key *galacticv1alpha1.MASQUEAuthorizedKey) *metav1.Condition {
	e.t.Helper()
	return meta.FindStatusCondition(e.read(key).Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition)
}

func (e *keyEnv) wantReason(key *galacticv1alpha1.MASQUEAuthorizedKey, status metav1.ConditionStatus, reason string) {
	e.t.Helper()
	if c := e.ready(key); c == nil || c.Status != status || c.Reason != reason {
		e.t.Fatalf("%s Ready = %+v, want %s %s", key.Name, c, status, reason)
	}
}

// record returns the record of publicKey for the test VPC, or nil.
func (e *keyEnv) record(publicKey string) *Record {
	e.t.Helper()
	r, _, err := readRecord(context.Background(), e.c, testNS,
		KeyGrantID(publicKey, e.vpcUID, testCell, e.endpoint.Name))
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *keyEnv) update(key *galacticv1alpha1.MASQUEAuthorizedKey, change func(*galacticv1alpha1.MASQUEAuthorizedKey)) {
	e.t.Helper()
	cur := e.read(key)
	change(cur)
	if err := e.c.Update(context.Background(), cur); err != nil {
		e.t.Fatal(err)
	}
}

func TestAuthorizedKeyController(t *testing.T) { //nolint:gocyclo // one ordered scenario
	e := newKeyEnv(t)
	ctx := context.Background()
	key := publicHex(vectorKey())
	first := authorizedKey("first", "aaaaaaaa-0000-4000-8000-000000000001", key)
	e.create(first)
	credential, err := (Grants{Client: e.c, Namespace: testNS, Cell: testCell, Now: time.Now}).Create(ctx,
		CreateRequest{VPC: VPCRef{Namespace: tenantNS, Name: vpcName}, Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.sync()

	r := e.record(key)
	if r == nil || r.PublicKey != key || r.Owner != string(first.UID) || r.Digest != "" || !r.Expires.IsZero() ||
		r.EndpointHostname != e.endpoint.Spec.Hostname || r.EndpointRef.Name != e.endpoint.Name ||
		r.VPC.Selector() != vpcSelector || r.Revision < 1 || !r.Enabled ||
		!slices.Equal(r.Routes, []netip.Prefix{netip.MustParsePrefix(testRoute)}) {
		t.Fatalf("record %+v", r)
	}
	e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
	revision := r.Revision
	prefix := e.read(first).Status.Prefix
	if p, err := netip.ParsePrefix(prefix); err != nil || p.Bits() != 96 {
		t.Fatalf("status prefix %q", prefix)
	}

	t.Run("routes follow the resource", func(t *testing.T) {
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.Routes = []string{changedRoute}
		})
		e.sync()
		if r := e.record(key); r == nil || r.Revision != revision || len(r.Routes) != 1 || r.Routes[0].Bits() != 64 {
			t.Fatalf("record after a route change %+v", r)
		}
	})
	t.Run("disable deletes the record and keeps the /96", func(t *testing.T) {
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		e.sync()
		if e.record(key) != nil {
			t.Fatal("a disabled key kept its record")
		}
		e.wantReason(first, metav1.ConditionFalse, ReasonDisabled)
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = true })
		later := time.Now().Add(time.Second)
		e.ctl.Now = func() time.Time { return later }
		e.sync()
		r := e.record(key)
		if r == nil || r.Revision == revision || e.read(first).Status.Prefix != prefix {
			t.Fatalf("reenabled key: record %+v, prefix %s, want %s under a new revision", r,
				e.read(first).Status.Prefix, prefix)
		}
		revision = r.Revision
	})
	second := authorizedKey("second", "aaaaaaaa-0000-4000-8000-000000000002", key)
	t.Run("one resource per key, endpoint and VPC", func(t *testing.T) {
		e.create(second)
		e.sync()
		e.wantReason(second, metav1.ConditionFalse, ReasonKeyConflict)
		if r := e.record(key); r == nil || r.Owner != string(first.UID) || r.Revision != revision {
			t.Fatalf("conflict changed the record: %+v", r)
		}
		// Disabling the owner hands the record to the rival under a new
		// revision, so the owner's session is not renewed.
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		e.sync()
		e.wantReason(first, metav1.ConditionFalse, ReasonDisabled)
		e.wantReason(second, metav1.ConditionTrue, ReasonAuthorized)
		r := e.record(key)
		if r == nil || r.Owner != string(second.UID) || r.Revision == revision ||
			e.read(second).Status.Prefix != prefix {
			t.Fatalf("takeover from a disabled owner: record %+v, want owner %s under a new revision", r, second.UID)
		}
		revision = r.Revision
		// Reenabled, the former owner is now the rival.
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = true })
		e.sync()
		e.wantReason(first, metav1.ConditionFalse, ReasonKeyConflict)
		if r := e.record(key); r == nil || r.Owner != string(second.UID) || r.Revision != revision {
			t.Fatalf("a rival changed the record: %+v", r)
		}
		if err := e.c.Delete(ctx, e.read(first)); err != nil {
			t.Fatal(err)
		}
		e.sync()
		e.wantReason(second, metav1.ConditionTrue, ReasonAuthorized)
		if r := e.record(key); r == nil || r.Owner != string(second.UID) || r.Revision != revision {
			t.Fatalf("deleting the rival changed the record: %+v", r)
		}
	})
	t.Run("a revoked endpoint is reauthorized under a new revision", func(t *testing.T) {
		e.endpoint.Spec.Revision, e.endpoint.Spec.Enabled = 2, false
		if err := e.c.Update(ctx, e.endpoint); err != nil {
			t.Fatal(err)
		}
		putFence(t, e.c, e.endpoint, 2)
		e.sync()
		e.wantReason(second, metav1.ConditionFalse, ReasonEndpointUnavailable)
		if r := e.record(key); r == nil || r.Revision != revision {
			t.Fatalf("record while the endpoint is revoked %+v", r)
		}
		e.endpoint.Spec.Revision, e.endpoint.Spec.Enabled = 3, true
		if err := e.c.Update(ctx, e.endpoint); err != nil {
			t.Fatal(err)
		}
		putFence(t, e.c, e.endpoint, 2)
		e.sync()
		e.wantReason(second, metav1.ConditionTrue, ReasonAuthorized)
		if r := e.record(key); r == nil || r.Revision != revision+1 || r.EndpointRevision != 3 {
			t.Fatalf("record after reactivation %+v", r)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		missing := authorizedKey("no-endpoint", "aaaaaaaa-0000-4000-8000-000000000003", publicHex(seededKey(3)))
		missing.Spec.EndpointRef.Name = "absent"
		noVPC := authorizedKey("no-vpc", "aaaaaaaa-0000-4000-8000-000000000004", publicHex(seededKey(4)))
		noVPC.Spec.VPCRef.Name = "absent"
		badRoute := authorizedKey("bad-route", "aaaaaaaa-0000-4000-8000-000000000005", publicHex(seededKey(5)))
		badRoute.Spec.Routes = []string{"10.0.0.0/8"}
		for _, k := range []*galacticv1alpha1.MASQUEAuthorizedKey{missing, noVPC, badRoute} {
			e.create(k)
		}
		e.sync()
		e.wantReason(missing, metav1.ConditionFalse, ReasonEndpointNotFound)
		e.wantReason(noVPC, metav1.ConditionFalse, ReasonVPCNotFound)
		e.wantReason(badRoute, metav1.ConditionFalse, ReasonInvalidSpec)
		for _, k := range []string{publicHex(seededKey(3)), publicHex(seededKey(5))} {
			if e.record(k) != nil {
				t.Fatal("a refused key got a record")
			}
		}
	})
	t.Run("routes outside the VPC and the resolver addresses are refused", func(t *testing.T) {
		e.ctl.ResolverAddresses = []netip.Addr{netip.MustParseAddr("fd53::35")}
		t.Cleanup(func() { e.ctl.ResolverAddresses = nil })
		// The VPC's network is testRoute, a /48. fd53::35 is the resolver.
		// The other routes lie outside the VPC: one elsewhere, one covering
		// the VPC's network and more, the resolver's neighbouring /128, and
		// a range holding the resolver and a stray /128.
		resolver := authorizedKey("resolver-route", "aaaaaaaa-0000-4000-8000-000000000009", publicHex(seededKey(9)))
		resolver.Spec.Routes = []string{testRoute, resolverRoute}
		outside := authorizedKey("outside-route", "aaaaaaaa-0000-4000-8000-000000000007", publicHex(seededKey(7)))
		outside.Spec.Routes = []string{changedRoute, "fd99:a1b:2c3d::/48"}
		overlapping := authorizedKey("overlapping-route", "aaaaaaaa-0000-4000-8000-000000000008",
			publicHex(seededKey(8)))
		overlapping.Spec.Routes = []string{"fd20:a1b:2c00::/40"}
		stray := authorizedKey("stray-route", "aaaaaaaa-0000-4000-8000-00000000000a", publicHex(seededKey(10)))
		stray.Spec.Routes = []string{testRoute, "fd53::36/128"}
		wide := authorizedKey("wide-resolver-route", "aaaaaaaa-0000-4000-8000-00000000000b", publicHex(seededKey(11)))
		wide.Spec.Routes = []string{"fd53::/112", "fd99::36/128"}
		refusedKeys := []*galacticv1alpha1.MASQUEAuthorizedKey{outside, overlapping, stray, wide}
		for _, k := range append([]*galacticv1alpha1.MASQUEAuthorizedKey{resolver}, refusedKeys...) {
			e.create(k)
		}
		e.sync()
		e.wantReason(resolver, metav1.ConditionTrue, ReasonAuthorized)
		if r := e.record(publicHex(seededKey(9))); r == nil || !slices.Equal(r.Routes,
			[]netip.Prefix{netip.MustParsePrefix(testRoute), netip.MustParsePrefix(resolverRoute)}) {
			t.Fatalf("resolver key record %+v", r)
		}
		for _, k := range refusedKeys {
			e.wantReason(k, metav1.ConditionFalse, ReasonInvalidSpec)
			if e.record(k.Spec.PublicKey) != nil {
				t.Fatalf("%s was refused but got a record", k.Name)
			}
		}
		// Every route outside is named, not only the first.
		if c := e.ready(wide); c == nil || !strings.Contains(c.Message, "fd53::/112, fd99::36/128") {
			t.Fatalf("wide Ready = %+v", c)
		}
		// A spec refusal takes no failure grace: a Ready key given a route
		// outside its VPC is refused at once and loses its record.
		e.update(resolver, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.Routes = append(k.Spec.Routes, "fd53::36/128")
		})
		e.sync()
		e.wantReason(resolver, metav1.ConditionFalse, ReasonInvalidSpec)
		if e.record(resolver.Spec.PublicKey) != nil {
			t.Fatal("a Ready key refused for its routes kept its record")
		}
		for _, k := range append([]*galacticv1alpha1.MASQUEAuthorizedKey{resolver}, refusedKeys...) {
			if err := e.c.Delete(ctx, e.read(k)); err != nil {
				t.Fatal(err)
			}
		}
		e.sync()
	})
	t.Run("without resolver addresses a resolver route is refused", func(t *testing.T) {
		e.ctl.ResolverAddresses = nil
		k := authorizedKey("unset-resolver", "aaaaaaaa-0000-4000-8000-00000000000c", publicHex(seededKey(12)))
		k.Spec.Routes = []string{testRoute, resolverRoute}
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionFalse, ReasonInvalidSpec)
		if e.record(k.Spec.PublicKey) != nil {
			t.Fatal("a key refused for its resolver route got a record")
		}
		if err := e.c.Delete(ctx, e.read(k)); err != nil {
			t.Fatal(err)
		}
		e.sync()
	})
	t.Run("another provider's endpoint gets no record and no status here", func(t *testing.T) {
		other := scopedEndpoint()
		other.Name, other.Spec.Hostname, other.Spec.Provider = "other", otherHost, "other-provider"
		e.create(other)
		foreign := authorizedKey("foreign", "aaaaaaaa-0000-4000-8000-000000000006", publicHex(seededKey(6)))
		foreign.Spec.EndpointRef.Name = other.Name
		e.create(foreign)
		e.sync()
		if e.ready(foreign) != nil || e.record(publicHex(seededKey(6))) != nil {
			t.Fatal("the controller acted on another provider's key")
		}
	})
	t.Run("delete removes the record and leaves credential grants", func(t *testing.T) {
		if err := e.c.Delete(ctx, e.read(second)); err != nil {
			t.Fatal(err)
		}
		e.sync()
		if e.record(key) != nil {
			t.Fatal("a deleted key kept its record")
		}
		if _, _, err := readRecord(ctx, e.c, testNS, credential.Connector); err != nil {
			t.Fatalf("credential grant: %v", err)
		}
		l, _, err := e.ctl.ledgers().Read(ctx, e.vpcUID, testCell)
		if err != nil {
			t.Fatal(err)
		}
		if entry, ok := l.Lookup(KeyGrantID(key, e.vpcUID, testCell, e.endpoint.Name)); !ok || entry.Retired ||
			entry.Prefix.String() != prefix {
			t.Fatalf("ledger entry after delete %+v", entry)
		}
	})
}

func TestKeyGrantID(t *testing.T) {
	const vpc, endpoint = "vpc-uid", "endpoint"
	id := KeyGrantID(vectorPublicKey, vpc, testCell, endpoint)
	if id != KeyGrantID(vectorPublicKey, vpc, testCell, endpoint) {
		t.Fatal("KeyGrantID is not deterministic")
	}
	for _, other := range []string{KeyGrantID(publicHex(otherKey()), vpc, testCell, endpoint),
		KeyGrantID(vectorPublicKey, "other-uid", testCell, endpoint), KeyGrantID(vectorPublicKey, vpc, cell2, endpoint),
		KeyGrantID(vectorPublicKey, vpc, testCell, "other-endpoint")} {
		if other == id {
			t.Fatal("KeyGrantID collides")
		}
	}
	if (&Record{Connector: id, Cell: testCell, Revision: 1, Enabled: true, PublicKey: vectorPublicKey, Owner: "o",
		EndpointRef: &galacticv1alpha1.MASQUEEndpointReference{Namespace: testNS, Name: "e"}, EndpointHostname: "h",
		EndpointRevision: 1, VPC: VPCRef{Namespace: tenantNS, Name: vpcName, UID: "u"}}).validate() != nil {
		t.Fatal("a key grant ID is not a valid record identity")
	}
}

// writeRecord stores r directly.
func writeRecord(t *testing.T, c client.Client, r *Record) {
	t.Helper()
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNS}}
	if err := encodeRecord(s, r); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

func TestMatchKey(t *testing.T) {
	e := newKeyEnv(t)
	ctx := context.Background()
	key := vectorKey()
	e.create(authorizedKey("key", "bbbbbbbb-0000-4000-8000-000000000001", publicHex(key)))
	e.sync()
	a := &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
	now := vectorIssued
	request := func(token, vpc, host string) AuthorizeRequest {
		return AuthorizeRequest{Credential: token, VPC: vpc, Authority: host}
	}
	r, _, err := a.matchKey(ctx, request(newToken(t, key, now), vectorVPC, "Gateway.Example.com:443"), now)
	if err != nil || r.PublicKey != publicHex(key) {
		t.Fatalf("matchKey = %+v, %v", r, err)
	}
	// A token another key signed, claiming this key.
	forged := signToken(otherKey(), claimsJSON(t, key, vectorVPC, now, time.Minute, nil))
	otherVPC := signToken(key, claimsJSON(t, key, "tenant/other", now, time.Minute, nil))
	valid, unknown := newToken(t, key, now), newToken(t, otherKey(), now)
	expired, early := newToken(t, key, now.Add(-3*time.Minute)), newToken(t, key, now.Add(2*time.Minute))
	unauthenticated, forbidden := connectip.ErrUnauthenticated, connectip.ErrForbidden
	for name, tc := range map[string]struct {
		req  AuthorizeRequest
		want error
	}{
		"key no record holds":   {request(unknown, vectorVPC, vectorHost), unauthenticated},
		"signed by another key": {request(forged, vectorVPC, vectorHost), unauthenticated},
		"token for another VPC": {request(valid, "tenant/other", vectorHost), unauthenticated},
		"key not for the VPC":   {request(otherVPC, "tenant/other", vectorHost), forbidden},
		"another gateway":       {request(valid, vectorVPC, "other.example.com"), unauthenticated},
		"no request host":       {request(valid, vectorVPC, ""), unauthenticated},
		"expired":               {request(expired, vectorVPC, vectorHost), unauthenticated},
		"not yet valid":         {request(early, vectorVPC, vectorHost), unauthenticated},
		"malformed":             {request(KeyTokenPrefix+"x.y", vectorVPC, vectorHost), unauthenticated},
	} {
		_, _, err := a.matchKey(ctx, tc.req, now)
		expectErr(t, name, err, tc.want)
	}
	if _, err := a.match(ctx, NewCredential()); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("an opaque credential matched a key-bound record: %v", err)
	}
	endpointRef := &galacticv1alpha1.MASQUEEndpointReference{Namespace: testNS, Name: "bound-endpoint"}
	t.Run("another cell's record is ignored", func(t *testing.T) {
		foreign := seededKey(8)
		writeRecord(t, e.c, &Record{Connector: KeyGrantID(publicHex(foreign), "u", cell2, endpointRef.Name),
			Cell: cell2, Revision: 1, Enabled: true, PublicKey: publicHex(foreign), Owner: "o", EndpointRef: endpointRef,
			EndpointHostname: vectorHost, EndpointRevision: 1, VPC: VPCRef{Namespace: tenantNS, Name: vpcName, UID: "u"}})
		_, _, err := a.matchKey(ctx, request(newToken(t, foreign, now), vectorVPC, vectorHost), now)
		expectErr(t, "foreign cell key", err, connectip.ErrUnauthenticated)
	})
	t.Run("the grant's endpoint hostname binds the audience", func(t *testing.T) {
		bound := seededKey(7)
		writeRecord(t, e.c, &Record{Connector: KeyGrantID(publicHex(bound), "u", testCell, endpointRef.Name), Cell: testCell,
			Revision: 1, Enabled: true, PublicKey: publicHex(bound), Owner: "o", EndpointRef: endpointRef,
			EndpointHostname: otherHost, EndpointRevision: 1,
			VPC: VPCRef{Namespace: tenantNS, Name: vpcName, UID: "u"}})
		_, _, err := a.matchKey(ctx, request(newToken(t, bound, now), vectorVPC, vectorHost), now)
		expectErr(t, "token for the request host but not the grant's endpoint", err, connectip.ErrUnauthenticated)
	})
}

// TestKeyOnEveryEndpoint authorizes one key on two endpoints of one VPC:
// each resource is Ready with its own record and /96, and a token reaches
// the record of the gateway it names.
func TestKeyOnEveryEndpoint(t *testing.T) {
	e := newKeyEnv(t)
	ctx := context.Background()
	key := vectorKey()
	other := scopedEndpoint()
	other.Name, other.Spec.Hostname = "other-endpoint", otherHost
	e.create(other)
	putFence(t, e.c, other, 0)
	first := authorizedKey("first", "cccccccc-0000-4000-8000-000000000001", publicHex(key))
	second := authorizedKey("second", "cccccccc-0000-4000-8000-000000000002", publicHex(key))
	second.Spec.EndpointRef.Name = other.Name
	e.create(first)
	e.create(second)
	for range 2 {
		e.sync()
		e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
		e.wantReason(second, metav1.ConditionTrue, ReasonAuthorized)
	}
	prefixes := []string{e.read(first).Status.Prefix, e.read(second).Status.Prefix}
	if prefixes[0] == "" || prefixes[1] == "" || prefixes[0] == prefixes[1] {
		t.Fatalf("prefixes %v, want one distinct /96 on each endpoint", prefixes)
	}
	a := &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
	now := vectorIssued
	for host, owner := range map[string]*galacticv1alpha1.MASQUEAuthorizedKey{vectorHost: first, otherHost: second} {
		token := signToken(key, claimsJSON(t, key, vectorVPC, now, time.Minute, map[string]any{claimAud: host}))
		r, _, err := a.matchKey(ctx, AuthorizeRequest{Credential: token, VPC: vectorVPC, Authority: host}, now)
		if err != nil || r.Owner != string(owner.UID) || r.EndpointHostname != host {
			t.Fatalf("matchKey for %s = %+v, %v, want the record of %s", host, r, err, owner.Name)
		}
	}
	// Revoking the key on one endpoint leaves the other authorized.
	e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
	e.sync()
	e.wantReason(first, metav1.ConditionFalse, ReasonDisabled)
	e.wantReason(second, metav1.ConditionTrue, ReasonAuthorized)
	token := newToken(t, key, now)
	_, _, err := a.matchKey(ctx, AuthorizeRequest{Credential: token, VPC: vectorVPC, Authority: vectorHost}, now)
	expectErr(t, "token for the endpoint the key was revoked on", err, connectip.ErrUnauthenticated)
}

const (
	assignedPrefix = "fd20:a1b:2c3d:20:0:1::/96"
	assignedPool   = "fd20:a1b:2c3d:20:0:2::/96"
	freePrefix     = "fd20:a1b:2c3d:20:0:6::/96"
	freePool       = "fd20:a1b:2c3d:20:0:7::/96"
)

// assign sets the ranges key's writer assigned.
func assign(key *galacticv1alpha1.MASQUEAuthorizedKey, prefix, pool string) *galacticv1alpha1.MASQUEAuthorizedKey {
	key.Spec.Prefix, key.Spec.ClientPool = prefix, pool
	return key
}

// TestAssignedRanges covers a key whose writer assigned its /96 and pool:
// the authority uses them, takes nothing from the ledger, and refuses
// ranges that are malformed, outside the VPC or already held.
func TestAssignedRanges(t *testing.T) { //nolint:gocyclo // one ordered scenario over one fake API
	e := newKeyEnv(t)
	ctx := context.Background()
	key := publicHex(vectorKey())
	first := assign(authorizedKey("first", "dddddddd-0000-4000-8000-000000000001", key), assignedPrefix, assignedPool)
	e.create(first)
	e.sync()
	e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
	r := e.record(key)
	if r == nil || r.Assigned == nil || r.Assigned.Prefix.String() != assignedPrefix ||
		r.Assigned.Pool.String() != assignedPool || e.read(first).Status.Prefix != assignedPrefix {
		t.Fatalf("record %+v, status prefix %s", r, e.read(first).Status.Prefix)
	}
	revision := r.Revision
	l, _, err := e.ctl.ledgers().Read(ctx, e.vpcUID, testCell)
	if err != nil || len(l.Entries) != 0 {
		t.Fatalf("ledger after an assigned key: %+v, %v", l, err)
	}
	a := &Authority{Client: e.c, Namespace: testNS, Provider: testProvider, Cell: testCell}
	entry, err := a.allocation(ctx, r)
	if err != nil || entry.Prefix.String() != assignedPrefix || entry.Pool.String() != assignedPool ||
		entry.Allocation == "" {
		t.Fatalf("allocation = %+v, %v", entry, err)
	}

	t.Run("a VPC without a ledger still authorizes", func(t *testing.T) {
		_, cm, err := e.ctl.ledgers().Read(ctx, e.vpcUID, testCell)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.c.Delete(ctx, cm); err != nil {
			t.Fatal(err)
		}
		e.sync()
		e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
		if cur := e.record(key); cur == nil || cur.Revision != revision {
			t.Fatalf("record without a ledger %+v", cur)
		}
		ref := VPCRef{Namespace: tenantNS, Name: vpcName, UID: e.vpcUID}
		if err := e.ctl.ledgers().Init(ctx, ref, testCell, testConnectors, testPools); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("new ranges end what the earlier ones issued", func(t *testing.T) {
		const moved = "fd20:a1b:2c3d:20:0:3::/96"
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = moved })
		e.sync()
		cur := e.record(key)
		if cur == nil || cur.Revision == revision || cur.Assigned.Prefix.String() != moved ||
			e.read(first).Status.Prefix != moved {
			t.Fatalf("record after moving the prefix %+v", cur)
		}
		moving, _ := a.allocation(ctx, cur)
		if moving.Allocation == entry.Allocation {
			t.Fatal("the allocation ID did not change with the prefix")
		}
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = assignedPrefix })
		e.sync()
		revision = e.record(key).Revision
	})
	t.Run("ranges another key holds are refused", func(t *testing.T) {
		other := scopedEndpoint()
		other.Name, other.Spec.Hostname = "other-endpoint", otherHost
		e.create(other)
		putFence(t, e.c, other, 0)
		rival := assign(authorizedKey("rival", "dddddddd-0000-4000-8000-000000000002", key),
			"fd20:a1b:2c3d:20:0:4::/96", assignedPrefix)
		rival.Spec.EndpointRef.Name = other.Name
		e.create(rival)
		for range 2 {
			e.sync()
			e.wantReason(rival, metav1.ConditionFalse, ReasonPrefixConflict)
			e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
		}
		if cur := e.record(key); cur == nil || cur.Revision != revision {
			t.Fatalf("a rival's overlap changed the holder's record: %+v", cur)
		}
		e.update(rival, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.ClientPool = "fd20:a1b:2c3d:20:0:5::/96" })
		e.sync()
		e.wantReason(rival, metav1.ConditionTrue, ReasonAuthorized)
	})
	for name, tc := range map[string]struct {
		prefix, pool, reason string
	}{
		"inside the ledger's connector range": {"fd20:a1b:2c3d:10:1:9::/96", freePool, ReasonPrefixConflict},
		"pool inside the ledger's pool range": {freePrefix, "fd20:a1b:2c3d:10:2::100/120", ReasonPrefixConflict},
		"outside the VPC":                     {"fd99:0:0:20:0:6::/96", freePool, ReasonInvalidSpec},
		"prefix overlapping its own pool":     {freePrefix, "fd20:a1b:2c3d:20::/80", ReasonInvalidSpec},
		"prefix that is not a /96":            {"fd20:a1b:2c3d:20:6::/80", freePool, ReasonInvalidSpec},
		"only one of the two":                 {freePrefix, "", ReasonInvalidSpec},
	} {
		t.Run(name, func(t *testing.T) {
			bad := assign(authorizedKey("bad", "", publicHex(seededKey(9))), tc.prefix, tc.pool)
			e.create(bad)
			e.sync()
			e.wantReason(bad, metav1.ConditionFalse, tc.reason)
			if err := e.c.Delete(ctx, e.read(bad)); err != nil {
				t.Fatal(err)
			}
			e.sync()
		})
	}
	t.Run("a deleted key's ranges are free in the same sync", func(t *testing.T) {
		gone := assign(authorizedKey("gone", "dddddddd-0000-4000-8000-000000000003", publicHex(seededKey(12))),
			freePrefix, freePool)
		e.create(gone)
		e.sync()
		e.wantReason(gone, metav1.ConditionTrue, ReasonAuthorized)
		if err := e.c.Delete(ctx, e.read(gone)); err != nil {
			t.Fatal(err)
		}
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = freePrefix })
		e.sync()
		e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix = assignedPrefix })
		e.sync()
		revision = e.record(key).Revision
	})
	t.Run("another cell's record in the namespace holds its ranges", func(t *testing.T) {
		foreign := seededKey(13)
		ref := &galacticv1alpha1.MASQUEEndpointReference{Namespace: testNS, Name: "foreign-endpoint"}
		writeRecord(t, e.c, &Record{Connector: KeyGrantID(publicHex(foreign), e.vpcUID, cell2, ref.Name), Cell: cell2,
			Revision: 1, Enabled: true, PublicKey: publicHex(foreign), Owner: "o", EndpointRef: ref,
			EndpointHostname: otherHost, EndpointRevision: 1,
			VPC:      VPCRef{Namespace: tenantNS, Name: vpcName, UID: e.vpcUID},
			Assigned: &Assignment{Prefix: netip.MustParsePrefix(freePrefix), Pool: netip.MustParsePrefix(freePool)}})
		late := assign(authorizedKey("late", "", publicHex(seededKey(14))), freePrefix, "fd20:a1b:2c3d:20:0:8::/96")
		e.create(late)
		e.sync()
		e.wantReason(late, metav1.ConditionFalse, ReasonPrefixConflict)
		if err := e.c.Delete(ctx, e.read(late)); err != nil {
			t.Fatal(err)
		}
		e.sync()
	})
	t.Run("a malformed ledger of the namespace stops no key", func(t *testing.T) {
		bad := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: "masque-ledger-broken",
			Labels: map[string]string{LabelLedger: yes}}, Data: map[string]string{ledgerKey: "{"}}
		e.create(bad)
		e.sync()
		e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
		if err := e.c.Delete(ctx, bad); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a malformed ledger of the key's VPC stops its assigned keys", func(t *testing.T) {
		for name, data := range map[string]string{"undecodable": "{", "without ranges": "{}"} {
			bad := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: LedgerName(e.vpcUID, cell2),
				Labels: map[string]string{LabelLedger: yes}}, Data: map[string]string{ledgerKey: data}}
			e.create(bad)
			fresh := assign(authorizedKey("fresh", "dddddddd-0000-4000-8000-000000000006", publicHex(seededKey(16))),
				"fd20:a1b:2c3d:20:0:b::/96", "fd20:a1b:2c3d:20:0:c::/96")
			e.create(fresh)
			e.sync()
			e.wantReason(fresh, metav1.ConditionFalse, ReasonPrefixConflict)
			if e.record(publicHex(seededKey(16))) != nil {
				t.Fatalf("%s: a key was authorized beside an unreadable ledger of its VPC", name)
			}
			// The record written before the ledger broke stays.
			e.wantReason(first, metav1.ConditionFalse, ReasonPrefixConflict)
			if cur := e.record(key); cur == nil || cur.Revision != revision {
				t.Fatalf("%s: record beside an unreadable ledger %+v", name, cur)
			}
			if err := e.c.Delete(ctx, bad); err != nil {
				t.Fatal(err)
			}
			e.sync()
			e.wantReason(fresh, metav1.ConditionTrue, ReasonAuthorized)
			e.wantReason(first, metav1.ConditionTrue, ReasonAuthorized)
			if err := e.c.Delete(ctx, e.read(fresh)); err != nil {
				t.Fatal(err)
			}
			e.sync()
		}
	})
	t.Run("a failed ledger read stops new assignments, not revocations", func(t *testing.T) {
		gone := assign(authorizedKey("leaving", "dddddddd-0000-4000-8000-000000000005", publicHex(seededKey(17))),
			"fd20:a1b:2c3d:20:0:d::/96", "fd20:a1b:2c3d:20:0:e::/96")
		e.create(gone)
		e.sync()
		e.wantReason(gone, metav1.ConditionTrue, ReasonAuthorized)
		if err := e.c.Delete(ctx, e.read(gone)); err != nil {
			t.Fatal(err)
		}
		whole := e.ctl.Client
		e.ctl.Client = interceptor.NewClient(whole.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*corev1.ConfigMapList); ok {
					return errors.New("ledgers unavailable")
				}
				return c.List(ctx, list, opts...)
			},
		})
		err := e.ctl.Sync(ctx)
		e.ctl.Client = whole
		if err == nil || !strings.Contains(err.Error(), "ledgers unavailable") {
			t.Fatalf("Sync without ledgers = %v", err)
		}
		if e.record(publicHex(seededKey(17))) != nil {
			t.Fatal("a deleted key's record outlived a sync whose ledger read failed")
		}
		if cur := e.record(key); cur == nil || cur.Revision != revision {
			t.Fatalf("a present key's record after a failed ledger read %+v", cur)
		}
	})
	t.Run("a ledger cannot be seeded over assigned ranges", func(t *testing.T) {
		ref := VPCRef{Namespace: tenantNS, Name: vpcName, UID: e.vpcUID}
		err := e.ctl.ledgers().Init(ctx, ref, cell2, netip.MustParsePrefix("fd20:a1b:2c3d:20::/80"),
			netip.MustParsePrefix("fd20:a1b:2c3d:21::/80"))
		if err == nil || !strings.Contains(err.Error(), "assigned to key") {
			t.Fatalf("Init over assigned ranges = %v", err)
		}
	})
	t.Run("retiring an assigned key needs no ledger entry", func(t *testing.T) {
		g := Grants{Client: e.c, Namespace: testNS, Cell: testCell, Now: time.Now}
		spare := assign(authorizedKey("spare", "dddddddd-0000-4000-8000-000000000004", publicHex(seededKey(15))),
			"fd20:a1b:2c3d:20:0:9::/96", "fd20:a1b:2c3d:20:0:a::/96")
		e.create(spare)
		e.sync()
		e.wantReason(spare, metav1.ConditionTrue, ReasonAuthorized)
		id := KeyGrantID(publicHex(seededKey(15)), e.vpcUID, testCell, e.endpoint.Name)
		if err := g.Retire(ctx, id); err != nil {
			t.Fatalf("Retire of an assigned key = %v", err)
		}
		if err := e.c.Delete(ctx, e.read(spare)); err != nil {
			t.Fatal(err)
		}
		e.sync()
	})
	t.Run("dropping the ranges returns to the ledger", func(t *testing.T) {
		e.update(first, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Prefix, k.Spec.ClientPool = "", "" })
		e.sync()
		cur := e.record(key)
		if cur == nil || cur.Assigned != nil || cur.Revision == revision ||
			!testConnectors.Contains(netip.MustParsePrefix(e.read(first).Status.Prefix).Addr()) {
			t.Fatalf("record %+v, status prefix %s", cur, e.read(first).Status.Prefix)
		}
	})
}

// foreignRule names the rule of a policy the authority did not write.
const foreignRule = "theirs"

// allowPrivate is a one-rule policy allowing in-VPC traffic.
func allowPrivate(name string) *galacticv1alpha1.TrafficPolicySpec {
	path := galacticv1alpha1.PathPrivate
	return &galacticv1alpha1.TrafficPolicySpec{Rules: []galacticv1alpha1.TrafficRule{{
		Name: name, Action: galacticv1alpha1.ActionAllow, Match: &galacticv1alpha1.TrafficRuleMatch{Path: &path},
	}}}
}

// TestKeyTrafficPolicy covers a key that carries traffic rules: the
// authority writes one TrafficPolicy per direction in the VPC's namespace,
// the record names them, and they follow the key.
func TestKeyTrafficPolicy(t *testing.T) { //nolint:gocyclo // one ordered scenario over one fake API
	e := newKeyEnv(t)
	ctx := context.Background()
	key := publicHex(vectorKey())
	resource := authorizedKey("ruled", "dddddddd-0000-4000-8000-00000000000a", key)
	resource.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{
		Ingress: allowPrivate("in"), Egress: allowPrivate("out")}
	e.create(resource)
	e.sync()
	e.wantReason(resource, metav1.ConditionTrue, ReasonAuthorized)
	r := e.record(key)
	policy := func(direction string) *galacticv1alpha1.TrafficPolicy {
		t.Helper()
		var p galacticv1alpha1.TrafficPolicy
		err := e.c.Get(ctx, client.ObjectKey{Namespace: tenantNS, Name: PolicyName(r.Connector, direction)}, &p)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return &p
	}
	in, out := policy(policyIngress), policy(policyEgress)
	if in == nil || out == nil || in.Spec.Rules[0].Name != "in" || out.Spec.Rules[0].Name != "out" ||
		in.Labels[LabelConnector] != r.Connector {
		t.Fatalf("policies %+v, %+v", in, out)
	}
	if r.TrafficPolicy == nil || r.TrafficPolicy.IngressPolicyRef.Name != in.Name ||
		r.TrafficPolicy.EgressPolicyRef.Name != out.Name {
		t.Fatalf("record policy %+v", r.TrafficPolicy)
	}
	revision := r.Revision

	t.Run("changed rules update the policy and keep the session", func(t *testing.T) {
		e.update(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.TrafficPolicy.Ingress = allowPrivate("in-again")
		})
		e.sync()
		if p := policy(policyIngress); p == nil || p.Spec.Rules[0].Name != "in-again" {
			t.Fatalf("ingress policy after a rule change %+v", p)
		}
		if cur := e.record(key); cur.Revision != revision {
			t.Fatalf("revision %d after a rule change, want %d", cur.Revision, revision)
		}
	})
	t.Run("a dropped direction loses its policy and ends the session", func(t *testing.T) {
		e.update(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.TrafficPolicy.Egress = nil })
		e.sync()
		cur := e.record(key)
		if policy(policyEgress) != nil || cur.TrafficPolicy == nil || cur.TrafficPolicy.EgressPolicyRef != nil ||
			cur.Revision == revision {
			t.Fatalf("after dropping egress: policy %+v, record %+v", policy(policyEgress), cur)
		}
	})
	t.Run("a policy of that name the authority did not write is left alone", func(t *testing.T) {
		other := publicHex(seededKey(21))
		id := KeyGrantID(other, e.vpcUID, testCell, e.endpoint.Name)
		foreign := &galacticv1alpha1.TrafficPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: PolicyName(id, policyIngress)},
			Spec:       *allowPrivate(foreignRule)}
		e.create(foreign)
		squatted := authorizedKey("squatted", "dddddddd-0000-4000-8000-00000000000b", other)
		squatted.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Ingress: allowPrivate("mine")}
		e.create(squatted)
		if err := e.ctl.Sync(ctx); err == nil || !strings.Contains(err.Error(), "not the authority's") {
			t.Fatalf("Sync over a foreign policy = %v", err)
		}
		if e.record(other) != nil {
			t.Fatal("a key was authorized over a policy the authority did not write")
		}
		var p galacticv1alpha1.TrafficPolicy
		if err := e.c.Get(ctx, client.ObjectKeyFromObject(foreign), &p); err != nil || p.Spec.Rules[0].Name != foreignRule {
			t.Fatalf("the foreign policy changed: %+v, %v", p, err)
		}
		if err := e.c.Delete(ctx, e.read(squatted)); err != nil {
			t.Fatal(err)
		}
		if err := e.c.Delete(ctx, foreign); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a policy carrying the authority's labels is not adopted", func(t *testing.T) {
		other := publicHex(seededKey(22))
		id := KeyGrantID(other, e.vpcUID, testCell, e.endpoint.Name)
		forged := &galacticv1alpha1.TrafficPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: PolicyName(id, policyEgress),
				Labels:      map[string]string{LabelConnector: id, LabelManagedBy: ManagedBy},
				Annotations: map[string]string{AnnotationPolicyOwner: "not-the-key"}},
			Spec: *allowPrivate(foreignRule)}
		e.create(forged)
		forgedKey := authorizedKey("forged", "dddddddd-0000-4000-8000-00000000000c", other)
		forgedKey.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Egress: allowPrivate("mine")}
		e.create(forgedKey)
		if err := e.ctl.Sync(ctx); err == nil || !strings.Contains(err.Error(), "not the authority's") {
			t.Fatalf("Sync over a labelled foreign policy = %v", err)
		}
		var p galacticv1alpha1.TrafficPolicy
		if err := e.c.Get(ctx, client.ObjectKeyFromObject(forged), &p); err != nil || p.Spec.Rules[0].Name != foreignRule ||
			e.record(other) != nil {
			t.Fatalf("the labelled foreign policy was adopted: %+v, %v, record %+v", p, err, e.record(other))
		}
		if err := e.c.Delete(ctx, e.read(forgedKey)); err != nil {
			t.Fatal(err)
		}
		if err := e.c.Delete(ctx, forged); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a policy the authority did not write cannot keep a revoked key's record", func(t *testing.T) {
		// The ingress policy is replaced by one the authority did not
		// write, and the egress one cannot be read at all.
		if err := e.c.Delete(ctx, policy(policyIngress)); err != nil {
			t.Fatal(err)
		}
		squat := &galacticv1alpha1.TrafficPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: PolicyName(r.Connector, policyIngress),
				Labels: map[string]string{LabelConnector: r.Connector, LabelManagedBy: ManagedBy}},
			Spec: *allowPrivate(foreignRule)}
		e.create(squat)
		victim := publicHex(seededKey(23))
		held := authorizedKey("held", "dddddddd-0000-4000-8000-00000000000d", victim)
		held.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Egress: allowPrivate("out")}
		e.create(held)
		// The squat stops the first key being reconciled, not the second.
		if err := e.ctl.Sync(ctx); err == nil || e.record(victim) == nil {
			t.Fatalf("Sync beside a squatted policy = %v, record %+v", err, e.record(victim))
		}
		for _, k := range []*galacticv1alpha1.MASQUEAuthorizedKey{resource, held} {
			e.update(k, func(k *galacticv1alpha1.MASQUEAuthorizedKey) { k.Spec.Enabled = false })
		}
		whole := e.ctl.Client
		e.ctl.Client = interceptor.NewClient(whole.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if _, ok := obj.(*galacticv1alpha1.TrafficPolicy); ok && strings.HasSuffix(key.Name, "-"+policyEgress) {
					return errors.New("policies unavailable")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		err := e.ctl.Sync(ctx)
		e.ctl.Client = whole
		if err != nil || e.record(key) != nil || e.record(victim) != nil {
			t.Fatalf("revoking beside foreign and unreadable policies: %v, records %+v %+v", err, e.record(key),
				e.record(victim))
		}
		if p := policy(policyIngress); p == nil || p.Spec.Rules[0].Name != foreignRule {
			t.Fatalf("the foreign policy was touched: %+v", p)
		}
		if err := e.c.Delete(ctx, squat); err != nil {
			t.Fatal(err)
		}
		if err := e.c.Delete(ctx, e.read(held)); err != nil {
			t.Fatal(err)
		}
		e.update(resource, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.Enabled = true
			k.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Ingress: allowPrivate("in")}
		})
		e.sync()
		e.wantReason(resource, metav1.ConditionTrue, ReasonAuthorized)
		r = e.record(key)
	})
	t.Run("a key without rules reads no policy", func(t *testing.T) {
		plain := authorizedKey("plain", "dddddddd-0000-4000-8000-00000000000e", publicHex(seededKey(24)))
		e.create(plain)
		whole := e.ctl.Client
		reads := 0
		e.ctl.Client = interceptor.NewClient(whole.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if _, ok := obj.(*galacticv1alpha1.TrafficPolicy); ok && !strings.Contains(key.Name, r.Connector) {
					reads++
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		err := e.ctl.Sync(ctx)
		e.ctl.Client = whole
		if err != nil || reads != 0 {
			t.Fatalf("Sync = %v with %d policy reads for a key without rules", err, reads)
		}
		e.wantReason(plain, metav1.ConditionTrue, ReasonAuthorized)
		if err := e.c.Delete(ctx, e.read(plain)); err != nil {
			t.Fatal(err)
		}
		e.sync()
	})
	t.Run("deleting the key deletes its policies", func(t *testing.T) {
		if err := e.c.Delete(ctx, e.read(resource)); err != nil {
			t.Fatal(err)
		}
		e.sync()
		if policy(policyIngress) != nil || policy(policyEgress) != nil || e.record(key) != nil {
			t.Fatal("a deleted key left a policy or its record")
		}
	})
}

// TestKeyStatusOnFailure covers the failures a sync retries. One that
// stays until an operator acts, such as a forbidden read, is reported in the
// Ready condition with a fixed message at the key's current generation, and
// leaves the prefix and status.observedGeneration as they were. One the next
// sync may not meet, such as a timeout, leaves the status alone. Either way
// the key's record stays.
func TestKeyStatusOnFailure(t *testing.T) { //nolint:gocyclo // one ordered scenario per failure over one fake API
	ctx := context.Background()
	vpcs := schema.GroupResource{Group: cloudv1alpha1.GroupVersion.Group, Resource: "vpcs"}
	policies := schema.GroupResource{Group: galacticv1alpha1.GroupVersion.Group, Resource: "trafficpolicies"}
	configMaps := corev1.Resource("configmaps")
	// through sets e's client to one that fails as fail does, until the
	// returned function restores it.
	through := func(e *keyEnv, fail interceptor.Funcs) func() {
		whole := e.ctl.Client
		e.ctl.Client = interceptor.NewClient(whole.(client.WithWatch), fail)
		return func() { e.ctl.Client = whole }
	}
	failGet := func(match func(client.Object) bool, err error) interceptor.Funcs {
		return interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey,
			obj client.Object, opts ...client.GetOption) error {
			// obj is empty until read, so match sees it under the name asked for.
			probe := obj.DeepCopyObject().(client.Object)
			probe.SetName(key.Name)
			if match(probe) {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		}}
	}
	isVPC := func(o client.Object) bool { _, ok := o.(*cloudv1alpha1.VPC); return ok }
	isPolicy := func(o client.Object) bool { _, ok := o.(*galacticv1alpha1.TrafficPolicy); return ok }
	configMap := func(prefix string) func(client.Object) bool {
		return func(o client.Object) bool {
			_, ok := o.(*corev1.ConfigMap)
			return ok && strings.HasPrefix(o.GetName(), prefix)
		}
	}
	isFence := configMap("masque-endpoint-")
	isLedger := configMap("masque-ledger-")
	failCreate := func(err error) interceptor.Funcs {
		return interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object,
			opts ...client.CreateOption) error {
			if isPolicy(obj) {
				return err
			}
			return c.Create(ctx, obj, opts...)
		}}
	}
	// wantFailure syncs twice through fail and checks that the first sync
	// reports reason with message at the key's generation, leaving the rest
	// of the status, and that the second writes nothing.
	wantFailure := func(t *testing.T, e *keyEnv, k *galacticv1alpha1.MASQUEAuthorizedKey, reason, message string,
		fail interceptor.Funcs) {
		t.Helper()
		before := e.read(k)
		restore := through(e, fail)
		defer restore()
		var version string
		for i := range 2 {
			if err := e.ctl.Sync(ctx); err == nil {
				t.Fatal("Sync reported no error for a failed key")
			}
			cur := e.read(k)
			c := meta.FindStatusCondition(cur.Status.Conditions, galacticv1alpha1.MASQUEAuthorizedKeyReadyCondition)
			if c == nil || c.Status != metav1.ConditionFalse || c.Reason != reason || c.Message != message ||
				cur.Generation == 0 || c.ObservedGeneration != cur.Generation {
				t.Fatalf("%s Ready %+v, want False %s %q at generation %d", k.Name, c, reason, message, cur.Generation)
			}
			if cur.Status.ObservedGeneration != before.Status.ObservedGeneration || cur.Status.Prefix != before.Status.Prefix {
				t.Fatalf("%s status %+v moved past %+v on a failure", k.Name, cur.Status, before.Status)
			}
			if i == 1 && cur.ResourceVersion != version {
				t.Fatalf("%s status was written again for the same failure", k.Name)
			}
			version = cur.ResourceVersion
		}
	}

	t.Run("a forbidden VPC read waits out the grace on a ready key", func(t *testing.T) {
		e := newKeyEnv(t)
		clock := time.Now()
		e.ctl.Now = func() time.Time { return clock }
		key := publicHex(seededKey(30))
		k := authorizedKey("forbidden", "eeeeeeee-0000-4000-8000-000000000001", key)
		// The fake client keeps the generation it is given and never bumps it.
		k.Generation = 1
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
		e.update(k, func(k *galacticv1alpha1.MASQUEAuthorizedKey) {
			k.Spec.Routes, k.Generation = []string{changedRoute}, 2
		})
		forbidden := failGet(isVPC, apierrors.NewForbidden(vpcs, vpcName, errors.New("no tenant binding")))
		// syncHeld syncs through forbidden and requires the status unchanged.
		syncHeld := func(when string) {
			t.Helper()
			before := e.read(k)
			restore := through(e, forbidden)
			err := e.ctl.Sync(ctx)
			restore()
			if !apierrors.IsForbidden(err) {
				t.Fatalf("%s: Sync = %v, want the forbidden read", when, err)
			}
			if cur := e.read(k); !equality.Semantic.DeepEqual(cur.Status, before.Status) {
				t.Fatalf("%s: status %+v changed within the grace", when, cur.Status)
			}
		}
		syncHeld("first sync")
		clock = clock.Add(DefaultFailureGrace - time.Second)
		syncHeld("just inside the grace")
		// A passing error between the failures leaves the grace running.
		restore := through(e, failGet(isVPC, apierrors.NewServiceUnavailable("leader changed")))
		if err := e.ctl.Sync(ctx); err == nil {
			t.Fatal("Sync reported no error for an unavailable VPC read")
		}
		restore()
		clock = clock.Add(time.Second)
		wantFailure(t, e, k, ReasonVPCUnreadable, msgVPCForbidden, forbidden)
		if e.record(key) == nil {
			t.Fatal("a VPC read failure dropped the key's record")
		}
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
		if cur := e.read(k); cur.Status.ObservedGeneration != 2 {
			t.Fatalf("observedGeneration %d after recovery, want 2", cur.Status.ObservedGeneration)
		}
		if len(e.ctl.failing) != 0 {
			t.Fatalf("recovery left failures tracked: %v", e.ctl.failing)
		}
		// The grace starts again with the next failure.
		syncHeld("first sync of a new failure")
		if err := e.c.Delete(ctx, e.read(k)); err != nil {
			t.Fatal(err)
		}
		e.sync()
		if len(e.ctl.failing) != 0 {
			t.Fatalf("a deleted key's failure is still tracked: %v", e.ctl.failing)
		}
	})
	t.Run("a retired ledger entry waits out the grace on a ready key", func(t *testing.T) {
		e := newKeyEnv(t)
		clock := time.Now()
		e.ctl.Now = func() time.Time { return clock }
		key := publicHex(seededKey(35))
		k := authorizedKey("retired", "eeeeeeee-0000-4000-8000-000000000006", key)
		k.Generation = 1
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
		connector := KeyGrantID(key, e.vpcUID, testCell, e.endpoint.Name)
		if err := e.ctl.ledgers().Retire(ctx, e.vpcUID, testCell, connector); err != nil {
			t.Fatal(err)
		}
		if err := e.ctl.Sync(ctx); err == nil {
			t.Fatal("Sync reported no error for a retired ledger entry")
		}
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
		clock = clock.Add(DefaultFailureGrace)
		wantFailure(t, e, k, ReasonAllocationFailed, msgLedgerRefused, interceptor.Funcs{})
	})
	t.Run("a forbidden endpoint read", func(t *testing.T) {
		e := newKeyEnv(t)
		k := authorizedKey("fenced", "eeeeeeee-0000-4000-8000-000000000007", publicHex(seededKey(36)))
		k.Generation = 1
		e.create(k)
		wantFailure(t, e, k, ReasonEndpointUnavailable, msgEndpointDenied,
			failGet(isFence, apierrors.NewForbidden(configMaps, "f",
				errors.New("no role"))))
	})
	t.Run("a forbidden traffic policy write", func(t *testing.T) {
		e := newKeyEnv(t)
		key := publicHex(seededKey(31))
		k := authorizedKey("unwritable", "eeeeeeee-0000-4000-8000-000000000002", key)
		k.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Egress: allowPrivate("out")}
		k.Generation = 1
		e.create(k)
		wantFailure(t, e, k, ReasonTrafficPolicyFailed, msgPolicyForbidden,
			failCreate(apierrors.NewForbidden(policies, "p", errors.New("no tenant binding"))))
		wantFailure(t, e, k, ReasonTrafficPolicyFailed, msgPolicyInvalid,
			failCreate(apierrors.NewInvalid(galacticv1alpha1.GroupVersion.WithKind("TrafficPolicy").GroupKind(), "p",
				nil)))
		if e.record(key) != nil {
			t.Fatal("a key whose policies were never written got a record")
		}
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
	})
	t.Run("a forbidden ledger write", func(t *testing.T) {
		e := newKeyEnv(t)
		k := authorizedKey("unallocated", "eeeeeeee-0000-4000-8000-000000000004", publicHex(seededKey(33)))
		k.Generation = 1
		e.create(k)
		wantFailure(t, e, k, ReasonAllocationFailed, msgLedgerDenied,
			failGet(isLedger, apierrors.NewForbidden(configMaps, "l",
				errors.New("no role"))))
	})
	t.Run("a missing ledger refuses with a fixed message", func(t *testing.T) {
		e := newKeyEnv(t)
		k := authorizedKey("ledgerless", "eeeeeeee-0000-4000-8000-000000000005", publicHex(seededKey(34)))
		e.create(k)
		restore := through(e, failGet(isLedger, apierrors.NewNotFound(configMaps,
			"l")))
		e.sync()
		restore()
		if c := e.ready(k); c == nil || c.Reason != ReasonAllocationFailed || c.Message != msgLedgerMissing {
			t.Fatalf("Ready without a ledger %+v, want %s %q", c, ReasonAllocationFailed, msgLedgerMissing)
		}
	})
	t.Run("a transient error leaves a ready key's status alone", func(t *testing.T) {
		e := newKeyEnv(t)
		key := publicHex(seededKey(32))
		k := authorizedKey("steady", "eeeeeeee-0000-4000-8000-000000000003", key)
		k.Spec.TrafficPolicy = &galacticv1alpha1.MASQUEAuthorizedKeyTrafficPolicy{Egress: allowPrivate("out")}
		k.Generation = 1
		e.create(k)
		e.sync()
		e.wantReason(k, metav1.ConditionTrue, ReasonAuthorized)
		before := e.read(k)
		for name, fail := range map[string]interceptor.Funcs{
			"VPC read unavailable":   failGet(isVPC, apierrors.NewServiceUnavailable("leader changed")),
			"VPC read timeout":       failGet(isVPC, apierrors.NewTimeoutError("slow", 1)),
			"VPC read throttled":     failGet(isVPC, apierrors.NewTooManyRequests("throttled", 1)),
			"VPC read cut":           failGet(isVPC, errors.New("connection reset by peer")),
			"policy read timeout":    failGet(isPolicy, apierrors.NewServerTimeout(policies, "get", 1)),
			"policy read internal":   failGet(isPolicy, apierrors.NewInternalError(errors.New("etcd"))),
			"VPC read unauthorized":  failGet(isVPC, apierrors.NewUnauthorized("token rotated")),
			"fence read unavailable": failGet(isFence, apierrors.NewServiceUnavailable("leader changed")),
			"ledger read conflict": failGet(isLedger,
				apierrors.NewConflict(configMaps, "l", errors.New("changed"))),
			"fence read lost":     failGet(isFence, errors.New("http2: client connection lost")),
			"ledger read unready": failGet(isLedger, errors.New("the cache is not started")),
			"endpoint list timeout": {List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
				opts ...client.ListOption) error {
				if _, ok := list.(*galacticv1alpha1.MASQUEEndpointList); ok {
					return context.DeadlineExceeded
				}
				return c.List(ctx, list, opts...)
			}},
		} {
			restore := through(e, fail)
			err := e.ctl.Sync(ctx)
			restore()
			if err == nil {
				t.Fatalf("%s: Sync reported no error", name)
			}
			if cur := e.read(k); !equality.Semantic.DeepEqual(cur.Status, before.Status) {
				t.Fatalf("%s changed the status %+v, want %+v", name, cur.Status, before.Status)
			}
			if e.record(key) == nil {
				t.Fatalf("%s dropped the key's record", name)
			}
		}
	})
}

// TestParseResolverAddresses keeps the resolver allowance to single
// addresses: an IPv6 address, bare or as a /128, and nothing wider.
func TestParseResolverAddresses(t *testing.T) {
	got, err := ParseResolverAddresses([]string{"fd53::35", "fd53::36/128", resolverRoute})
	if want := []netip.Addr{netip.MustParseAddr("fd53::35"), netip.MustParseAddr("fd53::36")}; err != nil ||
		!slices.Equal(got, want) {
		t.Fatalf("ParseResolverAddresses = %v, %v, want %v", got, err, want)
	}
	for _, bad := range []string{"::/0", "fd53::/64", "fd53::34/127", "fd53::1/64", "192.0.2.53",
		"192.0.2.53/32", "::ffff:192.0.2.53", "fe80::53%eth0", "fe80::53", "::1", "resolver"} {
		if _, err := ParseResolverAddresses([]string{bad}); err == nil {
			t.Errorf("ParseResolverAddresses accepted %q", bad)
		}
	}
}
