// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
)

const (
	testEncapNode    = "dfw-worker2"
	testEncapLocator = "2001:db8:ff01::/48"
	testEncapDerived = "2001:db8:ff01:1002::"
	// testEncapOutside is a configured source outside testEncapLocator.
	testEncapOutside = "2001:db8:ffff::1"
)

func testEncapRouter(namespace, name, node, locator string, nodeID int32) *bgpv1alpha1.BGPRouter {
	return &bgpv1alpha1.BGPRouter{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: bgpv1alpha1.BGPRouterSpec{
			TargetRef:   bgpv1alpha1.TargetRef{Kind: "Node", Name: node},
			SRv6Locator: locator,
			NodeID:      nodeID,
		},
	}
}

func testEncapReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := bgpv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func TestResolveEncapSource(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		routers    []client.Object
		want       string
		wantErr    string
	}{
		{
			name:       "configured value wins over the router",
			configured: testEncapOutside,
			routers:    []client.Object{testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002)},
			want:       testEncapOutside,
		},
		{
			name:    "derived from this node's router",
			routers: []client.Object{testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002)},
			want:    testEncapDerived,
		},
		{
			name: "other nodes' routers and routers without an identity are skipped",
			routers: []client.Object{
				testEncapRouter("galactic-system", "other", "dfw-worker3", testEncapLocator, 0x1003),
				testEncapRouter("tenant", "bare", testEncapNode, "", 0),
				testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002),
			},
			want: testEncapDerived,
		},
		{
			name: "routers targeting a non-Node object with the same name are skipped",
			routers: []client.Object{
				&bgpv1alpha1.BGPRouter{
					ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "machine"},
					Spec: bgpv1alpha1.BGPRouterSpec{
						TargetRef:   bgpv1alpha1.TargetRef{Kind: "Machine", Name: testEncapNode},
						SRv6Locator: "2001:db8:aaaa::/48",
						NodeID:      0x1002,
					},
				},
				testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002),
			},
			want: testEncapDerived,
		},
		{
			name: "a router with no target kind still matches the node",
			routers: []client.Object{
				&bgpv1alpha1.BGPRouter{
					ObjectMeta: metav1.ObjectMeta{Namespace: "galactic-system", Name: "bare-kind"},
					Spec: bgpv1alpha1.BGPRouterSpec{
						TargetRef:   bgpv1alpha1.TargetRef{Name: testEncapNode},
						SRv6Locator: testEncapLocator,
						NodeID:      0x1002,
					},
				},
			},
			want: testEncapDerived,
		},
		{
			name: "two routers agreeing on the address",
			routers: []client.Object{
				testEncapRouter("a", "r", testEncapNode, testEncapLocator, 0x1002),
				testEncapRouter("b", "r", testEncapNode, testEncapLocator, 0x1002),
			},
			want: testEncapDerived,
		},
		{
			name: "two routers disagreeing on the address",
			routers: []client.Object{
				testEncapRouter("a", "r", testEncapNode, testEncapLocator, 0x1002),
				testEncapRouter("b", "r", testEncapNode, testEncapLocator, 0x1003),
			},
			wantErr: "derive different SRv6 encapsulation sources",
		},
		{
			name:    "router with an invalid locator",
			routers: []client.Object{testEncapRouter("galactic-system", "r", testEncapNode, "2001:db8::/64", 0x1002)},
			wantErr: "must be a /48",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveEncapSource(context.Background(), testEncapReader(t, tc.routers...),
				testEncapNode, tc.configured)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveEncapSource() = %q, %v; want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveEncapSource() error: %v", err)
			}
			if got != tc.want {
				t.Errorf("resolveEncapSource() = %q, want %q", got, tc.want)
			}
		})
	}
}

// appearingReader lists nothing until its first List call has returned, then
// lists the router: a node whose BGPRouter lands after the gateway starts.
type appearingReader struct {
	client.Reader
	calls int
}

func (r *appearingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	r.calls++
	if r.calls == 1 {
		return nil
	}
	return r.Reader.List(ctx, list, opts...)
}

func TestResolveEncapSourceWaitsForRouter(t *testing.T) {
	reader := &appearingReader{
		Reader: testEncapReader(t, testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002)),
	}
	got, err := resolveEncapSource(context.Background(), reader, testEncapNode, "")
	if err != nil {
		t.Fatalf("resolveEncapSource() error: %v", err)
	}
	if got != testEncapDerived {
		t.Errorf("resolveEncapSource() = %q, want %q", got, testEncapDerived)
	}
	if reader.calls != 2 {
		t.Errorf("List called %d times, want 2", reader.calls)
	}
}

func TestResolveEncapSourceStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := resolveEncapSource(ctx, testEncapReader(t), testEncapNode, "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("resolveEncapSource() error = %v, want context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), testEncapNode) {
		t.Errorf("resolveEncapSource() error = %v, want it to name node %s", err, testEncapNode)
	}
}

// failingReader fails its first failures List calls, then lists normally: an
// API server that is briefly unreachable while the gateway starts (#797).
type failingReader struct {
	client.Reader
	failures int
	calls    int
}

var errTestAPIDown = errors.New("connection refused")

func (r *failingReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	r.calls++
	if r.calls <= r.failures {
		return errTestAPIDown
	}
	return r.Reader.List(ctx, list, opts...)
}

func TestResolveEncapSourceRetriesListError(t *testing.T) {
	reader := &failingReader{
		Reader:   testEncapReader(t, testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002)),
		failures: 1,
	}
	got, err := resolveEncapSource(context.Background(), reader, testEncapNode, "")
	if err != nil {
		t.Fatalf("resolveEncapSource() error: %v", err)
	}
	if got != testEncapDerived {
		t.Errorf("resolveEncapSource() = %q, want %q", got, testEncapDerived)
	}
	if reader.calls != 2 {
		t.Errorf("List called %d times, want 2", reader.calls)
	}
}

func TestResolveEncapSourceListErrorStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	reader := &failingReader{Reader: testEncapReader(t), failures: math.MaxInt}
	_, err := resolveEncapSource(ctx, reader, testEncapNode, "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("resolveEncapSource() error = %v, want context.DeadlineExceeded", err)
	}
	if !errors.Is(err, errTestAPIDown) {
		t.Errorf("resolveEncapSource() error = %v, want it to wrap the last list error", err)
	}
}

// TestEncapSourceIsNodeLocator covers when the gateway reports LocalDelivery:
// a derived source always names this node; a configured one only while it
// shares the Block and Node ID of this node's locator address.
func TestEncapSourceIsNodeLocator(t *testing.T) {
	router := testEncapRouter("galactic-system", "r", testEncapNode, testEncapLocator, 0x1002)
	for _, tt := range []struct {
		name       string
		configured string
		encapSrc   string
		routers    []client.Object
		want       bool
	}{
		{name: "derived", encapSrc: testEncapDerived, want: true},
		{name: "configured inside the node's locator", configured: "2001:db8:ff01:1002::7",
			encapSrc: "2001:db8:ff01:1002::7", routers: []client.Object{router}, want: true},
		{name: "configured outside the node's locator", configured: testEncapOutside,
			encapSrc: testEncapOutside, routers: []client.Object{router}, want: false},
		{name: "configured with no router yet", configured: testEncapDerived,
			encapSrc: testEncapDerived, want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := encapSourceIsNodeLocator(context.Background(), testEncapReader(t, tt.routers...),
				testEncapNode, tt.configured, tt.encapSrc)
			if got != tt.want {
				t.Errorf("encapSourceIsNodeLocator = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestNodeLocatorCheck: a false answer is asked again only once the interval
// has passed, so a router readable after startup turns local delivery on
// without a restart, and a true answer is kept without asking again.
func TestNodeLocatorCheck(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	answer, asked := false, 0
	c := &nodeLocatorCheck{
		interval: nodeLocatorRecheck,
		now:      func() time.Time { return now },
		check:    func() bool { asked++; return answer },
	}
	if c.holds() || asked != 1 {
		t.Fatalf("first answer = true or asked %d times, want false after 1", asked)
	}
	answer = true
	now = now.Add(nodeLocatorRecheck / 2)
	if c.holds() || asked != 1 {
		t.Errorf("asked again %d times before the interval passed", asked-1)
	}
	now = now.Add(nodeLocatorRecheck)
	if !c.holds() || asked != 2 {
		t.Errorf("answer after the interval = false or asked %d times, want true after 2", asked)
	}
	answer = false
	if !c.holds() || asked != 2 {
		t.Errorf("a true answer was asked again (%d) or dropped", asked)
	}
}
