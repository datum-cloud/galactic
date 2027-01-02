// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
)

const (
	testVPCName     = "prod"
	credA1          = "cred-a1"
	credToken       = "cred-token"
	testVPCUID      = "vpc-uid"
	testHolder      = "proc"
	testIncarnation = "lease-uid"
	testNS          = "edge"
	testPod         = "pod-uid-1"
	testNode        = "edge-1"
	testVPC         = "000000abc"
)

var (
	svcA = ServiceRef{Namespace: "tenant", Name: "svc-a", UID: "svc-uid-a"}
	svcB = ServiceRef{Namespace: "tenant", Name: "svc-b", UID: "svc-uid-b"}
)

// grants are the test authority's connectors, keyed by credential.
var grants = map[string]Grant{
	credA1: {Connector: "a1", Principal: "a1", VPC: testVPCName, VPCUID: testVPCUID, VPCID: testVPC, Service: svcA,
		Prefix: netip.MustParsePrefix("fd00:10:0:1:1::/96")},
	"cred-a2": {Connector: "a2", Principal: "a2", VPC: testVPCName, VPCUID: testVPCUID, VPCID: testVPC, Service: svcA,
		Prefix: netip.MustParsePrefix("fd00:10:0:1:2::/96")},
	credToken: {Connector: "token", Principal: "token", VPC: testVPCName, VPCUID: testVPCUID, VPCID: testVPC,
		Service: svcA, Prefix: netip.MustParsePrefix("fd00:10:0:1:4:1::/112"), SingleRequest: true},
	"cred-b": {Connector: "b", Principal: "b", VPC: testVPCName, VPCUID: testVPCUID, VPCID: testVPC, Service: svcB,
		Prefix: netip.MustParsePrefix("fd00:10:0:1:3::/96")},
}

// harness runs an Adapter against a fake API server. Its core stand-in
// admits and programs every attachment and accepts every claim, as
// programAttachment and acceptRoute describe, unless a test changes them.
type harness struct {
	t     *testing.T
	c     client.Client
	a     *Adapter
	clock *testClock

	mu sync.Mutex
	// now is the wall clock grants are checked against.
	now time.Time
	// hosts are the host ends of the packet devices, by device name.
	hosts map[string]*os.File
	// openErr fails OpenDevice.
	openErr error
	// finalizeAttachments gives every EdgeAttachment the adapter requests a
	// finalizer, so a deleted one lingers as Terminating, as core's does
	// until its node releases it.
	finalizeAttachments bool
	// programAttachment sets an attachment's status as core and its node
	// would; nil leaves it untouched.
	programAttachment func(*galacticv1alpha1.EdgeAttachment)
	// acceptRoute sets a route's status as core would; nil leaves it
	// untouched.
	acceptRoute func(*galacticv1alpha1.EdgeRoute)
	// leaseEpoch is the epoch of the lease start gives the adapter; zero
	// means 3.
	leaseEpoch uint64
	// calls records claim releases, attachment deletes, lease releases and
	// grant retirements in order.
	calls []string
	// refresh answers Refresh; nil renews the grant for another hour.
	refresh func(Grant) (Grant, error)
	// authorize, when set, runs before each Authorize and fails it with
	// its error.
	authorize func(context.Context) error
	// retired holds the connectors whose grants were retired.
	retired map[string]bool
	// retireErr, when set, fails every Retire after recording it.
	retireErr error
	// onRetire, when set, runs inside each Retire, before it answers.
	onRetire func(Grant)
	// staleAuthorize makes Authorize answer retired connectors as the
	// authority does when it renewed the authorization before the
	// retirement landed.
	staleAuthorize bool
	// successors counts the authorizations issued after a retirement, per
	// connector: Authorize names the latest in the grant it returns.
	successors map[string]int
	// grace is Config.RetireGrace; zero retires at once, as most tests
	// expect. With it set the adapter's grace timers run on timers.
	grace  time.Duration
	timers fakeTimers
	// retry is cfg.Retry of the adapter start creates; zero means 2 ms.
	retry time.Duration
	// coreMu serializes core passes with setCore.
	coreMu sync.Mutex
	// beforeStart, when set, runs on the adapter before it starts.
	beforeStart func(*Adapter)
	// stallRoutes, while set, holds every EdgeRoute create and update until
	// it is closed or the call's context ends. Reads are not held.
	stallRoutes chan struct{}
	// stalled counts the EdgeRoute calls stallRoutes has held, by verb and
	// route name, such as "create/" + name.
	stalled map[string]int
	// onRoute, when set, makes each EdgeRoute read, create, update and delete
	// of the adapter: call makes the call it replaces.
	onRoute func(verb, name string, call func() error) error
	// beforeDelete, when set, runs once before the adapter's next delete of an
	// EdgeRoute.
	beforeDelete func()
}

// routeCall makes call through onRoute, when that is set and obj is an
// EdgeRoute.
func (h *harness) routeCall(verb string, obj client.Object, name string, call func() error) error {
	h.mu.Lock()
	on := h.onRoute
	h.mu.Unlock()
	if _, ok := obj.(*galacticv1alpha1.EdgeRoute); !ok || on == nil {
		return call()
	}
	return on(verb, name, call)
}

func (h *harness) setOnRoute(f func(verb, name string, call func() error) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onRoute = f
}

// routeWrite holds an EdgeRoute verb call on the route named name while
// stallRoutes is set. It returns the call's context error if that ends
// first.
func (h *harness) routeWrite(ctx context.Context, verb string, obj client.Object) error {
	if _, ok := obj.(*galacticv1alpha1.EdgeRoute); !ok {
		return nil
	}
	h.mu.Lock()
	gate := h.stallRoutes
	if gate != nil {
		h.stalled[verb+"/"+obj.GetName()]++
	}
	h.mu.Unlock()
	if gate == nil {
		return nil
	}
	select {
	case <-gate:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *harness) record(call string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, call)
}

// leaseStore is the instance's lease record, held by the harness's process.
// It records a release in the harness's calls.
type leaseStore struct {
	h *harness
	r claim.Record
}

func (s *leaseStore) Get(context.Context, string) (claim.Record, error) { return s.r, nil }

func (s *leaseStore) Create(context.Context, claim.Record) (claim.Record, error) {
	return claim.Record{}, claim.ErrConflict
}

func (s *leaseStore) Update(_ context.Context, r claim.Record) (claim.Record, error) {
	if r.Released {
		s.h.record("lease released")
	}
	s.r = r
	return r, nil
}

type testClock struct {
	mu  sync.Mutex
	now time.Duration
}

func (c *testClock) read() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += d
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	scheme := runtime.NewScheme()
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	h := &harness{
		t: t, clock: &testClock{now: time.Hour}, now: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC),
		hosts: map[string]*os.File{},
	}
	// The fake API server assigns no UIDs; the adapter pins them.
	h.c = fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&galacticv1alpha1.EdgeAttachment{}, &galacticv1alpha1.EdgeRoute{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object,
				opts ...client.CreateOption) error {
				if err := h.routeWrite(ctx, "create", obj); err != nil {
					return err
				}
				obj.SetUID(types.UID(rand.Text()))
				if _, ok := obj.(*galacticv1alpha1.EdgeAttachment); ok && h.finalizeAttachments {
					obj.SetFinalizers([]string{galacticv1alpha1.EdgeAttachmentFinalizer})
				}
				return h.routeCall("create", obj, obj.GetName(), func() error { return c.Create(ctx, obj, opts...) })
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object,
				opts ...client.UpdateOption) error {
				if err := h.routeWrite(ctx, "update", obj); err != nil {
					return err
				}
				err := h.routeCall("update", obj, obj.GetName(), func() error { return c.Update(ctx, obj, opts...) })
				if rt, ok := obj.(*galacticv1alpha1.EdgeRoute); ok && err == nil && rt.Spec.Claim != nil &&
					rt.Spec.Claim.Released {
					h.record("claim released")
				}
				return err
			},
			// The fake API server ignores a delete's preconditions; this
			// enforces them as the real one does.
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object,
				opts ...client.DeleteOption) error {
				if _, ok := obj.(*galacticv1alpha1.EdgeRoute); ok && h.beforeDelete != nil {
					f := h.beforeDelete
					h.beforeDelete = nil
					f()
				}
				do := &client.DeleteOptions{}
				do.ApplyOptions(opts)
				if do.Preconditions != nil && do.Preconditions.UID != nil {
					cur := obj.DeepCopyObject().(client.Object)
					if err := c.Get(ctx, client.ObjectKeyFromObject(obj), cur); err != nil {
						return err
					}
					if v := do.Preconditions.ResourceVersion; cur.GetUID() != *do.Preconditions.UID ||
						v != nil && *v != cur.GetResourceVersion() {
						return apierrors.NewConflict(schema.GroupResource{}, obj.GetName(),
							errors.New("precondition failed"))
					}
				}
				err := h.routeCall("delete", obj, obj.GetName(), func() error { return c.Delete(ctx, obj, opts...) })
				if _, ok := obj.(*galacticv1alpha1.EdgeAttachment); ok && err == nil {
					h.record("attachment deleted")
				}
				return err
			},
		}).Build()
	h.programAttachment = h.programmed
	h.acceptRoute = h.accepted
	return h
}

// start creates the adapter, registers its instance and gives it a lease.
func (h *harness) start() {
	h.t.Helper()
	a, err := New(Config{
		Client: h.c, Provider: coreProvider, Authorizer: h, OpenDevice: h.open,
		Pod:         Pod{Namespace: testNS, Name: "masque-0", UID: testPod, Node: testNode, BootID: "boot"},
		RetireGrace: cmp.Or(h.grace, -time.Second),
		Claims: &claim.Instance{ID: testHolder, Clock: h.clock.read, Store: &leaseStore{h: h, r: claim.Record{
			Key: provider.InstanceName(testPod), Holder: testHolder, Incarnation: testIncarnation, Epoch: h.epoch(),
			Version: "1"}}}, Now: h.wall,
		Retry: cmp.Or(h.retry, 2*time.Millisecond), Prepare: 2 * time.Second, Idle: time.Minute,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if h.grace > 0 {
		a.after = h.timers.after
	}
	if h.beforeStart != nil {
		h.beforeStart(a)
	}
	if err := a.Start(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	a.setLease(&claim.Lease{Key: provider.InstanceName(testPod), Holder: testHolder, Epoch: h.epoch(),
		Incarnation: testIncarnation, Deadline: h.clock.read() + time.Hour})
	h.a = a
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			h.core()
			time.Sleep(time.Millisecond)
		}
	}()
	h.t.Cleanup(func() {
		untrack(a)
		cancel()
		<-done
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, f := range h.hosts {
			_ = f.Close()
		}
	})
}

func (h *harness) epoch() uint64 {
	if h.leaseEpoch == 0 {
		return 3
	}
	return h.leaseEpoch
}

func (h *harness) wall() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

// Authorize implements Authorizer from grants, with grants expiring an
// hour after the harness's wall clock.
func (h *harness) Authorize(ctx context.Context, credential, vpc string) (Grant, error) {
	if h.authorize != nil {
		if err := h.authorize(ctx); err != nil {
			return Grant{}, err
		}
	}
	g, ok := grants[credential]
	if !ok {
		return Grant{}, connectip.ErrUnauthenticated
	}
	if g.VPC != vpc {
		return Grant{}, connectip.ErrForbidden
	}
	h.mu.Lock()
	retired := h.retired[g.Connector] && !h.staleAuthorize
	h.mu.Unlock()
	if retired {
		return Grant{}, connectip.ErrForbidden
	}
	g.NotAfter = h.wall().Add(time.Hour)
	h.mu.Lock()
	if n := h.successors[g.Connector]; n > 0 {
		g.Authorization = fmt.Sprintf("successor-%d", n)
	}
	h.mu.Unlock()
	return g, nil
}

// issueSuccessor makes the authority issue connector a new authorization
// after it retired the last, as it does once core releases the connector.
func (h *harness) issueSuccessor(connector string) { //nolint:unparam // the tests share one connector
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.retired, connector)
	if h.successors == nil {
		h.successors = map[string]int{}
	}
	h.successors[connector]++
}

// Refresh implements Authorizer with h.refresh, refusing retired grants.
func (h *harness) Refresh(_ context.Context, g Grant) (Grant, error) {
	h.mu.Lock()
	refresh, retired := h.refresh, h.retired[g.Connector]
	h.mu.Unlock()
	switch {
	case retired:
		return Grant{}, connectip.ErrForbidden
	case refresh != nil:
		return refresh(g)
	}
	g.NotAfter = h.wall().Add(time.Hour)
	return g, nil
}

// Retire implements Authorizer and records the retirement.
func (h *harness) Retire(_ context.Context, g Grant) error {
	h.record("retired " + g.Connector)
	h.mu.Lock()
	hook := h.onRetire
	h.mu.Unlock()
	if hook != nil {
		hook(g)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.retireErr != nil {
		return h.retireErr
	}
	if h.retired == nil {
		h.retired = map[string]bool{}
	}
	h.retired[g.Connector] = true
	return nil
}

// open returns one end of a nonblocking packet socket pair as the device
// and keeps the other end as the device's host side.
func (h *harness) open(name string) (*os.File, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.openErr != nil {
		return nil, h.openErr
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if old := h.hosts[name]; old != nil {
		_ = old.Close()
	}
	h.hosts[name] = os.NewFile(uintptr(fds[1]), name+"-host")
	return os.NewFile(uintptr(fds[0]), name), nil
}

func (h *harness) host(name string) *os.File {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hosts[name]
}

// programmed is the status core and galactic-edge give an admitted,
// programmed PacketAccess attachment.
func (h *harness) programmed(att *galacticv1alpha1.EdgeAttachment) {
	att.Status.NodeName, att.Status.VPC, att.Status.Address = testNode, testVPC, "fd00:10:0:e::1"
	att.Status.HostLink, att.Status.PacketDevice = "eh0", deviceName(att)
	for _, c := range []string{galacticv1alpha1.EdgeAttachmentAdmitted, galacticv1alpha1.EdgeAttachmentAllocated,
		galacticv1alpha1.EdgeAttachmentProgrammed} {
		meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue,
			Reason: c})
	}
}

func deviceName(att *galacticv1alpha1.EdgeAttachment) string {
	return "et-" + att.Spec.ServiceRef.Name
}

// accepted is the status core gives a route whose claim it accepts.
func (h *harness) accepted(rt *galacticv1alpha1.EdgeRoute) {
	cl := rt.Spec.Claim
	if cl == nil || cl.Released {
		return
	}
	var att galacticv1alpha1.EdgeAttachment
	if err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: cl.Attachment}, &att); err != nil {
		return
	}
	rt.Status.Accepted = &galacticv1alpha1.EdgeRouteHolder{Epoch: cl.Epoch, Attachment: cl.Attachment,
		AttachmentUID: string(att.UID), Instance: cl.HolderInstance, InstanceIncarnation: testIncarnation,
		InstanceEpoch: cl.InstanceEpoch, Node: testNode}
	for _, c := range []string{galacticv1alpha1.EdgeRouteAccepted, galacticv1alpha1.EdgeRoutePublished} {
		meta.SetStatusCondition(&rt.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue, Reason: c})
	}
}

// core applies programAttachment and acceptRoute once to every object.
func (h *harness) core() {
	ctx := context.Background()
	// A pass holds coreMu from reading what to apply to its last write, so
	// setCore returns only when no pass still applies the old behaviour.
	h.coreMu.Lock()
	defer h.coreMu.Unlock()
	h.mu.Lock()
	program, accept := h.programAttachment, h.acceptRoute
	h.mu.Unlock()
	var atts galacticv1alpha1.EdgeAttachmentList
	if err := h.c.List(ctx, &atts); err == nil && program != nil {
		for i := range atts.Items {
			att := &atts.Items[i]
			if meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentAdmitted) != nil {
				continue
			}
			program(att)
			_ = h.c.Status().Update(ctx, att)
		}
	}
	var routes galacticv1alpha1.EdgeRouteList
	if err := h.c.List(ctx, &routes); err == nil && accept != nil {
		for i := range routes.Items {
			rt := &routes.Items[i]
			if rt.Spec.Claim == nil || (rt.Status.Accepted != nil && rt.Status.Accepted.Epoch == rt.Spec.Claim.Epoch) {
				continue
			}
			accept(rt)
			_ = h.c.Status().Update(ctx, rt)
		}
	}
}

func (h *harness) setCore(program func(*galacticv1alpha1.EdgeAttachment), accept func(*galacticv1alpha1.EdgeRoute)) {
	h.coreMu.Lock()
	defer h.coreMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.programAttachment, h.acceptRoute = program, accept
}

func (h *harness) admit(credential string) connectip.Lease {
	h.t.Helper()
	l, err := h.a.Admit(context.Background(), credential, testVPCName)
	if err != nil {
		h.t.Fatalf("admit %s: %v", credential, err)
	}
	return l
}

func (h *harness) attachment(svc ServiceRef) *galacticv1alpha1.EdgeAttachment {
	h.t.Helper()
	var att galacticv1alpha1.EdgeAttachment
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS,
		Name: provider.AttachmentName(svc.UID, testPod)}, &att)
	if err != nil {
		h.t.Fatalf("read attachment of %s: %v", svc.Name, err)
	}
	return &att
}

func (h *harness) route(credential string) *galacticv1alpha1.EdgeRoute {
	h.t.Helper()
	g := grants[credential]
	var rt galacticv1alpha1.EdgeRoute
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS,
		Name: provider.RouteName(g.VPCUID, g.Prefix)}, &rt)
	if err != nil {
		h.t.Fatalf("read route of %s: %v", credential, err)
	}
	return &rt
}

func ready(att *galacticv1alpha1.EdgeAttachment) metav1.ConditionStatus {
	c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady)
	if c == nil {
		return ""
	}
	return c.Status
}

// packet is an IPv6 packet to dst.
func packet(dst string) []byte {
	p := make([]byte, 48)
	p[0] = 0x60
	p[6] = 59
	p[7] = 64
	src := netip.MustParseAddr("fd00:10::5").As16()
	copy(p[8:24], src[:])
	d := netip.MustParseAddr(dst).As16()
	copy(p[24:40], d[:])
	return p
}

// expectRead waits for s to read a packet to dst.
func expectRead(t *testing.T, s connectip.BackendSession, dst string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	buf := make([]byte, 1500)
	n, err := s.ReadPacket(ctx, buf)
	if err != nil {
		t.Fatalf("read packet to %s: %v", dst, err)
	}
	if got := netip.AddrFrom16([16]byte(buf[24:40])); n != 48 || got != netip.MustParseAddr(dst) {
		t.Fatalf("read %d bytes to %s, want a packet to %s", n, got, dst)
	}
}

func expectDone(t *testing.T, l connectip.Lease, what string) {
	t.Helper()
	select {
	case <-l.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not end the request", what)
	}
}

func expectLive(t *testing.T, l connectip.Lease, what string) {
	t.Helper()
	select {
	case <-l.Done():
		t.Fatalf("%s ended the request", what)
	default:
	}
}

func TestAdmitServesProgrammedAttachment(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()

	info := l.Info()
	att, rt := h.attachment(svcA), h.route(credA1)
	if info.Attachment != att.Name || info.Claim != rt.Name || info.Epoch != uint64(rt.Spec.Claim.Epoch) ||
		info.Connector != "a1" || info.VPC != "prod" || info.Prefix != grants[credA1].Prefix {
		t.Fatalf("session info %+v does not name attachment %s and route %s", info, att.Name, rt.Name)
	}
	if ready(att) != metav1.ConditionTrue {
		t.Fatalf("attachment Ready = %q, want True", ready(att))
	}
	want := []galacticv1alpha1.EdgeCapability{{Name: PacketAccess, Version: "v1"}}
	if att.Spec.ContractVersion != ContractVersion || len(att.Spec.Capabilities) != 1 ||
		att.Spec.Capabilities[0] != want[0] {
		t.Fatalf("attachment requests %s %v, want %s %v", att.Spec.ContractVersion, att.Spec.Capabilities,
			ContractVersion, want)
	}
	cl := rt.Spec.Claim
	if cl.Attachment != att.Name || cl.HolderPodUID != testPod || cl.InstanceEpoch != 3 {
		t.Fatalf("route claim %+v, want attachment %s of pod %s at lease epoch 3", cl, att.Name, testPod)
	}

	s, err := h.a.Open(context.Background(), info)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	host := h.host(deviceName(att))
	if _, err := host.Write(packet("fd00:10:0:1:1::9")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, s, "fd00:10:0:1:1::9")
	if err := s.WritePacket(packet("fd00:10::5")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	_ = host.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := host.Read(buf); err != nil || n != 48 {
		t.Fatalf("device received %d bytes, %v; want the client's packet", n, err)
	}
}

// notProgrammed admits an attachment and has galactic-edge report it not
// programmed for reason.
func notProgrammed(reason string) func(*galacticv1alpha1.EdgeAttachment) {
	return func(att *galacticv1alpha1.EdgeAttachment) {
		meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
			Type: galacticv1alpha1.EdgeAttachmentAdmitted, Status: metav1.ConditionTrue, Reason: "Admitted"})
		meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
			Type: galacticv1alpha1.EdgeAttachmentProgrammed, Status: metav1.ConditionFalse, Reason: reason,
			Message: "refused by galactic-edge"})
	}
}

func TestAdmitFailsClosed(t *testing.T) {
	refuse := func(reason string) func(*galacticv1alpha1.EdgeAttachment) {
		return func(att *galacticv1alpha1.EdgeAttachment) {
			meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
				Type: galacticv1alpha1.EdgeAttachmentAdmitted, Status: metav1.ConditionFalse, Reason: reason,
				Message: "refused by core"})
		}
	}
	for _, tc := range []struct {
		name       string
		credential string
		vpc        string
		program    func(h *harness) func(*galacticv1alpha1.EdgeAttachment)
		openErr    error
		noLease    bool
		want       error
		wantText   string
		// wantReady is the attachment's Ready status afterwards, or "" when
		// the adapter must not report it at all.
		wantReady metav1.ConditionStatus
	}{
		{name: "unknown credential", credential: "nope", want: connectip.ErrUnauthenticated},
		{name: "other VPC", credential: credA1, vpc: "staging", want: connectip.ErrForbidden},
		{name: "unsupported capability", credential: credA1, want: ErrUnavailable,
			wantText: "UnsupportedCapability",
			program: func(*harness) func(*galacticv1alpha1.EdgeAttachment) {
				return refuse("UnsupportedCapability")
			}},
		{name: "unauthorized service", credential: credA1, want: ErrUnavailable, wantText: "ServiceNotGranted",
			program: func(*harness) func(*galacticv1alpha1.EdgeAttachment) { return refuse("ServiceNotGranted") }},
		{name: "attachment in another VPC", credential: credA1, want: ErrUnavailable, wantText: "not the grant's",
			wantReady: metav1.ConditionFalse,
			program: func(h *harness) func(*galacticv1alpha1.EdgeAttachment) {
				return func(att *galacticv1alpha1.EdgeAttachment) {
					h.programmed(att)
					att.Status.VPC = "000000xyz"
				}
			}},
		{name: "attachment on another node", credential: credA1, want: ErrUnavailable, wantText: "on node",
			wantReady: metav1.ConditionFalse,
			program: func(h *harness) func(*galacticv1alpha1.EdgeAttachment) {
				return func(att *galacticv1alpha1.EdgeAttachment) {
					h.programmed(att)
					att.Status.NodeName = "edge-2"
				}
			}},
		{name: "no packet device", credential: credA1, want: ErrUnavailable, wantText: "without a packet device",
			wantReady: metav1.ConditionFalse,
			program: func(h *harness) func(*galacticv1alpha1.EdgeAttachment) {
				return func(att *galacticv1alpha1.EdgeAttachment) {
					h.programmed(att)
					att.Status.PacketDevice = ""
				}
			}},
		{name: "packet device unavailable", credential: credA1, want: ErrUnavailable, wantText: "open packet device",
			openErr: unix.ENODEV, wantReady: metav1.ConditionFalse},
		{name: "draining", credential: credA1, want: ErrUnavailable, wantText: "draining",
			program: func(h *harness) func(*galacticv1alpha1.EdgeAttachment) {
				return func(att *galacticv1alpha1.EdgeAttachment) {
					h.programmed(att)
					meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
						Type: galacticv1alpha1.EdgeAttachmentDraining, Status: metav1.ConditionTrue, Reason: "Draining"})
				}
			}},
		{name: "never programmed", credential: credA1, want: ErrUnavailable, wantText: "program attachment",
			program: func(*harness) func(*galacticv1alpha1.EdgeAttachment) {
				return func(att *galacticv1alpha1.EdgeAttachment) {
					meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
						Type: galacticv1alpha1.EdgeAttachmentAdmitted, Status: metav1.ConditionTrue, Reason: "Admitted"})
				}
			}},
		{name: "host VRF missing", credential: credA1, want: ErrUnavailable,
			wantText: galacticv1alpha1.EdgeAttachmentReasonHostVRFMissing,
			program: func(*harness) func(*galacticv1alpha1.EdgeAttachment) {
				return notProgrammed(galacticv1alpha1.EdgeAttachmentReasonHostVRFMissing)
			}},
		{name: "MTU exceeds underlay", credential: credA1, want: ErrUnavailable,
			wantText: galacticv1alpha1.EdgeAttachmentReasonMTUExceedsUnderlay,
			program: func(*harness) func(*galacticv1alpha1.EdgeAttachment) {
				return notProgrammed(galacticv1alpha1.EdgeAttachmentReasonMTUExceedsUnderlay)
			}},
		{name: "no lease", credential: credA1, noLease: true, want: ErrUnavailable, wantText: "no lease"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.finalizeAttachments = true
			if tc.program != nil {
				h.programAttachment = tc.program(h)
			}
			h.openErr = tc.openErr
			h.start()
			h.a.cfg.Prepare = 200 * time.Millisecond
			if tc.noLease {
				h.a.setLease(nil)
			}
			vpc := tc.vpc
			if vpc == "" {
				vpc = testVPCName
			}
			l, err := h.a.Admit(context.Background(), tc.credential, vpc)
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("Admit = %v, %v; want %v containing %q", l, err, tc.want, tc.wantText)
			}
			var routes galacticv1alpha1.EdgeRouteList
			if err := h.c.List(context.Background(), &routes); err != nil {
				t.Fatal(err)
			}
			if len(routes.Items) != 0 {
				t.Fatalf("a refused request claimed route %s", routes.Items[0].Name)
			}
			if !errors.Is(tc.want, ErrUnavailable) || tc.noLease {
				return
			}
			// The refused request created the attachment, so it is deleted and
			// lingers as Terminating, reporting the Ready state of the refusal.
			att := h.attachment(svcA)
			if got := ready(att); got != tc.wantReady {
				t.Fatalf("attachment Ready = %q, want %q", got, tc.wantReady)
			}
			if att.DeletionTimestamp == nil {
				t.Fatal("the refused request's attachment was not deleted")
			}
		})
	}
}

// releasingAuthorizer is the harness's Authorizer, also told of the grants
// that were never admitted.
type releasingAuthorizer struct {
	*harness
	mu       sync.Mutex
	released []string
}

func (r *releasingAuthorizer) Release(_ context.Context, g Grant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.released = append(r.released, g.Connector)
	return nil
}

func (r *releasingAuthorizer) releases() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.released)
}

// TestAFailedAdmissionReleasesItsGrant checks that an Authorizer that
// implements Releaser is told once of a grant it issued that was never
// admitted, and never of one that was.
func TestAFailedAdmissionReleasesItsGrant(t *testing.T) {
	h := newHarness(t)
	h.start()
	r := &releasingAuthorizer{harness: h}
	h.a.cfg.Authorizer = r
	h.a.setLease(nil)
	if _, err := h.a.Admit(context.Background(), credA1, testVPCName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Admit with no lease: %v, want unavailable", err)
	}
	if got := r.releases(); !slices.Equal(got, []string{"a1"}) {
		t.Fatalf("released %q, want the refused request's grant once", got)
	}
	if _, err := h.a.Admit(context.Background(), "nope", testVPCName); !errors.Is(err, connectip.ErrUnauthenticated) {
		t.Fatalf("Admit with an unknown credential: %v, want unauthenticated", err)
	}
	if got := r.releases(); len(got) != 1 {
		t.Fatalf("released %q, want nothing more for a credential Authorize refused", got)
	}
}

func TestASuccessfulAdmissionReleasesNothing(t *testing.T) {
	h := newHarness(t)
	h.start()
	r := &releasingAuthorizer{harness: h}
	h.a.cfg.Authorizer = r
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
	if got := r.releases(); len(got) != 0 {
		t.Fatalf("released %q after a successful admission", got)
	}
}

func TestInvalidGrantFailsClosed(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	for name, mutate := range map[string]func(*Grant){
		"expired":         func(g *Grant) { g.NotAfter = now },
		"other VPC":       func(g *Grant) { g.VPC = "staging" },
		"no service UID":  func(g *Grant) { g.Service.UID = "" },
		"no VPC ID":       func(g *Grant) { g.VPCID = "" },
		"not a /96":       func(g *Grant) { g.Prefix = netip.MustParsePrefix("fd00:10:0:1::/64") },
		"unmasked":        func(g *Grant) { g.Prefix = netip.MustParsePrefix("fd00:10:0:1:1::1/96") },
		"IPv4":            func(g *Grant) { g.Prefix = netip.MustParsePrefix("10.0.0.0/8") },
		"unmasked route":  func(g *Grant) { g.Routes = []netip.Prefix{netip.MustParsePrefix("fd00:10::1/48")} },
		"no connector id": func(g *Grant) { g.Connector = "" },
	} {
		t.Run(name, func(t *testing.T) {
			g := grants[credA1]
			g.NotAfter = now.Add(time.Hour)
			mutate(&g)
			if err := g.validate("prod", now); err == nil {
				t.Fatalf("grant %+v validated", g)
			}
		})
	}
}

// TestSharedAttachment admits two connectors of one service, which share
// its attachment and device, and checks that ending one request leaves the
// other's device, route claim and packet stream intact.
func TestSharedAttachment(t *testing.T) {
	h := newHarness(t)
	h.start()
	l1, l2 := h.admit(credA1), h.admit("cred-a2")
	defer func() { _ = l2.Close() }()
	if l1.Info().Attachment != l2.Info().Attachment {
		t.Fatalf("connectors of one service use attachments %s and %s", l1.Info().Attachment, l2.Info().Attachment)
	}
	s1, err := h.a.Open(context.Background(), l1.Info())
	if err != nil {
		t.Fatal(err)
	}
	s2, err := h.a.Open(context.Background(), l2.Info())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	host := h.host(deviceName(h.attachment(svcA)))
	for _, dst := range []string{"fd00:10:0:1:1::9", "fd00:10:0:1:2::9"} {
		if _, err := host.Write(packet(dst)); err != nil {
			t.Fatal(err)
		}
	}
	expectRead(t, s1, "fd00:10:0:1:1::9")
	expectRead(t, s2, "fd00:10:0:1:2::9")

	// The transport ends the first request: packet path first, then lease.
	_ = s1.Close()
	_ = l1.Close()
	expectLive(t, l2, "closing another connector's request")
	if !h.route(credA1).Spec.Claim.Released {
		t.Fatal("the ended connector's claim was not released")
	}
	if h.route("cred-a2").Spec.Claim.Released {
		t.Fatal("ending one connector released another's claim")
	}
	att := h.attachment(svcA)
	if att.DeletionTimestamp != nil || ready(att) != metav1.ConditionTrue {
		t.Fatal("ending one request took the shared attachment out of service")
	}
	if _, err := host.Write(packet("fd00:10:0:1:2::a")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, s2, "fd00:10:0:1:2::a")
	if err := s2.WritePacket(packet("fd00:10::5")); err != nil {
		t.Fatalf("the remaining request cannot write: %v", err)
	}
}

// serve stands in for a transport: once l ends, it closes the request's
// packet path p, if any, and then l, as the CONNECT-IP server does.
func serve(l connectip.Lease, p connectip.BackendSession) {
	go func() {
		<-l.Done()
		if p != nil {
			_ = p.Close()
		}
		_ = l.Close()
	}()
}

// TestReplaceRequest admits a second request of a connector whose first is
// open: the first stops forwarding and closes before the second is
// registered, the route claim and attachment stay held across the handoff,
// a packet queued for the first is discarded, and the first's late Close
// leaves the second intact.
func TestReplaceRequest(t *testing.T) {
	h := newHarness(t)
	h.start()
	l1 := h.admit(credA1)
	s1, err := h.a.Open(context.Background(), l1.Info())
	if err != nil {
		t.Fatal(err)
	}
	serve(l1, s1)
	attUID, epoch := h.attachment(svcA).UID, h.route(credA1).Spec.Claim.Epoch
	dev := h.host(deviceName(h.attachment(svcA)))
	if _, err := dev.Write(packet("fd00:10:0:1:1::7")); err != nil {
		t.Fatal(err)
	}
	// Let the device reader queue the packet for the first request. If it
	// has not, the packet reaches the replacement and the check below fails.
	time.Sleep(50 * time.Millisecond)

	l2 := h.admit(credA1)
	defer func() { _ = l2.Close() }()
	expectDone(t, l1, "the replacement")
	select {
	case <-l1.(*session).closed:
	default:
		t.Fatal("the replacement was registered before the first request closed")
	}
	if err := s1.WritePacket(packet("fd00:10::5")); !errors.Is(err, errStopped) {
		t.Fatalf("the replaced request's WritePacket = %v, want %v", err, errStopped)
	}
	if l2.Info().ID <= l1.Info().ID {
		t.Fatalf("the replacement has request ID %d, not after %d", l2.Info().ID, l1.Info().ID)
	}
	rt := h.route(credA1)
	if rt.Spec.Claim.Released || rt.Spec.Claim.Epoch != epoch || l2.Info().Epoch != uint64(epoch) {
		t.Fatalf("claim after the replacement: %+v, want epoch %d held throughout", rt.Spec.Claim, epoch)
	}
	if got := h.attachment(svcA).UID; got != attUID {
		t.Fatal("the replacement requested a new attachment")
	}
	s2, err := h.a.Open(context.Background(), l2.Info())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if _, err := dev.Write(packet("fd00:10:0:1:1::8")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, s2, "fd00:10:0:1:1::8")

	_ = l1.Close()
	_ = s1.Close()
	expectLive(t, l2, "the replaced request's late Close")
	if h.route(credA1).Spec.Claim.Released {
		t.Fatal("the replaced request's late Close released the replacement's claim")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.calls) != 0 {
		t.Fatalf("the replacement did %q, want nothing released or retired", h.calls)
	}
}

// TestReplacementFailingPathProbe admits an HTTP/2 request of a connector,
// then an HTTP/3 request of the same connector whose path probe fails, as
// when a client that fell back to HTTP/2 retries HTTP/3 over a path that
// cannot carry MinInnerMTU. The HTTP/3 request is refused with
// connectip.ErrPathMTU, and the HTTP/2 request keeps its claim and keeps
// forwarding. A later request whose probe passes sees the first request
// still open when it probes, and then replaces it.
func TestReplacementFailingPathProbe(t *testing.T) {
	h := newHarness(t)
	h.start()
	h2ctx := connectip.WithTransport(context.Background(), "h2")
	l1, err := h.a.Admit(h2ctx, credA1, testVPCName)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := h.a.Open(context.Background(), l1.Info())
	if err != nil {
		t.Fatal(err)
	}
	serve(l1, s1)
	epoch := h.route(credA1).Spec.Claim.Epoch
	dev := h.host(deviceName(h.attachment(svcA)))

	refusedBefore := admissions(admitPathMTU)
	lost := errors.New("no probe acknowledged")
	h3ctx := connectip.WithPathProbe(connectip.WithTransport(context.Background(), "h3"),
		func(context.Context) error { return lost })
	if l2, err := h.a.Admit(h3ctx, credA1, testVPCName); !errors.Is(err, connectip.ErrPathMTU) ||
		!errors.Is(err, lost) {
		t.Fatalf("a request whose path probe fails = %v, %v; want %v", l2, err, connectip.ErrPathMTU)
	}
	if got := admissions(admitPathMTU) - refusedBefore; got != 1 {
		t.Fatalf("%s admissions = %v, want 1", admitPathMTU, got)
	}
	expectLive(t, l1, "a request whose path probe failed")
	if att := h.attachment(svcA); att.DeletionTimestamp != nil {
		t.Fatal("a failed probe deleted the attachment an open request holds")
	}
	if !l1.(*session).forwarding() {
		t.Fatal("the HTTP/2 request stopped forwarding")
	}
	if rt := h.route(credA1); rt.Spec.Claim.Released || rt.Spec.Claim.Epoch != epoch {
		t.Fatalf("claim after the refused request: %+v, want epoch %d held", rt.Spec.Claim, epoch)
	}
	if err := s1.WritePacket(packet("fd00:10::5")); err != nil {
		t.Fatalf("the HTTP/2 request's WritePacket = %v", err)
	}
	if _, err := dev.Write(packet("fd00:10:0:1:1::7")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, s1, "fd00:10:0:1:1::7")

	// A client that leaves during the probe is counted as cancelled, not
	// as a path that cannot carry MinInnerMTU, and also ends nothing.
	cancelledBefore, mtuBefore := admissions(admitCancelled), admissions(admitPathMTU)
	gone, leave := context.WithCancel(connectip.WithTransport(context.Background(), "h3"))
	gone = connectip.WithPathProbe(gone, func(ctx context.Context) error {
		leave()
		return ctx.Err()
	})
	if l2, err := h.a.Admit(gone, credA1, testVPCName); err == nil || errors.Is(err, connectip.ErrPathMTU) {
		t.Fatalf("a request whose client left during the probe = %v, %v; want a refusal without %v",
			l2, err, connectip.ErrPathMTU)
	}
	if got := admissions(admitCancelled) - cancelledBefore; got != 1 {
		t.Fatalf("%s admissions = %v, want 1", admitCancelled, got)
	}
	if got := admissions(admitPathMTU) - mtuBefore; got != 0 {
		t.Fatalf("%s admissions = %v after a cancelled probe, want 0", admitPathMTU, got)
	}
	expectLive(t, l1, "a request whose client left during the probe")

	// A probe the server's budget refuses is retryable and also ends nothing.
	limitedBefore := admissions(admitProbeLimited)
	busy := connectip.WithPathProbe(connectip.WithTransport(context.Background(), "h3"),
		func(context.Context) error { return connectip.ErrProbeLimited })
	_, err = h.a.Admit(busy, credA1, testVPCName)
	if _, retry := errors.AsType[*connectip.RetryAfterError](err); !errors.Is(err, connectip.ErrProbeLimited) || !retry {
		t.Fatalf("a request refused a probe = %v; want %v with Retry-After", err, connectip.ErrProbeLimited)
	}
	if got := admissions(admitProbeLimited) - limitedBefore; got != 1 {
		t.Fatalf("%s admissions = %v, want 1", admitProbeLimited, got)
	}
	expectLive(t, l1, "a request refused a probe")

	var openWhenProbed bool
	okctx := connectip.WithPathProbe(connectip.WithTransport(context.Background(), "h3"),
		func(context.Context) error {
			openWhenProbed = l1.(*session).forwarding()
			return nil
		})
	l3, err := h.a.Admit(okctx, credA1, testVPCName)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l3.Close() }()
	if !openWhenProbed {
		t.Fatal("the HTTP/2 request was replaced before the new request's path probe")
	}
	expectDone(t, l1, "the replacement whose probe passed")
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.calls) != 0 {
		t.Fatalf("the refused request did %q, want nothing released or retired", h.calls)
	}
}

// TestReplaceStalledRequest admits a second request of a connector whose
// first never closes: the first stops forwarding, the second is refused
// after the quiesce timeout and the connector's grant is retired.
func TestReplaceStalledRequest(t *testing.T) {
	h := newHarness(t)
	h.start()
	l1 := h.admit(credA1)
	defer func() { _ = l1.Close() }()
	start := time.Now()
	l2, err := h.a.Admit(context.Background(), credA1, testVPCName)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "did not stop") {
		t.Fatalf("replacing a stalled request = %v, %v; want a refusal", l2, err)
	}
	if d := time.Since(start); d < quiesceTimeout || d > quiesceTimeout+time.Second {
		t.Fatalf("the replacement gave up after %v, want %v", d, quiesceTimeout)
	}
	expectDone(t, l1, "a refused replacement")
	if l1.(*session).forwarding() {
		t.Fatal("the stalled request still forwards")
	}
	h.mu.Lock()
	calls := strings.Join(h.calls, ", ")
	h.mu.Unlock()
	if calls != "retired a1" {
		t.Fatalf("the refused replacement did %q, want the connector's grant retired", calls)
	}
	if _, err := h.a.Admit(context.Background(), credA1, testVPCName); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("a request after retirement = %v, want forbidden", err)
	}
}

// renewalStore is an instance's lease store that reports the RenewStart of
// each renewal it stores.
type renewalStore struct {
	claim.Store
	renewed chan time.Duration
}

func (s *renewalStore) Update(ctx context.Context, r claim.Record) (claim.Record, error) {
	got, err := s.Store.Update(ctx, r)
	if err == nil && !r.Released {
		s.renewed <- r.RenewStart
	}
	return got, err
}

// TestRenewalNotBlockedByRouteIO stalls the route claim of one connector's
// admission and the route release of another connector's last request in
// the API server, and renews the instance's lease twice while both wait:
// each renewal is stored and taken up while both are still blocked.
func TestRenewalNotBlockedByRouteIO(t *testing.T) {
	const renew = 500 * time.Millisecond
	// land bounds how long a due renewal may take to be stored and taken
	// up. It is wider than renew to absorb scheduling delay on a loaded
	// runner; a renewal that waits on the stalled route I/O never lands
	// at all, so the margin does not hide a regression.
	const land = 5 * time.Second
	h := newHarness(t)
	store := &renewalStore{renewed: make(chan time.Duration, 16)}
	h.beforeStart = func(a *Adapter) {
		a.cfg.Renew = renew
		// The lease start gives the adapter runs an hour, so a renewal
		// falls due only when the test advances the clock by renew.
		a.cfg.Claims.Params = claim.Params{Duration: time.Hour}
		store.Store = a.cfg.Claims.Store
		a.cfg.Claims.Store = store
	}
	h.start()
	h.a.cfg.Prepare = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan error, 1)
	go func() { ran <- h.a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-ran; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	l1 := h.admit(credA1)
	routeA1 := provider.RouteName(testVPCUID, grants[credA1].Prefix)
	routeA2 := provider.RouteName(testVPCUID, grants["cred-a2"].Prefix)

	gate := make(chan struct{})
	h.mu.Lock()
	h.stallRoutes, h.stalled = gate, map[string]int{}
	h.mu.Unlock()
	unstall := sync.OnceFunc(func() {
		h.mu.Lock()
		h.stallRoutes = nil
		h.mu.Unlock()
		close(gate)
	})
	defer unstall()
	type admitted struct {
		l   connectip.Lease
		err error
	}
	admission := make(chan admitted, 1)
	go func() {
		l, err := h.a.Admit(ctx, "cred-a2", testVPCName)
		admission <- admitted{l, err}
	}()
	released := make(chan struct{})
	go func() {
		_ = l1.Close()
		close(released)
	}()
	// The admission creates a2's route and the release updates a1's: both
	// writes, not any other route call, must be the ones held.
	waitFor(t, "the admission's route create and the release's route update to stall", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.stalled["create/"+routeA2] > 0 && h.stalled["update/"+routeA1] > 0
	})

	for i := range 2 {
		h.clock.advance(renew)
		due, at := h.clock.read(), time.Now()
		select {
		case start := <-store.renewed:
			if start < due {
				t.Fatalf("renewal %d started at %v, before it fell due at %v", i, start, due)
			}
		case <-time.After(land):
			t.Fatalf("renewal %d was not stored within %v while route I/O stalled", i, land)
		}
		waitFor(t, "the adapter to take up the renewed lease", func() bool {
			l := h.a.lease.Load()
			return l != nil && l.Deadline >= due+time.Hour
		})
		if d := time.Since(at); d > land {
			t.Fatalf("renewal %d took %v to land, more than %v", i, d, land)
		}
		select {
		case got := <-admission:
			t.Fatalf("the admission finished with its route claim stalled: %v", got.err)
		default:
		}
		select {
		case <-released:
			t.Fatal("the release finished with its route stalled")
		default:
		}
	}

	unstall()
	got := <-admission
	if got.err != nil {
		t.Fatalf("the admission after the stall: %v", got.err)
	}
	defer func() { _ = got.l.Close() }()
	<-released
	if !h.route(credA1).Spec.Claim.Released {
		t.Fatal("the release after the stall left the claim held")
	}
}

// TestReleaseRacesReacquire drops a connector's only request and, before
// that request's release runs, admits the connector's next request, which
// claims the route again. The late release leaves the new claim held.
func TestReleaseRacesReacquire(t *testing.T) {
	h := newHarness(t)
	h.start()
	l1 := h.admit(credA1)
	r := l1.(*session).rt
	h.a.mu.Lock()
	delete(h.a.sessions, l1.Info().ID)
	h.a.mu.Unlock()
	if !h.a.dropRoute(r) {
		t.Fatal("the only request's reference was not the last")
	}
	l2 := h.admit(credA1)
	defer func() { _ = l2.Close() }()
	h.a.releaseUnused(context.Background(), r)
	expectLive(t, l2, "the previous request's late release")
	if h.route(credA1).Spec.Claim.Released {
		t.Fatal("the previous request's late release released the next request's claim")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestLeaseChangeEndsRequests loses the lease and acquires a later epoch:
// the old request ends, and the next one forwards only under a claim at the
// new epoch.
func TestLeaseChangeEndsRequests(t *testing.T) {
	h := newHarness(t)
	h.start()
	l1 := h.admit(credA1)
	h.a.loseLease(errors.New("test"))
	expectDone(t, l1, "losing the lease")
	h.a.setLease(&claim.Lease{Key: provider.InstanceName(testPod), Holder: testHolder, Epoch: 4,
		Incarnation: testIncarnation, Deadline: h.clock.read() + time.Hour})
	_ = l1.Close()
	// Closing l1 retired its grant; the authority issues the reconnect a
	// new authorization.
	h.issueSuccessor("a1")
	l2 := h.admit(credA1)
	defer func() { _ = l2.Close() }()
	if cl := h.route(credA1).Spec.Claim; cl.InstanceEpoch != 4 || cl.Released {
		t.Fatalf("claim after the lease changed: %+v, want an unreleased claim at lease epoch 4", cl)
	}
	if s := l2.(*session); s.leaseEpoch != 4 || !s.forwarding() {
		t.Fatalf("the new request forwards under lease epoch %d", s.leaseEpoch)
	}
}

// TestClaimMovingAttachmentEndsRequests gives two connectors of different
// services the same /96 in one VPC: the second's claim moves the route to
// its attachment, and the first's request, on the other attachment, ends.
func TestClaimMovingAttachmentEndsRequests(t *testing.T) {
	g := grants[credA1]
	g.Connector, g.Principal, g.Service = "dup", "dup", svcB
	grants["cred-dup"] = g
	defer delete(grants, "cred-dup")
	h := newHarness(t)
	h.start()
	l1 := h.admit(credA1)
	defer func() { _ = l1.Close() }()
	l2 := h.admit("cred-dup")
	defer func() { _ = l2.Close() }()
	expectDone(t, l1, "the route's claim moving to another attachment")
	if l1.(*session).forwarding() {
		t.Fatal("a request on the attachment the claim left still forwards")
	}
	if l2.Info().Attachment == l1.Info().Attachment {
		t.Fatal("the two services share an attachment")
	}
}

// TestQueuedRequestHonorsDeadline holds one request in a preparation that
// never completes and checks that another request of the same service gives
// up at its own deadline instead of waiting for the first.
func TestQueuedRequestHonorsDeadline(t *testing.T) {
	h := newHarness(t)
	h.programAttachment = nil
	h.start()
	h.a.cfg.Prepare = 5 * time.Second
	first := make(chan error, 1)
	go func() {
		_, err := h.a.Admit(context.Background(), credA1, testVPCName)
		first <- err
	}()
	waitFor(t, "the first request to request the attachment", func() bool {
		var list galacticv1alpha1.EdgeAttachmentList
		return h.c.List(context.Background(), &list) == nil && len(list.Items) == 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.a.Admit(ctx, "cred-a2", testVPCName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("queued request = %v, want unavailable", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("queued request waited %v, past its own deadline", d)
	}
	if err := <-first; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first request = %v, want unavailable once its preparation timed out", err)
	}
}

func TestAuthorizeTimeout(t *testing.T) {
	h := newHarness(t)
	h.authorize = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	h.start()
	h.a.cfg.AuthorizeTimeout = 50 * time.Millisecond
	start := time.Now()
	if _, err := h.a.Admit(context.Background(), credA1, testVPCName); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Admit with a stalled authorizer = %v, want its deadline exceeded", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Admit waited %v on a stalled authorizer", d)
	}
}

func TestOpenRejectsUnknownRequest(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
	forged := l.Info()
	forged.Epoch++
	if _, err := h.a.Open(context.Background(), forged); err == nil {
		t.Fatal("Open accepted a request with another claim epoch")
	}
	forged = l.Info()
	forged.ID += 100
	if _, err := h.a.Open(context.Background(), forged); err == nil {
		t.Fatal("Open accepted a request that was never admitted")
	}
}

// TestForwardingStops checks each way a request's authority ends: its
// packets stop at once and its lease reports Done.
func TestForwardingStops(t *testing.T) {
	for _, tc := range []struct {
		name string
		// stop ends the authority; check is whether the adapter's check
		// must run to notice it.
		stop  func(h *harness)
		check bool
	}{
		{name: "lease lost", stop: func(h *harness) { h.a.loseLease(errors.New("test")) }},
		{name: "lease expired", stop: func(h *harness) { h.clock.advance(2 * time.Hour) }},
		{name: "grant expired", stop: func(h *harness) {
			h.mu.Lock()
			h.now = h.now.Add(2 * time.Hour)
			h.mu.Unlock()
		}},
		{name: "attachment draining", check: true, stop: func(h *harness) {
			att := h.attachment(svcA)
			meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{
				Type: galacticv1alpha1.EdgeAttachmentDraining, Status: metav1.ConditionTrue, Reason: "Draining"})
			if err := h.c.Status().Update(context.Background(), att); err != nil {
				h.t.Fatal(err)
			}
		}},
		{name: "attachment reprogrammed", check: true, stop: func(h *harness) {
			att := h.attachment(svcA)
			att.Status.HostLink = "eh1"
			if err := h.c.Status().Update(context.Background(), att); err != nil {
				h.t.Fatal(err)
			}
		}},
		{name: "attachment deleted", check: true, stop: func(h *harness) {
			if err := h.c.Delete(context.Background(), h.attachment(svcA)); err != nil {
				h.t.Fatal(err)
			}
		}},
		{name: "route revoked", check: true, stop: func(h *harness) {
			rt := h.route(credA1)
			meta.SetStatusCondition(&rt.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeRouteAccepted,
				Status: metav1.ConditionFalse, Reason: "Revoked"})
			if err := h.c.Status().Update(context.Background(), rt); err != nil {
				h.t.Fatal(err)
			}
		}},
		{name: "route gate closed", check: true, stop: func(h *harness) {
			rt := h.route(credA1)
			rt.Status.ClosedEpoch = rt.Spec.Claim.Epoch
			if err := h.c.Status().Update(context.Background(), rt); err != nil {
				h.t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			l := h.admit(credA1)
			defer func() { _ = l.Close() }()
			s, err := h.a.Open(context.Background(), l.Info())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if err := s.WritePacket(packet("fd00:10::5")); err != nil {
				t.Fatal(err)
			}
			h.setCore(nil, nil)
			tc.stop(h)
			if tc.check {
				_ = h.a.check(context.Background())
				expectDone(t, l, tc.name)
			}
			if err := s.WritePacket(packet("fd00:10::5")); !errors.Is(err, errStopped) {
				t.Fatalf("after %s, WritePacket = %v, want %v", tc.name, err, errStopped)
			}
		})
	}
}

// TestPacketPathEndsRequest passes the lease's or the grant's deadline with
// a request forwarding and lets its packet path notice first, before the
// renewal loop or the grant timer. The path's error must report the lease
// ending, Done must already be closed when it returns, as the server reads
// it next, and the request must be counted under the deadline that passed
// rather than as closed (issue #1239).
func TestPacketPathEndsRequest(t *testing.T) {
	leaseExpires := func(h *harness) { h.clock.advance(2 * time.Hour) }
	grantExpires := func(h *harness) {
		h.mu.Lock()
		h.now = h.now.Add(2 * time.Hour)
		h.mu.Unlock()
	}
	write := func(_ *testing.T, _ *harness, s connectip.BackendSession) error {
		return s.WritePacket(packet("fd00:10::5"))
	}
	read := func(t *testing.T, h *harness, s connectip.BackendSession) error {
		if _, err := h.host(deviceName(h.attachment(svcA))).Write(packet("fd00:10:0:1:1::9")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := s.ReadPacket(ctx, make([]byte, 1500))
		return err
	}
	for _, tc := range []struct {
		name   string
		stop   func(*harness)
		io     func(*testing.T, *harness, connectip.BackendSession) error
		reason string
	}{
		{name: "lease expired on write", stop: leaseExpires, io: write, reason: endLeaseLost},
		{name: "lease expired on read", stop: leaseExpires, io: read, reason: endLeaseLost},
		{name: "grant expired on write", stop: grantExpires, io: write, reason: endGrantExpired},
		{name: "grant expired on read", stop: grantExpires, io: read, reason: endGrantExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			l := h.admit(credA1)
			s, err := h.a.Open(context.Background(), l.Info())
			if err != nil {
				t.Fatal(err)
			}
			if err := s.WritePacket(packet("fd00:10::5")); err != nil {
				t.Fatal(err)
			}
			h.setCore(nil, nil)
			want0, closed0 := ends(tc.reason), ends(endClosed)
			tc.stop(h)
			err = tc.io(t, h, s)
			if !errors.Is(err, errStopped) || !errors.Is(err, connectip.ErrLeaseEnded) {
				t.Errorf("packet I/O = %v, want %v wrapping %v", err, errStopped, connectip.ErrLeaseEnded)
			}
			select {
			case <-l.Done():
			default:
				t.Error("Done is open when the packet path reports the stop")
			}
			_ = s.Close()
			_ = l.Close()
			if got := ends(tc.reason) - want0; got != 1 {
				t.Errorf("%s request ends rose by %v, want 1", tc.reason, got)
			}
			if got := ends(endClosed) - closed0; got != 0 {
				t.Errorf("closed request ends rose by %v, want 0", got)
			}
		})
	}
}

// TestFullDeviceDropsPackets fills the device and checks that the request
// counts the drops and keeps forwarding.
func TestFullDeviceDropsPackets(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
	s, err := h.a.Open(context.Background(), l.Info())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	pkt := packet("fd00:10::5")
	dropped := testutil.ToFloat64(deviceDrops)
	for range 10000 {
		if err := s.WritePacket(pkt); err != nil {
			t.Fatalf("a full device ended the request: %v", err)
		}
		if l.(*session).drops.Load() > 0 {
			break
		}
	}
	if l.(*session).drops.Load() == 0 {
		t.Fatal("the device never filled")
	}
	if got := testutil.ToFloat64(deviceDrops) - dropped; got != float64(l.(*session).drops.Load()) {
		t.Fatalf("device drops rose by %v, want %d", got, l.(*session).drops.Load())
	}
	expectLive(t, l, "a full device")
}

// TestIdleAttachmentDeleted checks that an attachment left with no request
// is deleted after the idle period, and one in use is kept.
func TestIdleAttachmentDeleted(t *testing.T) {
	h := newHarness(t)
	h.start()
	la, lb := h.admit(credA1), h.admit("cred-b")
	defer func() { _ = lb.Close() }()
	_ = la.Close()
	h.clock.advance(2 * time.Minute)
	_ = h.a.check(context.Background())
	var att galacticv1alpha1.EdgeAttachment
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS,
		Name: provider.AttachmentName(svcA.UID, testPod)}, &att)
	if err == nil {
		t.Fatal("the idle attachment was kept")
	}
	if b := h.attachment(svcB); b.DeletionTimestamp != nil {
		t.Fatal("the attachment in use was deleted")
	}
	expectLive(t, lb, "deleting another service's idle attachment")
}

// TestRestartAdoptsOwnAttachments starts a second process of the same pod:
// it adopts that pod's attachments, leaves other pods' alone, serves an
// adopted attachment on request and deletes the others once idle.
func TestRestartAdoptsOwnAttachments(t *testing.T) {
	h := newHarness(t)
	h.start()
	la, lb := h.admit(credA1), h.admit("cred-b")
	other := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: testNS,
		Name: provider.AttachmentName(svcA.UID, "pod-uid-2")}}
	other.Spec.PodUID, other.Spec.ServiceRef.UID = "pod-uid-2", svcA.UID
	if err := h.c.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	// The first process dies without shutting down.
	_, _ = la, lb

	h2 := &harness{t: t, c: h.c, clock: h.clock, now: h.now, hosts: map[string]*os.File{}, leaseEpoch: 4}
	h2.programAttachment, h2.acceptRoute = h2.programmed, h2.accepted
	h2.start()
	if n := len(h2.a.attachments); n != 2 {
		t.Fatalf("adopted %d attachments, want the pod's 2", n)
	}
	for _, svc := range []ServiceRef{svcA, svcB} {
		if got := ready(h2.attachment(svc)); got != metav1.ConditionFalse {
			t.Fatalf("adopted attachment of %s reports Ready=%q before it is served again", svc.Name, got)
		}
	}
	l := h2.admit(credA1)
	defer func() { _ = l.Close() }()
	if l.Info().Attachment != provider.AttachmentName(svcA.UID, testPod) {
		t.Fatalf("restart served %s, not the adopted attachment", l.Info().Attachment)
	}
	if cl := h2.route(credA1).Spec.Claim; cl.InstanceEpoch != 4 {
		t.Fatalf("the restarted process forwards under a claim at lease epoch %d, want 4", cl.InstanceEpoch)
	}
	if got := ready(h2.attachment(svcA)); got != metav1.ConditionTrue {
		t.Fatalf("the adopted attachment served again reports Ready=%q", got)
	}
	h2.clock.advance(2 * time.Minute)
	_ = h2.a.check(context.Background())
	var att galacticv1alpha1.EdgeAttachment
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: testNS,
		Name: provider.AttachmentName(svcB.UID, testPod)}, &att)
	if err == nil {
		t.Fatal("the unused adopted attachment was kept")
	}
	if err := h.c.Get(context.Background(), client.ObjectKeyFromObject(other), &att); err != nil {
		t.Fatalf("another pod's attachment was touched: %v", err)
	}
	if a := h2.attachment(svcA); a.DeletionTimestamp != nil {
		t.Fatal("the adopted attachment in use was deleted")
	}
}

// TestShutdownReleasesInOrder checks that shutdown ends every request
// before releasing its claim, then deletes the attachment, then releases the
// lease, and that nothing fails.
func TestReady(t *testing.T) {
	h := newHarness(t)
	h.start()
	if !h.a.Ready() {
		t.Fatal("adapter holding its lease is not ready")
	}
	h.a.setLease(nil)
	if h.a.Ready() {
		t.Fatal("adapter without a lease is ready")
	}
	h.a.setLease(&claim.Lease{Key: provider.InstanceName(testPod), Holder: testHolder, Epoch: h.epoch(),
		Incarnation: testIncarnation, Deadline: h.clock.read() + time.Hour})
	if err := h.a.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.a.Ready() {
		t.Fatal("adapter is ready after Shutdown")
	}
}

func TestShutdownReleasesInOrder(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credA1)
	s, err := h.a.Open(context.Background(), l.Info())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := h.a.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectDone(t, l, "shutdown")
	if err := s.WritePacket(packet("fd00:10::5")); !errors.Is(err, errStopped) {
		t.Fatalf("after shutdown, WritePacket = %v", err)
	}
	h.mu.Lock()
	calls := strings.Join(h.calls, ", ")
	h.mu.Unlock()
	if want := "claim released, retired a1, attachment deleted, lease released"; calls != want {
		t.Fatalf("shutdown did %q, want %q", calls, want)
	}
	// a1's grant is retired now; a2's is not, so the adapter's own refusal
	// is what answers.
	if _, err := h.a.Admit(context.Background(), "cred-a2", testVPCName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Admit after shutdown = %v", err)
	}
}

// retiredCounts returns how often each connector's grant was retired.
func (h *harness) retiredCounts() map[string]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	retired := map[string]int{}
	for _, c := range h.calls {
		if connector, ok := strings.CutPrefix(c, "retired "); ok {
			retired[connector]++
		}
	}
	return retired
}

// TestShutdownRetiresGrants shuts down as the service does: BeginShutdown,
// then the server closes every connection, which closes each request, then
// Shutdown. Every connector served retires its grant once, so another
// provider pod can admit it without waiting for the authority to find the
// grant unrenewed.
func TestShutdownRetiresGrants(t *testing.T) {
	h := newHarness(t)
	h.start()
	a1 := h.admit(credA1)
	b := h.admit("cred-b")
	h.a.BeginShutdown()
	if err := a1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.a.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || retired["b"] != 1 || len(retired) != 2 {
		t.Fatalf("shutdown retired %v, want a1 and b once each", retired)
	}
}

// TestRequestEndRetiresGrant checks that a request ending in normal service
// retires its grant, so the client does not stay authorized until the grant
// lapses, and that the retired grant is then refused.
func TestRequestEndRetiresGrant(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credA1)
	g := l.(*session).grant
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("a request ending in service retired %v, want a1 once", retired)
	}
	if _, err := h.Refresh(context.Background(), g); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("refresh of the retired grant = %v, want forbidden", err)
	}
	if _, err := h.a.Admit(context.Background(), credA1, testVPCName); !errors.Is(err, connectip.ErrForbidden) {
		t.Fatalf("admit with the retired grant = %v, want forbidden", err)
	}
	// Other connectors are untouched.
	b := h.admit("cred-b")
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || retired["b"] != 1 {
		t.Fatalf("retired %v, want a1 and b once each", retired)
	}
}

// TestQuickReconnectKeepsGrant checks that a client that disconnects and
// reconnects before its old request closed keeps its grant: the replaced
// request's retirement defers to the new admission, which holds the grant.
func TestQuickReconnectKeepsGrant(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	serve(old, nil)
	cur := h.admit(credA1)
	<-old.(*session).closed
	h.a.ending.Wait()
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("the replaced request retired %v while the reconnect holds the grant", retired)
	}
	select {
	case <-cur.Done():
		t.Fatal("the reconnected request ended")
	default:
	}
	if _, err := h.Refresh(context.Background(), cur.(*session).grant); err != nil {
		t.Fatalf("refresh after the reconnect = %v", err)
	}
	if err := cur.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("the last request retired %v, want a1 once", retired)
	}
}

// TestReconnectBeforeAdmissionReservedIsRefused covers the window in which a
// reconnect has its grant back from the authority but has not yet reserved the
// connector, so the old request's retirement finds nothing holding the grant.
// The authority may have renewed that very authorization, so the reconnect
// is told to retry rather than served on a grant that was just retired.
func TestReconnectBeforeAdmissionReservedIsRefused(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	h.mu.Lock()
	h.staleAuthorize = true
	h.mu.Unlock()
	entered, release := make(chan struct{}), make(chan struct{})
	h.authorize = func(context.Context) error {
		close(entered)
		<-release
		return nil
	}
	errc := make(chan error, 1)
	go func() {
		_, err := h.a.Admit(context.Background(), credA1, testVPCName)
		errc <- err
	}()
	<-entered
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 {
		t.Fatalf("the disconnect retired %v, want a1 once", retired)
	}
	close(release)
	if err := <-errc; !errors.Is(err, connectip.ErrReleasePending) {
		t.Fatalf("reconnect on the retired grant = %v, want release pending", err)
	}
	h.a.mu.Lock()
	open := len(h.a.sessions)
	h.a.mu.Unlock()
	if open != 0 {
		t.Fatalf("%d requests open, want none", open)
	}
	// A later reconnect gets a new authorization once the memory lapses.
	h.mu.Lock()
	h.staleAuthorize = false
	delete(h.retired, "a1")
	h.mu.Unlock()
	h.authorize = nil
	// The memory lapses with the clock, without the test clearing it: an
	// authorization the authority renewed before the retirement is
	// admitted once no earlier Authorize can still be in flight.
	h.mu.Lock()
	h.staleAuthorize = true
	h.now = h.now.Add(h.a.retireMemory() + time.Second)
	h.mu.Unlock()
	h.admit(credA1)
}

// TestFailedRetireDoesNotRefuseReconnects fails the authority's Retire. The
// grant was not retired, so the reconnect is admitted on it at once.
func TestFailedRetireDoesNotRefuseReconnects(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	h.mu.Lock()
	h.retireErr = errors.New("authority unreachable")
	h.mu.Unlock()
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 {
		t.Fatalf("the disconnect tried to retire %v, want a1 once", retired)
	}
	l := h.admit(credA1)
	_ = l.Close()
}

// TestShutdownSparesReplacedRequest checks that a request replaced by a
// newer one of its connector during shutdown does not retire the grant,
// which the newer request may hold too. The newer one retires it as it ends.
func TestShutdownSparesReplacedRequest(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	serve(old, nil)
	h.a.BeginShutdown()
	cur := h.admit(credA1)
	<-old.(*session).closed
	h.a.ending.Wait()
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("the replaced request retired %v", retired)
	}
	if err := cur.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("shutdown retired %v, want a1 once", retired)
	}
}

// TestShutdownRetiresGrantOfFailedReplacement covers a request that ends
// during shutdown while a newer request of its connector is being admitted:
// its grant is deferred to that admission, and the admission retires it when
// it fails without registering a request. Otherwise the grant would stay
// live until the authority's sweep, and another pod would wait for it.
func TestShutdownRetiresGrantOfFailedReplacement(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	h.a.BeginShutdown()
	// A newer admission of a1 holds the connector's reservation, as admit
	// does between authorizing and registering the request.
	h.a.mu.Lock()
	h.a.pending["a1"] = true
	h.a.mu.Unlock()
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("the grant was retired %v while a newer admission might take it", retired)
	}
	// The admission fails before registering a request.
	h.a.admissionDone("a1")
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("after the admission failed, retired %v, want a1 once", retired)
	}
	if err := h.a.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 {
		t.Fatalf("shutdown retired a1 %d times, want once", retired["a1"])
	}
}

// holdAdmission makes a newer admission of connector hold its reservation,
// as admit does between authorizing and registering a request, until the
// returned func ends it.
func (h *harness) holdAdmission(connector string) func() {
	h.a.mu.Lock()
	h.a.pending[connector] = true
	h.a.admitting.Add(1)
	h.a.mu.Unlock()
	return func() {
		h.a.admissionDone(connector)
		h.a.admitting.Done()
	}
}

// TestShutdownRetiresGrantDeferredToStuckAdmission covers an admission that
// still holds its reservation when Shutdown's deadline comes: Shutdown stops
// waiting for it with time left, and retires the grant deferred to it, so
// another pod need not wait for the grant to lapse.
func TestShutdownRetiresGrantDeferredToStuckAdmission(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	h.a.BeginShutdown()
	release := h.holdAdmission("a1")
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout+time.Second)
	defer cancel()
	start := time.Now()
	err := h.a.Shutdown(ctx)
	if err == nil || !strings.Contains(err.Error(), "requests still being admitted") {
		t.Fatalf("Shutdown = %v, want the stuck admission reported", err)
	}
	if strings.Contains(err.Error(), "retire the grant") {
		t.Fatalf("Shutdown = %v, want the deferred grant retired", err)
	}
	if d := time.Since(start); d >= refreshTimeout+time.Second {
		t.Fatalf("Shutdown took %v, past its deadline", d)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("shutdown retired %v with the admission still holding its reservation, want a1 once", retired)
	}
	release()
	if retired := h.retiredCounts(); retired["a1"] != 1 {
		t.Fatalf("the admission ending afterwards retired a1 again: %v", retired)
	}
}

// TestShutdownWithoutTimeLeavesGrantToLapse pins the fallback: a Shutdown
// whose ctx is already done cannot reach the authority, so it reports the
// grant deferred to a stuck admission, and the grant lapses at its
// validUntil.
func TestShutdownWithoutTimeLeavesGrantToLapse(t *testing.T) {
	h := newHarness(t)
	h.start()
	old := h.admit(credA1)
	h.a.BeginShutdown()
	release := h.holdAdmission("a1")
	defer release()
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := h.a.Shutdown(ctx)
	if err == nil || !strings.Contains(err.Error(), "retire the grant of connector a1") {
		t.Fatalf("Shutdown = %v, want the unretired grant reported", err)
	}
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("shutdown without time retired %v", retired)
	}
}

// TestShutdownReportsFailedRetirement checks that a grant the authority
// could not retire is reported, and that shutdown still releases the claim,
// the attachment and the lease.
func TestShutdownReportsFailedRetirement(t *testing.T) {
	h := newHarness(t)
	h.start()
	l := h.admit(credA1)
	h.mu.Lock()
	h.retireErr = errors.New("authority unavailable")
	h.mu.Unlock()
	h.a.BeginShutdown()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	err := h.a.Shutdown(context.Background())
	if err == nil || !strings.Contains(err.Error(), "retire the grant of connector a1") {
		t.Fatalf("Shutdown = %v, want the failed retirement reported", err)
	}
	h.mu.Lock()
	calls := strings.Join(h.calls, ", ")
	h.mu.Unlock()
	if want := "claim released, retired a1, attachment deleted, lease released"; calls != want {
		t.Fatalf("shutdown did %q, want %q", calls, want)
	}
}

// TestConcurrentRequestsOfOneConnector admits several requests of one
// connector at once, each closed by its transport once it ends: every
// request is either admitted, replacing the one before it, or refused while
// another is being admitted, and only the last admitted one stays open.
func TestConcurrentRequestsOfOneConnector(t *testing.T) {
	h := newHarness(t)
	h.start()
	const n = 8
	type result struct {
		l   connectip.Lease
		err error
	}
	results := make(chan result, n)
	for range n {
		go func() {
			l, err := h.a.Admit(context.Background(), credA1, testVPCName)
			if err == nil {
				serve(l, nil)
			}
			results <- result{l, err}
		}()
	}
	var admitted []connectip.Lease
	for range n {
		r := <-results
		switch {
		case r.err == nil:
			admitted = append(admitted, r.l)
		case !errors.Is(r.err, ErrUnavailable) || !strings.Contains(r.err.Error(), "being admitted"):
			t.Errorf("concurrent request: %v", r.err)
		}
	}
	if len(admitted) == 0 {
		t.Fatal("no concurrent request of the connector was admitted")
	}
	live := 0
	for _, l := range admitted {
		defer func() { _ = l.Close() }()
		if l.(*session).forwarding() {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("%d requests of one connector forward, want 1", live)
	}
}

// TestGrantRefresh refreshes an open request's grant: a refreshed deadline
// keeps it forwarding past the first, a failed refresh keeps the deadline
// it had, a changed grant or route set ends it, and a revoked one ends only that
// connector's request while others on the instance and the same attachment
// keep forwarding.
func TestGrantRefresh(t *testing.T) {
	advance := func(h *harness, d time.Duration) {
		h.mu.Lock()
		h.now = h.now.Add(d)
		h.mu.Unlock()
	}
	setRefresh := func(h *harness, f func(Grant) (Grant, error)) {
		h.mu.Lock()
		h.refresh = f
		h.mu.Unlock()
	}
	refreshed := func(l connectip.Lease, want time.Time) {
		t.Helper()
		waitFor(t, "the grant to be refreshed", func() bool {
			return l.(*session).notAfter.Load() == want.UnixNano()
		})
	}
	t.Run("extends", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		h.a.cfg.Refresh = 2 * time.Millisecond
		l := h.admit(credA1)
		defer func() { _ = l.Close() }()
		want := h.wall().Add(3 * time.Hour)
		setRefresh(h, func(g Grant) (Grant, error) { g.NotAfter = want; return g, nil })
		refreshed(l, want)
		advance(h, 2*time.Hour)
		if !l.(*session).forwarding() {
			t.Fatal("a refreshed grant stopped forwarding at its first deadline")
		}
		expectLive(t, l, "a refreshed grant's first deadline")
	})
	t.Run("authority unavailable", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		h.a.cfg.Refresh = 2 * time.Millisecond
		var calls atomic.Int32
		setRefresh(h, func(Grant) (Grant, error) { calls.Add(1); return Grant{}, errors.New("unavailable") })
		l := h.admit(credA1)
		defer func() { _ = l.Close() }()
		waitFor(t, "refreshes to fail", func() bool { return calls.Load() > 2 })
		expectLive(t, l, "a failed refresh")
		advance(h, 2*time.Hour)
		if l.(*session).forwarding() {
			t.Fatal("a grant whose refresh failed forwards past its deadline")
		}
	})
	t.Run("changed", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		h.a.cfg.Refresh = 2 * time.Millisecond
		setRefresh(h, func(g Grant) (Grant, error) {
			g.Prefix, g.NotAfter = netip.MustParsePrefix("fd00:10:0:1:9::/96"), g.NotAfter.Add(time.Hour)
			return g, nil
		})
		l := h.admit(credA1)
		defer func() { _ = l.Close() }()
		expectDone(t, l, "a refresh changing the grant's /96")
	})
	// The CONNECT-IP proxy checks packets against the routes it advertised
	// at admission, so narrowing them must end the request.
	t.Run("routes changed", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		h.a.cfg.Refresh = 2 * time.Millisecond
		setRefresh(h, func(g Grant) (Grant, error) {
			g.Routes, g.NotAfter = []netip.Prefix{netip.MustParsePrefix("fd00:20::/64")}, g.NotAfter.Add(time.Hour)
			return g, nil
		})
		l := h.admit(credA1)
		defer func() { _ = l.Close() }()
		expectDone(t, l, "a refresh changing the grant's routes")
		if l.(*session).forwarding() {
			t.Fatal("a request whose routes changed still forwards")
		}
	})
	t.Run("revoked", func(t *testing.T) {
		h := newHarness(t)
		h.start()
		h.a.cfg.Refresh = 2 * time.Millisecond
		setRefresh(h, func(g Grant) (Grant, error) {
			if g.Connector == "a1" {
				return Grant{}, connectip.ErrForbidden
			}
			g.NotAfter = h.wall().Add(time.Hour)
			return g, nil
		})
		la1, la2, lb := h.admit(credA1), h.admit("cred-a2"), h.admit("cred-b")
		for _, l := range []connectip.Lease{la1, la2, lb} {
			defer func() { _ = l.Close() }()
		}
		expectDone(t, la1, "revoking the connector's grant")
		if la1.(*session).forwarding() {
			t.Fatal("a revoked connector still forwards")
		}
		time.Sleep(20 * time.Millisecond)
		for _, l := range []connectip.Lease{la2, lb} {
			expectLive(t, l, "revoking another connector")
			if !l.(*session).forwarding() {
				t.Fatalf("revoking another connector stopped %s", l.Info().Connector)
			}
		}
		if _, ok := h.a.heldLease(); !ok {
			t.Fatal("revoking one connector released the instance's lease")
		}
	})
}

// TestRevoke ends only the named connector's request.
func TestRevoke(t *testing.T) {
	h := newHarness(t)
	h.start()
	la, lb := h.admit(credA1), h.admit("cred-a2")
	defer func() { _ = la.Close() }()
	defer func() { _ = lb.Close() }()
	h.a.Revoke("a1")
	expectDone(t, la, "revoking the connector")
	expectLive(t, lb, "revoking another connector")
}

// TestDeleteLeavesForeignReplacement deletes an idle attachment whose name
// another pod's object now holds: the object is left alone and the adapter
// stops tracking the name.
func TestDeleteLeavesForeignReplacement(t *testing.T) {
	h := newHarness(t)
	h.start()
	name := provider.AttachmentName(svcA.UID, testPod)
	foreign := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name}}
	foreign.Spec.PodUID, foreign.Spec.ServiceRef.UID = "pod-uid-2", svcA.UID
	if err := h.c.Create(context.Background(), foreign); err != nil {
		t.Fatal(err)
	}
	e := &attachment{svc: svcA, name: name, uid: "stale-uid", prep: newPrepLock()}
	h.a.mu.Lock()
	h.a.attachments[svcA.UID] = e
	h.a.mu.Unlock()
	if err := h.a.deleteAttachment(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if _, tracked := h.a.attachments[svcA.UID]; tracked {
		t.Fatal("the adapter still tracks a name another pod's object holds")
	}
	var cur galacticv1alpha1.EdgeAttachment
	if err := h.c.Get(context.Background(), client.ObjectKeyFromObject(foreign), &cur); err != nil {
		t.Fatalf("another pod's attachment was removed: %v", err)
	}
}

// TestNoAttachmentAfterShutdown checks that a preparation still running when
// Shutdown starts requests no attachment.
func TestNoAttachmentAfterShutdown(t *testing.T) {
	h := newHarness(t)
	h.start()
	h.a.mu.Lock()
	h.a.closing = true
	h.a.mu.Unlock()
	g := grants[credA1]
	e := &attachment{svc: svcA, name: provider.AttachmentName(svcA.UID, testPod), prep: newPrepLock()}
	if _, err := h.a.prepareOnce(context.Background(), e, &g); err == nil {
		t.Fatal("a preparation after shutdown started went on")
	}
	var list galacticv1alpha1.EdgeAttachmentList
	if err := h.c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 0 {
		t.Fatal("an attachment was requested after shutdown started")
	}
}

// TestShutdownStopsPreparation shuts down while a request waits for its
// attachment to be programmed: the request gives up at once, and the
// attachment it requested is deleted with the rest.
func TestShutdownStopsPreparation(t *testing.T) {
	h := newHarness(t)
	h.programAttachment = nil
	h.start()
	h.a.cfg.Prepare = time.Minute
	admitted := make(chan error, 1)
	go func() {
		_, err := h.a.Admit(context.Background(), credA1, testVPCName)
		admitted <- err
	}()
	waitFor(t, "the request to request its attachment", func() bool {
		var list galacticv1alpha1.EdgeAttachmentList
		return h.c.List(context.Background(), &list) == nil && len(list.Items) == 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := h.a.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown waited %v for the preparation", d)
	}
	if err := <-admitted; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("request prepared across shutdown = %v, want unavailable", err)
	}
	var list galacticv1alpha1.EdgeAttachmentList
	if err := h.c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 0 {
		t.Fatal("shutdown left the attachment the interrupted request asked for")
	}
}

// TestAdoptTerminatingAttachment restarts with an attachment of the pod
// that is being deleted: the process adopts it without marking it, a request
// waits for its release, and once it is gone the next request gets a new
// attachment.
func TestAdoptTerminatingAttachment(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	name := provider.AttachmentName(svcA.UID, testPod)
	old := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name,
		Finalizers: []string{galacticv1alpha1.EdgeAttachmentFinalizer}}}
	old.Spec.PodUID, old.Spec.ServiceRef = testPod, galacticv1alpha1.EdgeServiceReference{
		Namespace: svcA.Namespace, Name: svcA.Name, UID: svcA.UID}
	old.Spec.ProviderRef.Name, old.Spec.InstanceRef.Name = coreProvider, provider.InstanceName(testPod)
	if err := h.c.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Delete(ctx, old); err != nil {
		t.Fatal(err)
	}
	h.start()
	if _, adopted := h.a.attachments[svcA.UID]; !adopted {
		t.Fatal("the terminating attachment was not adopted")
	}
	if got := ready(h.attachment(svcA)); got != "" {
		t.Fatalf("the terminating attachment was marked Ready=%q", got)
	}
	h.a.cfg.Prepare = 200 * time.Millisecond
	if _, err := h.a.Admit(ctx, credA1, testVPCName); !errors.Is(err, ErrUnavailable) ||
		!strings.Contains(err.Error(), "being released") {
		t.Fatalf("request while the attachment is released = %v, want a wait for its release", err)
	}
	cur := h.attachment(svcA)
	cur.Finalizers = nil
	if err := h.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	// The refused request's authorization was retired; the authority issues
	// the connector a new one once core releases the old.
	h.issueSuccessor("a1")
	h.a.cfg.Prepare = 2 * time.Second
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
	if att := h.attachment(svcA); att.UID == old.UID {
		t.Fatal("the request was served on the released attachment")
	}
}

// TestRevokeDuringAdmission revokes a connector while its request is still
// being prepared: the request is refused rather than admitted after the
// revocation.
func TestRevokeDuringAdmission(t *testing.T) {
	h := newHarness(t)
	h.programAttachment = nil
	h.start()
	done := make(chan error, 1)
	go func() {
		l, err := h.a.Admit(context.Background(), credA1, testVPCName)
		if err == nil {
			_ = l.Close()
		}
		done <- err
	}()
	waitFor(t, "the request to request its attachment", func() bool {
		var list galacticv1alpha1.EdgeAttachmentList
		return h.c.List(context.Background(), &list) == nil && len(list.Items) == 1
	})
	h.a.Revoke("a1")
	h.setCore(h.programmed, h.accepted)
	if err := <-done; !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("a request revoked during admission = %v, want a refusal", err)
	}
	// The refused request's authorization was retired; the authority issues
	// the connector a new one.
	h.issueSuccessor("a1")
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
}

// fakeTimers is a clock that moves only when a test advances it.
type fakeTimers struct {
	mu     sync.Mutex
	now    time.Duration
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Duration
	f       func()
	stopped bool
}

func (c *fakeTimers) after(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now + d, f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// live counts the timers neither stopped nor fired.
func (c *fakeTimers) live() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped {
			n++
		}
	}
	return n
}

// callback returns the function of the i-th timer set, so a test can run
// it as a timer that fired before it could be stopped.
func (c *fakeTimers) callback(i int) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.timers[i].f
}

// advance moves the clock by d and runs the timers that fall due.
func (c *fakeTimers) advance(d time.Duration) {
	c.mu.Lock()
	c.now += d
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && t.at <= c.now {
			t.stopped = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.f()
	}
}

// TestReconnectWithinGraceRenewsInPlace reconnects before the grace passes:
// the grant is never retired, and it is retired once after the reconnect's
// own request ends and the grace passes.
func TestReconnectWithinGraceRenewsInPlace(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.start()
	old := h.admit(credA1)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	h.timers.advance(9 * time.Second)
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("retired %v inside the grace", retired)
	}
	l := h.admit(credA1)
	h.timers.advance(time.Minute)
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("the reconnect's grant was retired while its request was open: %v", retired)
	}
	expectLive(t, l, "the grace passing")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	h.timers.advance(10 * time.Second)
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("retired %v, want a1 once", retired)
	}
}

// TestNoReconnectRetiresAtGrace retires the grant when the grace passes
// and not before.
func TestNoReconnectRetiresAtGrace(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	h.timers.advance(10*time.Second - time.Nanosecond)
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("retired %v before the grace passed", retired)
	}
	h.timers.advance(time.Nanosecond)
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("retired %v, want a1 once", retired)
	}
	h.timers.advance(time.Hour)
	if retired := h.retiredCounts(); retired["a1"] != 1 {
		t.Fatalf("retired %v, want a1 once", retired)
	}
}

// TestASingleRequestsGrantIsRetiredAtOnce ends a request whose grant no later
// request can take over, as a bearer token's. The grant is retired with it, so
// its client can return at once, while another connector's waits out the grace.
func TestASingleRequestsGrantIsRetiredAtOnce(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.start()
	token, connector := h.admit(credToken), h.admit(credA1)
	for _, l := range []connectip.Lease{token, connector} {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if retired := h.retiredCounts(); retired["token"] != 1 || len(retired) != 1 {
		t.Fatalf("retired %v as the requests ended, want token once", retired)
	}
	if n := h.timers.live(); n != 1 {
		t.Fatalf("%d grace timers, want the connector's alone", n)
	}
	h.timers.advance(time.Minute)
	if retired := h.retiredCounts(); retired["token"] != 1 || retired["a1"] != 1 {
		t.Fatalf("retired %v after the grace, want each once", retired)
	}
}

// TestShutdownRetiresGracedGrantAtOnce does not wait out the grace.
func TestShutdownRetiresGracedGrantAtOnce(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("retired %v inside the grace", retired)
	}
	if err := h.a.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("shutdown retired %v, want a1 once", retired)
	}
	h.timers.advance(time.Hour)
	if retired := h.retiredCounts(); retired["a1"] != 1 {
		t.Fatalf("the stopped timer retired again: %v", retired)
	}
}

// TestParallelStreamHoldsGrant keeps the grant while another request of the
// connector holds its authorization: the replaced request ending schedules
// nothing, and the grace starts only when the last one ends.
func TestParallelStreamHoldsGrant(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.start()
	old := h.admit(credA1)
	serve(old, nil)
	cur := h.admit(credA1)
	<-old.(*session).closed
	h.a.ending.Wait()
	h.timers.advance(time.Hour)
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("retired %v while a request held the grant", retired)
	}
	if err := cur.Close(); err != nil {
		t.Fatal(err)
	}
	h.timers.advance(9 * time.Second)
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("retired %v inside the grace", retired)
	}
	h.timers.advance(time.Second)
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("retired %v, want a1 once", retired)
	}
}

// TestStaleGraceTimerRetiresNothing closes, reconnects and closes again,
// then lets the first window run out. The reconnect must stop the first
// timer, and a fire that beat the stop must find its timer replaced.
func TestStaleGraceTimerRetiresNothing(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	stale := h.timers.callback(0)
	h.timers.advance(4 * time.Second)
	l := h.admit(credA1)
	if n := h.timers.live(); n != 0 {
		t.Fatalf("%d grace timers live while the reconnect is open, want 0", n)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if n := h.timers.live(); n != 1 {
		t.Fatalf("%d grace timers live after the second close, want 1", n)
	}
	stale()
	h.timers.advance(6 * time.Second)
	if retired := h.retiredCounts(); len(retired) != 0 {
		t.Fatalf("retired %v inside the second window", retired)
	}
	h.timers.advance(4 * time.Second)
	if retired := h.retiredCounts(); retired["a1"] != 1 || len(retired) != 1 {
		t.Fatalf("retired %v, want a1 once at the end of the second window", retired)
	}
}

// TestFailedGraceRetireIsRetriedWithBackoff retries a failed retirement
// after 1s, 2s, 4s, 8s and 8s, then gives up, and counts each failure.
func TestFailedGraceRetireIsRetriedWithBackoff(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.retireErr = errors.New("authority unavailable")
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	before := testutil.ToFloat64(retireFailures)
	h.timers.advance(10 * time.Second)
	waits := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}
	for i, wait := range waits {
		if got := h.retiredCounts()["a1"]; got != i+1 {
			t.Fatalf("after %d failures there were %d retirements", i+1, got)
		}
		h.timers.advance(wait - time.Nanosecond)
		if got := h.retiredCounts()["a1"]; got != i+1 {
			t.Fatalf("retried %v early, %d retirements", wait, got)
		}
		h.timers.advance(time.Nanosecond)
	}
	if got := h.retiredCounts()["a1"]; got != 6 {
		t.Fatalf("%d retirements, want 6", got)
	}
	h.timers.advance(time.Hour)
	if got := h.retiredCounts()["a1"]; got != 6 {
		t.Fatalf("%d retirements after the retries ended, want 6", got)
	}
	if got := testutil.ToFloat64(retireFailures) - before; got != 6 {
		t.Fatalf("retire failures rose by %v, want 6", got)
	}
}

// TestFailedGraceRetireStopsWhenItSucceeds retires once the authority
// answers, and not again.
func TestFailedGraceRetireStopsWhenItSucceeds(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.retireErr = errors.New("authority unavailable")
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	h.timers.advance(10 * time.Second)
	h.mu.Lock()
	h.retireErr = nil
	h.mu.Unlock()
	h.timers.advance(time.Second)
	h.timers.advance(time.Hour)
	if got := h.retiredCounts()["a1"]; got != 2 {
		t.Fatalf("%d retirements, want 2", got)
	}
}

// TestFailedGraceRetireYieldsToAReconnect does not retry a grant that a
// request holds again.
func TestFailedGraceRetireYieldsToAReconnect(t *testing.T) {
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.retireErr = errors.New("authority unavailable")
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	h.timers.advance(10 * time.Second)
	l := h.admit(credA1)
	defer func() { _ = l.Close() }()
	h.timers.advance(time.Hour)
	if got := h.retiredCounts()["a1"]; got != 1 {
		t.Fatalf("%d retirements, want 1", got)
	}
}

// failFirstRetire admits and closes credA1, lets the grace pass with the
// authority failing, and runs during runs inside that first retirement.
// It returns the timer count after it: the retry timer is index 1.
func failFirstRetire(t *testing.T, during func(h *harness, g Grant)) *harness {
	t.Helper()
	h := newHarness(t)
	h.grace = 10 * time.Second
	h.retireErr = errors.New("authority unavailable")
	h.start()
	if err := h.admit(credA1).Close(); err != nil {
		t.Fatal(err)
	}
	if during != nil {
		h.mu.Lock()
		h.onRetire = func(g Grant) {
			h.mu.Lock()
			h.onRetire = nil
			h.mu.Unlock()
			during(h, g)
		}
		h.mu.Unlock()
	}
	h.timers.advance(10 * time.Second)
	return h
}

// TestRetryCallbackAfterShutdownBeganSchedulesNothing runs a retry that
// fires once shutdown began, and once the adapter is closing: neither
// schedules another, since Shutdown's flush and report own the grant.
func TestRetryCallbackAfterShutdownBeganSchedulesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		begin func(*harness)
	}{
		{"BeginShutdown", func(h *harness) { h.a.BeginShutdown() }},
		{"closing", func(h *harness) {
			h.a.mu.Lock()
			h.a.closing = true
			h.a.mu.Unlock()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := failFirstRetire(t, nil)
			retry := h.timers.callback(1)
			if n := h.timers.live(); n != 1 {
				t.Fatalf("%d timers live after the failure, want the retry", n)
			}
			tc.begin(h)
			retry()
			if got := h.retiredCounts()["a1"]; got != 2 {
				t.Fatalf("%d retirements, want 2", got)
			}
			if n := h.timers.live(); n != 1 {
				t.Fatalf("%d timers live after the retry, want only the one that fired (1)", n)
			}
		})
	}
}

// TestRetryCallbackWhileASessionHoldsTheGrantSchedulesNothing: a request
// holds the grant when the failed retirement returns, so the retry stops.
func TestRetryCallbackWhileASessionHoldsTheGrantSchedulesNothing(t *testing.T) {
	h := failFirstRetire(t, func(h *harness, g Grant) {
		h.a.mu.Lock()
		h.a.sessions[1<<40] = &session{grant: g}
		h.a.mu.Unlock()
	})
	if n := h.timers.live(); n != 0 {
		t.Fatalf("%d timers live while a session holds the grant, want 0", n)
	}
	h.timers.advance(time.Hour)
	if got := h.retiredCounts()["a1"]; got != 1 {
		t.Fatalf("%d retirements, want 1", got)
	}
}

// TestRetryYieldsToATimerOfTheSameAuthorization leaves the grant to the
// timer that owns the connector.
func TestRetryYieldsToATimerOfTheSameAuthorization(t *testing.T) {
	h := failFirstRetire(t, func(h *harness, g Grant) {
		h.a.mu.Lock()
		h.a.graced[g.Connector] = &graceTimer{grant: g, stop: func() bool { return true }}
		h.a.mu.Unlock()
	})
	if got := h.retiredCounts()["a1"]; got != 1 {
		t.Fatalf("%d retirements, want 1: the owning timer retires the grant", got)
	}
	if n := h.timers.live(); n != 0 {
		t.Fatalf("%d retry timers scheduled, want 0", n)
	}
}

// TestRetryRetiresADroppedGrantOfAnotherAuthorization: a close on another
// authorization takes the connector's timer while the first retirement is in
// flight and fails. Nothing else would retire the first grant, so it is
// retired again at once.
func TestRetryRetiresADroppedGrantOfAnotherAuthorization(t *testing.T) {
	h := failFirstRetire(t, func(h *harness, g Grant) {
		other := g
		other.Authorization = g.Authorization + "-next"
		h.a.mu.Lock()
		h.a.graced[g.Connector] = &graceTimer{grant: other, stop: func() bool { return true }}
		h.a.mu.Unlock()
	})
	if got := h.retiredCounts()["a1"]; got != 2 {
		t.Fatalf("%d retirements, want the failed one and one more", got)
	}
	if n := h.timers.live(); n != 0 {
		t.Fatalf("%d retry timers scheduled, want 0", n)
	}
}
