// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
)

const (
	listenerDrainingReason = "InstanceDraining"
	listenerNS             = "galactic-system"
	listenerName           = "masque-ingress"
	listenerVRF            = "gv1"
	listenerAddr           = "fd00:e1::101"
	// loopback4 and loopback6 are the host:port a test binding listens on
	// in place of the attachment address, for each family.
	loopback4 = "127.0.0.1:0"
	loopback6 = "[::1]:0"
)

// fakeServer serves each socket until it closes, and fails ServeTLS once
// when failTLS is set.
type fakeServer struct {
	mu      sync.Mutex
	serves  int
	tls     int
	failTLS bool
}

// Close implements ListenerServer. The fake's serve loops end when their
// sockets close.
func (s *fakeServer) Close() error { return nil }

func (s *fakeServer) Serve(pc net.PacketConn) error {
	s.mu.Lock()
	s.serves++
	s.mu.Unlock()
	buf := make([]byte, 16)
	for {
		if _, _, err := pc.ReadFrom(buf); err != nil {
			return err
		}
	}
}

func (s *fakeServer) ServeTLS(ln net.Listener) error {
	s.mu.Lock()
	s.tls++
	fail := s.failTLS
	s.failTLS = false
	s.mu.Unlock()
	if fail {
		return errors.New("accept failed")
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		// Hold the connection open as an HTTP/2 server does, until either
		// side closes it.
		go func() {
			buf := make([]byte, 16)
			for {
				if _, err := c.Read(buf); err != nil {
					_ = c.Close()
					return
				}
			}
		}()
	}
}

// binding records one ListenFunc call.
type binding struct {
	vrf      string
	addr     netip.Addr
	udp, tcp uint16
	pc       net.PacketConn
	ln       net.Listener
}

// listenerHarness is a harness whose adapter serves a public listener on
// loopback sockets standing in for the pod VRF's.
type listenerHarness struct {
	*harness
	l   *Listener
	srv *fakeServer
	svc *galacticv1alpha1.EdgeService
	// address is the loopback host:port each binding listens on, standing
	// in for the attachment address in the pod VRF.
	address string

	bmu      sync.Mutex
	bindings []binding
	// bound counts ListenerConfig.Bound calls.
	bound atomic.Int64
	// attached counts ListenerConfig.Attached calls.
	attached atomic.Int64
}

func newListenerHarness(t *testing.T) *listenerHarness {
	t.Helper()
	return newListenerHarnessServing(t, nil)
}

// newListenerHarnessServing is newListenerHarness whose listener serves
// with srv, or with the harness's fakeServer when srv is nil.
func newListenerHarnessServing(t *testing.T, srv ListenerServer) *listenerHarness {
	t.Helper()
	return newListenerHarnessOn(t, srv, loopback4)
}

// newListenerHarnessOn is newListenerHarnessServing whose bindings listen
// on address, such as "[::1]:0" for IPv6.
func newListenerHarnessOn(t *testing.T, srv ListenerServer, address string) *listenerHarness {
	t.Helper()
	return newListenerHarnessRetrying(t, srv, address, 0)
}

// newListenerHarnessRetrying is newListenerHarnessOn whose adapter waits
// retry before it repeats a failed pass; zero is the harness's 2 ms.
func newListenerHarnessRetrying(t *testing.T, srv ListenerServer, address string, retry time.Duration,
) *listenerHarness {
	t.Helper()
	lh := &listenerHarness{harness: newHarness(t), srv: &fakeServer{}, address: address}
	lh.retry = retry
	if srv == nil {
		srv = lh.srv
	}
	lh.createService()
	lh.setCore(func(att *galacticv1alpha1.EdgeAttachment) {
		lh.programmed(att)
		if att.Spec.ServiceRef.Name == listenerName {
			att.Status.PacketDevice, att.Status.PodVRF, att.Status.Address = "", listenerVRF, listenerAddr
		}
	}, lh.accepted)
	lh.beforeStart = func(a *Adapter) {
		l, err := NewListener(a, ListenerConfig{Namespace: listenerNS, Name: listenerName, UDPPort: 8443,
			TCPPort: 8443, Server: srv, Listen: lh.listen,
			Bound: func() { lh.bound.Add(1) }, Attached: func() { lh.attached.Add(1) }})
		if err != nil {
			t.Fatal(err)
		}
		lh.l = l
	}
	lh.start()
	t.Cleanup(func() { lh.l.unbind("test done") })
	return lh
}

func (lh *listenerHarness) createService() {
	lh.t.Helper()
	lh.svc = &galacticv1alpha1.EdgeService{ObjectMeta: metav1.ObjectMeta{Namespace: listenerNS, Name: listenerName}}
	if err := lh.c.Create(context.Background(), lh.svc); err != nil {
		lh.t.Fatal(err)
	}
}

func (lh *listenerHarness) listen(ctx context.Context, vrf string, addr netip.Addr, udp, tcp uint16,
) (net.PacketConn, net.Listener, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", lh.address)
	if err != nil {
		return nil, nil, err
	}
	ln, err := lc.Listen(ctx, "tcp", lh.address)
	if err != nil {
		_ = pc.Close()
		return nil, nil, err
	}
	lh.bmu.Lock()
	lh.bindings = append(lh.bindings, binding{vrf: vrf, addr: addr, udp: udp, tcp: tcp, pc: pc, ln: ln})
	lh.bmu.Unlock()
	return pc, ln, nil
}

func (lh *listenerHarness) binds() []binding {
	lh.bmu.Lock()
	defer lh.bmu.Unlock()
	return append([]binding(nil), lh.bindings...)
}

// listenerAttachment returns the listener's attachment, or nil.
func (lh *listenerHarness) listenerAttachment() *galacticv1alpha1.EdgeAttachment {
	lh.t.Helper()
	var att galacticv1alpha1.EdgeAttachment
	err := lh.c.Get(context.Background(), client.ObjectKey{Namespace: testNS,
		Name: provider.AttachmentName(string(lh.svc.UID), testPod)}, &att)
	if err != nil {
		return nil
	}
	return &att
}

// settle reconciles until the attachment reports Ready with reason, or
// fails the test.
func (lh *listenerHarness) settle(reason string) *galacticv1alpha1.EdgeAttachment {
	lh.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = lh.l.reconcile(context.Background())
		if att := lh.listenerAttachment(); att != nil {
			if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady); c != nil &&
				c.Reason == reason {
				return att
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	att := lh.listenerAttachment()
	if att == nil {
		lh.t.Fatalf("no listener attachment; want Ready reason %q", reason)
	}
	lh.t.Fatalf("listener attachment Ready is %+v; want reason %q",
		meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady), reason)
	return nil
}

// TestListenerServesProgrammedAttachment checks that the listener requests a
// SocketAccess attachment with no packet device, binds both servers to the
// programmed attachment's VRF and address, and reports it Ready only then.
func TestListenerServesProgrammedAttachment(t *testing.T) {
	lh := newListenerHarness(t)
	if lh.l.Serving() {
		t.Fatal("serving before the attachment exists")
	}
	att := lh.settle("Serving")
	if got := att.Spec.Capabilities; len(got) != 1 || got[0].Name != SocketAccess || got[0].Version != "v1" {
		t.Fatalf("listener attachment requests %+v, want SocketAccess v1 only", got)
	}
	if att.Spec.PacketDevice != nil {
		t.Fatal("listener attachment requests a packet device")
	}
	if ref := att.Spec.ServiceRef; ref.Namespace != listenerNS || ref.Name != listenerName ||
		ref.UID != string(lh.svc.UID) {
		t.Fatalf("listener attachment names service %+v", ref)
	}
	b := lh.binds()
	if len(b) != 1 {
		t.Fatalf("bound %d times, want 1", len(b))
	}
	if b[0].vrf != listenerVRF || b[0].addr != netip.MustParseAddr(listenerAddr) || b[0].udp != 8443 ||
		b[0].tcp != 8443 {
		t.Fatalf("bound %+v, want VRF %s address %s ports 8443", b[0], listenerVRF, listenerAddr)
	}
	if !lh.l.Serving() {
		t.Fatal("not serving once Ready")
	}
	// Further passes keep the binding.
	_ = lh.l.reconcile(context.Background())
	if n := len(lh.binds()); n != 1 {
		t.Fatalf("an unchanged attachment was bound %d times", n)
	}
}

// TestListenerNotReadyUntilProgrammed checks the attachment is not Ready and
// nothing is bound while galactic-edge has not programmed it.
func TestListenerNotReadyUntilProgrammed(t *testing.T) {
	lh := newListenerHarness(t)
	lh.setCore(notProgrammed("HostLinkPending"), lh.accepted)
	att := lh.settle("NotProgrammed")
	if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady); c.Status !=
		metav1.ConditionFalse {
		t.Fatal("an unprogrammed listener attachment reports Ready")
	}
	if len(lh.binds()) != 0 || lh.l.Serving() {
		t.Fatal("bound sockets before the attachment was programmed")
	}
}

// TestListenerRebindsReprogrammedAttachment checks that a new address closes
// the old sockets and binds new ones.
func TestListenerRebindsReprogrammedAttachment(t *testing.T) {
	lh := newListenerHarness(t)
	att := lh.settle("Serving")
	att.Status.Address = "fd00:e1::202"
	if err := lh.c.Status().Update(context.Background(), att); err != nil {
		t.Fatal(err)
	}
	_ = lh.l.reconcile(context.Background())
	b := lh.binds()
	if len(b) != 2 || b[1].addr != netip.MustParseAddr("fd00:e1::202") {
		t.Fatalf("bindings after re-programming: %+v", b)
	}
	if _, err := b[0].pc.WriteTo([]byte("x"), b[1].pc.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the old socket is still open: %v", err)
	}
	if !lh.l.Serving() {
		t.Fatal("not serving after rebinding")
	}
}

// TestListenerRebindsStoppedServer checks that a serve loop that stops
// takes the listener out of service until the next pass rebinds it.
func TestListenerRebindsStoppedServer(t *testing.T) {
	lh := newListenerHarness(t)
	lh.srv.failTLS = true
	lh.settle("Serving")
	waitFor(t, "the failed HTTP/2 server to take the listener out of service", func() bool {
		return !lh.l.Serving()
	})
	_ = lh.l.reconcile(context.Background())
	if n := len(lh.binds()); n != 2 {
		t.Fatalf("bound %d times, want a rebind after the server stopped", n)
	}
	if !lh.l.Serving() {
		t.Fatal("not serving after the rebind")
	}
}

// TestListenerNeedsLease checks the attachment is not Ready while the
// instance holds no lease.
func TestListenerNeedsLease(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	lh.a.setLease(nil)
	lh.settle("AwaitingLease")
}

// TestAdapterLeavesListenerAttachment checks that the adapter neither
// admits a grant naming the listener's service, nor deletes its attachment
// as idle, nor adopts it on restart.
func TestAdapterLeavesListenerAttachment(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	g := Grant{Service: ServiceRef{Namespace: listenerNS, Name: listenerName, UID: string(lh.svc.UID)}}
	if _, err := lh.a.acquireAttachment(context.Background(), &g); err == nil {
		t.Fatal("the adapter served a grant naming the listener's service")
	}
	lh.clock.advance(2 * time.Minute)
	_ = lh.a.check(context.Background())
	if lh.listenerAttachment() == nil {
		t.Fatal("the adapter deleted the listener attachment as idle")
	}

	h2 := &harness{t: t, c: lh.c, clock: lh.clock, now: lh.now, leaseEpoch: 4}
	h2.beforeStart = func(a *Adapter) {
		if _, err := NewListener(a, ListenerConfig{Namespace: listenerNS, Name: listenerName, UDPPort: 8443,
			Server: lh.srv, Listen: lh.listen}); err != nil {
			t.Fatal(err)
		}
	}
	h2.start()
	if n := len(h2.a.attachments); n != 0 {
		t.Fatalf("a restarted adapter adopted %d attachments, want none", n)
	}
}

// TestListenerStopAndDelete checks shutdown: Stop reports the attachment not
// Ready and closes the sockets, and Delete removes the attachment.
func TestListenerStopAndDelete(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	lh.l.Stop(context.Background())
	att := lh.listenerAttachment()
	if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady); c.Status !=
		metav1.ConditionFalse || c.Reason != "ShuttingDown" {
		t.Fatalf("after Stop, Ready is %+v", c)
	}
	if lh.l.Serving() {
		t.Fatal("still serving after Stop")
	}
	_ = lh.l.reconcile(context.Background())
	if n := len(lh.binds()); n != 1 {
		t.Fatal("a pass after Stop bound the listener again")
	}
	if err := lh.l.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lh.listenerAttachment() != nil {
		t.Fatal("Delete kept the listener attachment")
	}
}

// TestListenerFollowsRecreatedService checks that a recreated EdgeService
// replaces the attachment pinned to the old one.
func TestListenerFollowsRecreatedService(t *testing.T) {
	lh := newListenerHarness(t)
	old := lh.settle("Serving")
	if err := lh.c.Delete(context.Background(), lh.svc); err != nil {
		t.Fatal(err)
	}
	lh.createService()
	lh.settle("Serving")
	var att galacticv1alpha1.EdgeAttachment
	if err := lh.c.Get(context.Background(), client.ObjectKeyFromObject(old), &att); err == nil {
		t.Fatal("the attachment to the deleted EdgeService was kept")
	}
	if n := len(lh.binds()); n != 2 {
		t.Fatalf("bound %d times, want a new binding for the new attachment", n)
	}
}

// TestListenerDraining checks that a draining attachment keeps its sockets
// and its Ready condition, and still reports a lost lease.
func TestListenerDraining(t *testing.T) {
	lh := newListenerHarness(t)
	att := lh.settle("Serving")
	meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentDraining,
		Status: metav1.ConditionTrue, Reason: listenerDrainingReason})
	if err := lh.c.Status().Update(context.Background(), att); err != nil {
		t.Fatal(err)
	}
	_ = lh.l.reconcile(context.Background())
	if !lh.l.Serving() || len(lh.binds()) != 1 {
		t.Fatal("a draining attachment stopped serving its open connections")
	}
	if c := meta.FindStatusCondition(lh.listenerAttachment().Status.Conditions,
		galacticv1alpha1.EdgeAttachmentReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("draining changed Ready to %+v", c)
	}
	lh.a.setLease(nil)
	lh.settle("AwaitingLease")
}

func TestManagedListenerRequiresPersistedWithdrawalBeforeBind(t *testing.T) {
	resource := schema.GroupResource{Group: "galactic.datumapis.com", Resource: "edgeattachments"}
	for _, test := range []struct {
		name     string
		failure  error
		attempts int
	}{
		{name: "forbidden", failure: apierrors.NewForbidden(resource, "listener", errors.New("denied")), attempts: 1},
		{name: "conflicts", failure: apierrors.NewConflict(resource, "listener", errors.New("changed")), attempts: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := newHarness(t)
			attachment := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{
				Namespace: testNS, Name: "listener", Generation: 1,
			}}
			meta.SetStatusCondition(&attachment.Status.Conditions, metav1.Condition{
				Type: galacticv1alpha1.EdgeAttachmentReady, Status: metav1.ConditionTrue,
				Reason: "Serving", ObservedGeneration: 1,
			})
			if err := harness.c.Create(t.Context(), attachment); err != nil {
				t.Fatal(err)
			}
			failWrites, attempts, listens := true, 0, 0
			wrapped := interceptor.NewClient(harness.c.(client.WithWatch), interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, underlying client.Client, subResource string,
					object client.Object, options ...client.SubResourceUpdateOption) error {
					attempts++
					if failWrites {
						return test.failure
					}
					return underlying.SubResource(subResource).Update(ctx, object, options...)
				},
			})
			listenErr := errors.New("test listen reached")
			listener := &Listener{a: &Adapter{cfg: Config{Client: wrapped}}, cfg: ListenerConfig{
				Prepare: func(context.Context) error { return nil },
				Listen: func(context.Context, string, netip.Addr, uint16, uint16) (net.PacketConn, net.Listener, error) {
					listens++
					return nil, nil, listenErr
				},
			}}
			if err := listener.bind(t.Context(), attachment, netip.MustParseAddr(listenerAddr)); !errors.Is(err, test.failure) {
				t.Fatalf("bind error = %v, want status write failure", err)
			}
			if listens != 0 || attempts != test.attempts {
				t.Fatalf("Listen calls=%d status attempts=%d, want 0 and %d", listens, attempts, test.attempts)
			}
			if err := harness.c.Get(t.Context(), client.ObjectKeyFromObject(attachment), attachment); err != nil {
				t.Fatal(err)
			}
			if !meta.IsStatusConditionTrue(attachment.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady) {
				t.Fatal("failed update changed persisted Ready condition")
			}
			failWrites = false
			if err := listener.bind(t.Context(), attachment, netip.MustParseAddr(listenerAddr)); !errors.Is(err, listenErr) {
				t.Fatalf("retry bind error = %v, want Listen call", err)
			}
			if err := harness.c.Get(t.Context(), client.ObjectKeyFromObject(attachment), attachment); err != nil {
				t.Fatal(err)
			}
			if listens != 1 || !meta.IsStatusConditionFalse(attachment.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady) {
				t.Fatal("Listen must run only after Ready=False is persisted")
			}
		})
	}
}

func TestListenerPreparationBeforeReadyAndAfterRebind(t *testing.T) {
	lh := newListenerHarness(t)
	var prepared atomic.Bool
	var stops atomic.Int32
	lh.l.cfg.Prepare = func(context.Context) error {
		if !lh.l.Serving() {
			t.Error("preparation ran before the transports were bound")
		}
		if !prepared.Load() {
			return errors.New("managed endpoint synchronization pending")
		}
		return nil
	}
	lh.l.cfg.Invalidate = func() {
		prepared.Store(false)
		stops.Add(1)
	}
	att := lh.settle("EndpointsNotReady")
	if meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady) {
		t.Fatal("unprepared listener reports Ready")
	}
	prepared.Store(true)
	lh.settle("Serving")
	lh.l.unbind("transport lost")
	if stops.Load() != 1 || prepared.Load() {
		t.Fatal("transport loss did not invalidate preparation")
	}
	lh.settle("EndpointsNotReady")
	prepared.Store(true)
	att = lh.settle("Serving")
	meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentDraining,
		Status: metav1.ConditionTrue, Reason: listenerDrainingReason})
	if err := lh.c.Status().Update(t.Context(), att); err != nil {
		t.Fatal(err)
	}
	prepared.Store(false)
	lh.settle("EndpointsNotReady")
	if !lh.l.Serving() {
		t.Fatal("preparation failure closed draining connections")
	}
	lh.l.Stop(t.Context())
	if lh.l.Serving() || stops.Load() != 2 {
		t.Fatal("shutdown did not invalidate and close the binding")
	}
}

func TestListenerLeaseChangesInvalidatePreparation(t *testing.T) {
	lh := newListenerHarness(t)
	var invalidations atomic.Int32
	lh.l.cfg.Invalidate = func() { invalidations.Add(1) }
	renewed := *lh.a.lease.Load()
	renewed.Deadline += time.Minute
	lh.a.setLease(&renewed)
	if invalidations.Load() != 0 {
		t.Fatal("ordinary lease renewal invalidated endpoint preparation")
	}
	lh.a.setLease(nil)
	if invalidations.Load() != 1 {
		t.Fatal("lease loss retained endpoint preparation")
	}
	lh.a.setLease(&renewed)
	if invalidations.Load() != 2 {
		t.Fatal("lease reacquisition retained endpoint preparation")
	}
	replacement := renewed
	replacement.Epoch++
	lh.a.setLease(&replacement)
	if invalidations.Load() != 3 {
		t.Fatal("replacement lease epoch retained endpoint preparation")
	}
}

// TestListenerUnbindClosesConnections checks that closing a binding also
// ends the TCP connections it accepted, which the HTTP/2 server would
// otherwise keep serving on the old address.
func TestListenerUnbindClosesConnections(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", lh.binds()[0].ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// The connection is tracked once the server accepted it.
	waitFor(t, "the connection to be accepted", func() bool {
		lh.l.mu.Lock()
		defer lh.l.mu.Unlock()
		lh.l.bound.ln.mu.Lock()
		defer lh.l.bound.ln.mu.Unlock()
		return len(lh.l.bound.ln.conns) == 1
	})
	lh.l.unbind("test")
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the accepted connection is still open after unbind: %v", err)
	}
}

// TestListenerStopDelay checks that Stop reports the attachment not Ready
// before it closes the sockets, and keeps them open for StopDelay.
func TestListenerStopDelay(t *testing.T) {
	lh := newListenerHarness(t)
	lh.settle("Serving")
	lh.l.cfg.StopDelay = 200 * time.Millisecond
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		lh.l.Stop(context.Background())
	}()
	waitFor(t, "Stop to report the attachment not Ready", func() bool {
		c := meta.FindStatusCondition(lh.listenerAttachment().Status.Conditions, galacticv1alpha1.EdgeAttachmentReady)
		return c.Reason == "ShuttingDown"
	})
	select {
	case <-stopped:
		t.Fatal("Stop closed the sockets without waiting StopDelay")
	default:
	}
	if !lh.l.Serving() {
		t.Fatal("the sockets closed before StopDelay passed")
	}
	<-stopped
	if lh.l.Serving() {
		t.Fatal("still serving after Stop")
	}
}

func TestNewListenerAfterStart(t *testing.T) {
	h := newHarness(t)
	h.start()
	if _, err := NewListener(h.a, ListenerConfig{Namespace: listenerNS, Name: listenerName, UDPPort: 8443,
		Server: &fakeServer{}}); err == nil {
		t.Fatal("NewListener accepted a started adapter")
	}
}
