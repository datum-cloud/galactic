// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package masque

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/wake"
	"go.datum.net/galactic/internal/edge/provider"
)

// SocketAccess is the capability a listener attachment requests.
const SocketAccess = "SocketAccess"

// ListenerServer serves CONNECT-IP on the sockets a Listener binds.
// connectip.Server implements it. Close ends every connection, sending each
// HTTP/3 client a CONNECTION_CLOSE on the socket it serves, and must allow
// a second call.
type ListenerServer interface {
	Serve(net.PacketConn) error
	ServeTLS(net.Listener) error
	Close() error
}

// ListenFunc opens the UDP socket, and the TCP listener when tcpPort is not
// zero, on address in the VRF vrf.
type ListenFunc func(ctx context.Context, vrf string, address netip.Addr, udpPort, tcpPort uint16,
) (net.PacketConn, net.Listener, error)

// ListenerConfig configures a Listener.
type ListenerConfig struct {
	// Namespace and Name are the EdgeService that grants SocketAccess and
	// PublicListener on the provider's ingress gVPC.
	Namespace, Name string
	// UDPPort is the backend port HTTP/3 serves on. TCPPort is the one
	// HTTP/2 serves on, or zero to serve HTTP/3 only.
	UDPPort, TCPPort uint16
	// Server serves CONNECT-IP on the bound sockets.
	Server ListenerServer
	// Listen opens the sockets. Nil means ListenVRF.
	Listen ListenFunc
	// StopDelay is how long Stop keeps the sockets open after it reports
	// the attachment not Ready, while core and the gateways stop sending
	// it new flows. Zero closes them at once.
	StopDelay  time.Duration
	Prepare    func(context.Context) error
	Invalidate func()
	// Bound, when set, runs after the listener binds its sockets, so what
	// reads Serving looks again.
	Bound func()
	// Attached, when set, runs when the listener creates its attachment or
	// reads one with another UID, as when it was recreated, so what stamps
	// acknowledgments after its creation looks again.
	Attached func()
}

// Listener serves the provider's public listener (PublicListener/v1). It
// keeps one SocketAccess attachment of the pod to the listener's
// EdgeService, binds the HTTP/3 and HTTP/2 sockets to the attachment's pod
// VRF on its address once galactic-edge programs it, and reports the
// attachment Ready only while both serve and the instance holds its lease.
// Gateways send new flows only to an attachment that is Ready.
//
// Create it with NewListener before Adapter.Start, run Run beside
// Adapter.Run, and on shutdown call Stop, which closes the server, and
// Delete before Adapter.Shutdown releases the lease.
type Listener struct {
	a   *Adapter
	cfg ListenerConfig
	log *slog.Logger

	// rec serializes reconcile, Stop and Delete.
	rec sync.Mutex

	// stopping is set once Stop closes the server, so that a serve loop
	// ending for that reason is expected rather than a failure.
	stopping atomic.Bool

	// The fields below are guarded by rec.

	// svcUID is the EdgeService's UID once read. attUID is the UID of the
	// attachment last read under its derived name.
	svcUID  string
	attUID  types.UID
	refusal string
	closing bool
	// trigger wakes Run. failed is set by a pass that must be repeated after
	// a backoff, as when a read or write failed; rec guards it.
	trigger *wake.Trigger
	failed  bool

	// attName is the name of the attachment once the service is resolved,
	// for readers that do not hold rec.
	attName atomic.Pointer[string]

	// mu guards bound, which Serving reads from the readiness probe.
	mu    sync.Mutex
	bound *boundSockets
}

// boundSockets is one binding of the server to a programmed attachment.
type boundSockets struct {
	key  string
	pc   net.PacketConn
	ln   *trackingListener
	once sync.Once
	// done is closed when either serve loop returns or the sockets close.
	done    chan struct{}
	stopped func()
}

// trackingListener records the connections it accepted, so that closing a
// binding also ends its HTTP/2 connections. Closing the UDP socket ends
// every QUIC connection on it, but the HTTP/2 server keeps serving accepted
// TCP connections after their listener closes.
type trackingListener struct {
	net.Listener
	mu     sync.Mutex
	closed bool
	conns  map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	l    *trackingListener
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		delete(c.l.conns, c)
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c, l: l}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		_ = c.Close()
		return nil, net.ErrClosed
	}
	l.conns[tc] = struct{}{}
	return tc, nil
}

// closeAll closes the listener and every connection it accepted.
func (l *trackingListener) closeAll() {
	_ = l.Close()
	l.mu.Lock()
	l.closed = true
	conns := make([]*trackedConn, 0, len(l.conns))
	for c := range l.conns {
		conns = append(conns, c)
	}
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (b *boundSockets) stop() {
	b.once.Do(func() {
		close(b.done)
		if b.stopped != nil {
			b.stopped()
		}
	})
}

func (b *boundSockets) serving() bool {
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

func (b *boundSockets) close() {
	b.stop()
	_ = b.pc.Close()
	if b.ln != nil {
		b.ln.closeAll()
	}
}

// NewListener returns a Listener for a, which must not have started. The
// adapter then leaves the listener's attachment to the Listener: it neither
// adopts it on start nor admits a grant naming the listener's service.
func NewListener(a *Adapter, cfg ListenerConfig) (*Listener, error) {
	switch {
	case cfg.Namespace == "" || cfg.Name == "":
		return nil, errors.New("listener EdgeService namespace and name are required")
	case cfg.UDPPort == 0:
		return nil, errors.New("listener UDP port is required")
	case cfg.Server == nil:
		return nil, errors.New("listener server is required")
	}
	if cfg.Listen == nil {
		cfg.Listen = ListenVRF
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inst != nil {
		return nil, errors.New("the listener must be created before the adapter starts")
	}
	l := &Listener{a: a, cfg: cfg, log: a.log.With("listener", cfg.Namespace+"/"+cfg.Name), trigger: wake.NewTrigger()}
	a.listener = l
	return l, nil
}

// isListenerService reports whether ref names the listener's EdgeService.
func (l *Listener) isListenerService(namespace, name string) bool {
	return l != nil && namespace == l.cfg.Namespace && name == l.cfg.Name
}

// Serving reports whether the listener's sockets are bound and both serve
// loops are running.
func (l *Listener) Serving() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bound != nil && l.bound.serving()
}

// Run reconciles the listener until ctx ends: when a watch of the pod's
// attachments or the listener's EdgeService reports a change, when the
// instance's lease or the endpoints' readiness changes, when its sockets stop
// serving, and after a backoff when a pass failed. Nothing polls.
func (l *Listener) Run(ctx context.Context) {
	(&wake.Loop{Trigger: l.trigger, Backoff: wake.Backoff{Min: l.a.cfg.Retry, Max: 5 * l.a.cfg.Retry},
		Pass: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, checkTimeout)
			defer cancel()
			return l.reconcile(ctx)
		}}).Run(ctx)
}

// AttachmentName is the name of the pod's attachment to the listener's
// EdgeService, or empty before the service is resolved or for a nil
// Listener.
func (l *Listener) AttachmentName() string {
	if l == nil {
		return ""
	}
	if name := l.attName.Load(); name != nil {
		return *name
	}
	return ""
}

// poke wakes Run. It does nothing for a nil Listener.
func (l *Listener) poke() {
	if l != nil {
		l.trigger.Fire()
	}
}

// Poke wakes Run, as when what Config.Prepare reports changed.
func (l *Listener) Poke() { l.poke() }

// errListenerRetry is the error of a pass that must be repeated.
var errListenerRetry = errors.New("masque: the listener reconciliation must be repeated")

// retry marks the pass in progress as one to repeat after a backoff. rec must
// be held.
func (l *Listener) retry() { l.failed = true }

// reconcile makes one pass: it resolves the EdgeService, creates the
// attachment when it is missing, binds the sockets to the programmed
// attachment and reports its Ready condition.
func (l *Listener) reconcile(ctx context.Context) error {
	l.rec.Lock()
	defer l.rec.Unlock()
	l.failed = false
	l.reconcileLocked(ctx)
	if l.failed {
		return errListenerRetry
	}
	return nil
}

func (l *Listener) reconcileLocked(ctx context.Context) {
	if l.closing {
		return
	}
	if !l.resolveService(ctx) {
		return
	}
	name := provider.AttachmentName(l.svcUID, l.a.cfg.Pod.UID)
	l.attName.Store(&name)
	var att galacticv1alpha1.EdgeAttachment
	err := l.a.cfg.Client.Get(ctx, client.ObjectKey{Namespace: l.a.cfg.Pod.Namespace, Name: name}, &att)
	switch {
	case apierrors.IsNotFound(err):
		l.unbind("attachment missing")
		l.attUID = ""
		l.request(ctx, name)
		return
	case err != nil:
		l.log.Debug("listener attachment not read", "attachment", name, "error", err)
		l.retry()
		return
	}
	if err := l.verify(&att); err != nil {
		l.unbind("attachment name taken")
		l.log.Error("listener attachment cannot be used", "error", err)
		return
	}
	if att.UID != l.attUID {
		l.unbind("attachment replaced")
		l.attUID = att.UID
		if l.cfg.Attached != nil {
			l.cfg.Attached()
		}
	}
	if att.DeletionTimestamp != nil {
		l.unbind("attachment deleted")
		return
	}
	if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentAdmitted); c != nil &&
		c.Status == metav1.ConditionFalse {
		l.unbind("attachment refused")
		if c.Reason != l.refusal {
			l.refusal = c.Reason
			l.log.Error("listener attachment refused", "attachment", name, "reason", c.Reason, "message", c.Message)
		}
		return
	}
	l.refusal = ""
	// A draining attachment keeps serving its open connections: core and
	// the gateways stop new flows to it, and galactic-edge removes it once
	// its drain deadline passes.
	draining := meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentDraining)
	if !meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentProgrammed) {
		l.unbind("attachment not programmed")
		_ = l.a.setReady(ctx, &att, false, "NotProgrammed", "waiting for galactic-edge to program the attachment")
		return
	}
	addr, err := netip.ParseAddr(att.Status.Address)
	switch {
	case att.Status.NodeName != l.a.cfg.Pod.Node:
		err = fmt.Errorf("attachment %s is on node %q, not this pod's", att.Name, att.Status.NodeName)
	case att.Status.PodVRF == "":
		err = fmt.Errorf("attachment %s is programmed without a pod VRF", att.Name)
	case err != nil:
		err = fmt.Errorf("attachment %s address %q: %w", att.Name, att.Status.Address, err)
	}
	if err != nil {
		l.unbind("attachment unusable")
		l.log.Error("listener attachment cannot be served", "error", err)
		_ = l.a.setReady(ctx, &att, false, "DataPlaneFailed", err.Error())
		return
	}
	if err := l.bind(ctx, &att, addr); err != nil {
		l.log.Error("listener sockets not bound", "attachment", name, "error", err)
		_ = l.a.setReady(ctx, &att, false, "DataPlaneFailed", err.Error())
		l.retry()
		return
	}
	if !l.a.Ready() {
		_ = l.a.setReady(ctx, &att, false, "AwaitingLease", "the listener is Ready once the instance holds its lease")
		return
	}
	if l.cfg.Prepare != nil {
		if err := l.cfg.Prepare(ctx); err != nil {
			_ = l.a.setReady(ctx, &att, false, "EndpointsNotReady", err.Error())
			// The endpoint controller wakes the listener when it is ready;
			// the retry covers a pass whose wakeup nothing sent.
			l.retry()
			return
		}
	}
	if draining {
		return
	}
	if err := l.a.setReady(ctx, &att, true, "Serving", "the provider is serving the public listener"); err != nil {
		l.log.Warn("could not report the listener attachment Ready", "attachment", name, "error", err)
		l.retry()
	}
}

// resolveService reads the listener's EdgeService and returns whether its
// UID is known. When the service was deleted or recreated, the attachment
// pinned to its old UID is unbound and deleted.
func (l *Listener) resolveService(ctx context.Context) bool {
	var svc galacticv1alpha1.EdgeService
	err := l.a.cfg.Client.Get(ctx, client.ObjectKey{Namespace: l.cfg.Namespace, Name: l.cfg.Name}, &svc)
	var uid string
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		l.log.Debug("listener EdgeService not read", "error", err)
		l.retry()
		return l.svcUID != ""
	default:
		uid = string(svc.UID)
	}
	if uid == l.svcUID {
		if uid == "" {
			l.log.Debug("listener EdgeService not found")
		}
		return uid != ""
	}
	l.unbind("EdgeService changed")
	l.svcUID, l.attUID, l.refusal = uid, "", ""
	if err := l.deleteStale(ctx); err != nil {
		l.log.Warn("could not delete listener attachments of an earlier EdgeService", "error", err)
		l.retry()
	}
	if uid == "" {
		l.log.Warn("listener EdgeService not found")
		return false
	}
	l.log.Info("listener EdgeService resolved", "uid", uid)
	return true
}

// deleteStale deletes the pod's attachments to the listener's service under
// any UID other than the current one.
func (l *Listener) deleteStale(ctx context.Context) error {
	return l.deleteAttachments(ctx, func(ref galacticv1alpha1.EdgeServiceReference) bool {
		return ref.UID != l.svcUID
	})
}

// deleteAttachments deletes the pod's attachments to the listener's service
// whose reference match selects, each with its UID as a precondition.
func (l *Listener) deleteAttachments(ctx context.Context, match func(galacticv1alpha1.EdgeServiceReference) bool,
) error {
	var list galacticv1alpha1.EdgeAttachmentList
	if err := l.a.cfg.Client.List(ctx, &list, client.InNamespace(l.a.cfg.Pod.Namespace)); err != nil {
		return fmt.Errorf("list EdgeAttachments: %w", err)
	}
	var errs []error
	for i := range list.Items {
		att := &list.Items[i]
		ref := att.Spec.ServiceRef
		if att.Spec.PodUID != l.a.cfg.Pod.UID || !l.isListenerService(ref.Namespace, ref.Name) ||
			att.Name != provider.AttachmentName(ref.UID, l.a.cfg.Pod.UID) || !match(ref) {
			continue
		}
		uid := att.UID
		err := l.a.cfg.Client.Delete(ctx, att, client.Preconditions{UID: &uid})
		switch {
		case client.IgnoreNotFound(err) == nil:
			l.log.Info("listener attachment deleted", "attachment", att.Name, "uid", uid)
		case apierrors.IsConflict(err):
			// A replacement holds the name; the next pass reads it.
		default:
			errs = append(errs, fmt.Errorf("delete attachment %s: %w", att.Name, err))
		}
	}
	return errors.Join(errs...)
}

// request creates the listener attachment.
func (l *Listener) request(ctx context.Context, name string) {
	att := &galacticv1alpha1.EdgeAttachment{
		ObjectMeta: metav1.ObjectMeta{Namespace: l.a.cfg.Pod.Namespace, Name: name},
		Spec: galacticv1alpha1.EdgeAttachmentSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: l.a.cfg.Provider},
			ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: l.cfg.Namespace, Name: l.cfg.Name,
				UID: l.svcUID},
			InstanceRef:     galacticv1alpha1.EdgeInstanceReference{Name: l.a.inst.Name},
			PodUID:          l.a.cfg.Pod.UID,
			ContractVersion: ContractVersion,
			Capabilities:    []galacticv1alpha1.EdgeCapability{{Name: SocketAccess, Version: "v1"}},
		},
	}
	created, err := provider.CreateAttachment(ctx, l.a.cfg.Client, att)
	if err != nil {
		l.log.Warn("listener attachment not created", "attachment", name, "error", err)
		l.retry()
		return
	}
	l.attUID = created.UID
	if l.cfg.Attached != nil {
		l.cfg.Attached()
	}
	l.log.Info("listener attachment requested", "attachment", name)
}

// verify checks the immutable references of the attachment under the
// listener's derived name.
func (l *Listener) verify(att *galacticv1alpha1.EdgeAttachment) error {
	s := att.Spec
	if s.PodUID != l.a.cfg.Pod.UID || s.ProviderRef.Name != l.a.cfg.Provider ||
		s.InstanceRef.Name != l.a.inst.Name || s.ServiceRef.UID != l.svcUID ||
		!l.isListenerService(s.ServiceRef.Namespace, s.ServiceRef.Name) {
		return fmt.Errorf("%w: EdgeAttachment %s names pod %q, instance %q and service %s/%s (%s)",
			provider.ErrNameTaken, att.Name, s.PodUID, s.InstanceRef.Name, s.ServiceRef.Namespace, s.ServiceRef.Name,
			s.ServiceRef.UID)
	}
	return nil
}

// bind serves the listener on address in vrf. It keeps a binding that is
// still serving on the same VRF and address, and replaces any other.
func (l *Listener) bind(ctx context.Context, att *galacticv1alpha1.EdgeAttachment, address netip.Addr) error {
	vrf := att.Status.PodVRF
	key := vrf + "/" + address.String()
	l.mu.Lock()
	b := l.bound
	l.mu.Unlock()
	if b != nil && b.key == key && b.serving() {
		return nil
	}
	if l.cfg.Prepare != nil {
		if err := l.a.updateReady(ctx, att, false, "EndpointsNotReady",
			"preparing a new managed listener binding"); err != nil {
			return err
		}
	}
	l.unbind("attachment reprogrammed")
	pc, ln, err := l.cfg.Listen(ctx, vrf, address, l.cfg.UDPPort, l.cfg.TCPPort)
	if err != nil {
		return err
	}
	b = &boundSockets{key: key, pc: pc, done: make(chan struct{}), stopped: l.stoppedServing}
	if ln != nil {
		b.ln = &trackingListener{Listener: ln, conns: map[*trackedConn]struct{}{}}
	}
	go func() {
		err := l.cfg.Server.Serve(pc)
		if b.serving() && !l.stopping.Load() {
			l.log.Error("listener HTTP/3 server stopped", "error", err)
		}
		b.stop()
	}()
	if b.ln != nil {
		go func() {
			err := l.cfg.Server.ServeTLS(b.ln)
			if b.serving() && !l.stopping.Load() {
				l.log.Error("listener HTTP/2 server stopped", "error", err)
			}
			b.stop()
		}()
	}
	l.mu.Lock()
	l.bound = b
	l.mu.Unlock()
	if l.cfg.Bound != nil {
		l.cfg.Bound()
	}
	l.log.Info("serving listener", "vrf", vrf, "address", address, "udpPort", l.cfg.UDPPort,
		"tcpPort", l.cfg.TCPPort)
	return nil
}

// stoppedServing runs when a binding's serve loops end: the listener
// invalidates the endpoints' preparation, if it asked to, and looks again.
func (l *Listener) stoppedServing() {
	if l.cfg.Invalidate != nil {
		l.cfg.Invalidate()
	}
	l.poke()
}

// unbind closes the listener's sockets, if any.
func (l *Listener) unbind(reason string) {
	l.mu.Lock()
	b := l.bound
	l.bound = nil
	l.mu.Unlock()
	if b == nil {
		return
	}
	b.close()
	l.log.Info("listener sockets closed", "reason", reason)
}

// Stop reports the listener attachment not Ready, so gateways send it no
// new flows, and keeps the sockets open for StopDelay or until ctx ends
// while they stop. It then closes the server, which sends every client a
// close on the still open sockets, and only then closes the sockets: with
// the UDP socket closed first, the server could send no close, and clients
// would learn of it only at their idle timeout. Reconcile does nothing
// afterwards.
func (l *Listener) Stop(ctx context.Context) {
	l.rec.Lock()
	defer l.rec.Unlock()
	l.closing = true
	if l.svcUID != "" {
		var att galacticv1alpha1.EdgeAttachment
		key := client.ObjectKey{Namespace: l.a.cfg.Pod.Namespace, Name: provider.AttachmentName(l.svcUID,
			l.a.cfg.Pod.UID)}
		if err := l.a.cfg.Client.Get(ctx, key, &att); err == nil && att.UID == l.attUID &&
			att.DeletionTimestamp == nil {
			_ = l.a.setReady(ctx, &att, false, "ShuttingDown", "the provider is shutting down")
		}
	}
	if l.Serving() && l.cfg.StopDelay > 0 {
		t := time.NewTimer(l.cfg.StopDelay)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
		}
	}
	// The server waits for every request to end, so the wait is bounded by
	// ctx; the sockets close regardless, which ends whatever is left.
	l.stopping.Store(true)
	closed := make(chan error, 1)
	go func() { closed <- l.cfg.Server.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			l.log.Warn("closing the listener's server", "error", err)
		}
	case <-ctx.Done():
		l.log.Warn("the listener's server did not close in time; closing its sockets", "error", ctx.Err())
	}
	l.unbind(reasonShuttingDown)
}

// Delete deletes the pod's listener attachments. Call it after Stop and
// before Adapter.Shutdown releases the lease.
func (l *Listener) Delete(ctx context.Context) error {
	l.rec.Lock()
	defer l.rec.Unlock()
	l.closing = true
	l.unbind(reasonShuttingDown)
	return l.deleteAttachments(ctx, func(galacticv1alpha1.EdgeServiceReference) bool { return true })
}

// ListenVRF opens a UDP socket, and a TCP listener when tcpPort is not
// zero, on address, each bound to the VRF device vrf. Binding a socket to
// a device needs no capability as long as the socket is not already bound
// to one.
func ListenVRF(ctx context.Context, vrf string, address netip.Addr, udpPort, tcpPort uint16,
) (net.PacketConn, net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, vrf)
		}); err != nil {
			return err
		}
		return serr
	}}
	udp, tcp := "udp6", "tcp6"
	if address.Is4() {
		udp, tcp = "udp4", "tcp4"
	}
	pc, err := lc.ListenPacket(ctx, udp, net.JoinHostPort(address.String(), strconv.Itoa(int(udpPort))))
	if err != nil {
		return nil, nil, fmt.Errorf("listen on UDP %s port %d in VRF %s: %w", address, udpPort, vrf, err)
	}
	if tcpPort == 0 {
		return pc, nil, nil
	}
	ln, err := lc.Listen(ctx, tcp, net.JoinHostPort(address.String(), strconv.Itoa(int(tcpPort))))
	if err != nil {
		_ = pc.Close()
		return nil, nil, fmt.Errorf("listen on TCP %s port %d in VRF %s: %w", address, tcpPort, vrf, err)
	}
	return pc, ln, nil
}
