// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"tailscale.com/types/key"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
)

const (
	testReason   = "Test"
	podNS        = "edge"
	providerName = "tailnet"
	nodeName     = "edge-1"
	testPodUID   = "pod-uid"
)

var params = claim.Params{Duration: 15 * time.Second, MaxDrift: 0.001, Margin: 500 * time.Millisecond}

func startAPI(t *testing.T) client.Client {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("KUBEBUILDER_ASSETS not set in CI")
		}
		t.Skip("KUBEBUILDER_ASSETS not set")
	}
	te := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "..", "config", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := te.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = te.Stop() })
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	utilruntime.Must(coordinationv1.AddToScheme(scheme))
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{podNS, tenantNS} {
		if err := c.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// clock is a monotonic clock tests advance by hand.
type clock struct {
	mu  sync.Mutex
	now time.Duration
}

func (c *clock) read() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += d
}

// packetDevice is a packet device that delivers nothing until closed.
type packetDevice struct {
	closed chan struct{}
	once   sync.Once
}

func (d *packetDevice) Read([]byte) (int, error) {
	<-d.closed
	return 0, io.EOF
}

func (d *packetDevice) Write(b []byte) (int, error) { return len(b), nil }

func (d *packetDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// fakeEngine records what it was started with and serves the netmap the
// test sets.
type fakeEngine struct {
	params EngineParams

	mu     sync.Mutex
	nm     datapath.Netmap
	inPoll bool
	routes []netip.Prefix
	closed bool
}

func (e *fakeEngine) Netmap(context.Context) (datapath.Netmap, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nm, nil
}

func (e *fakeEngine) InPoll() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inPoll
}

func (e *fakeEngine) SetRoutes(_ context.Context, r []netip.Prefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.routes = r
	return nil
}

func (e *fakeEngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	return nil
}

func (e *fakeEngine) set(nm datapath.Netmap, inPoll bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nm, e.inPoll = nm, inPoll
}

// testLog logs to stderr under go test -v.
func testLog() *slog.Logger {
	if testing.Verbose() {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type harness struct {
	t       *testing.T
	c       client.Client
	clk     *clock
	p       *Provider
	tn      *galacticv1alpha1.Tailnet
	svc     *galacticv1alpha1.EdgeService
	cancel  context.CancelFunc
	done    chan error
	mu      sync.Mutex
	engines []*fakeEngine
	devices []string
}

func (h *harness) engine() *fakeEngine {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.engines) == 0 {
		return nil
	}
	return h.engines[len(h.engines)-1]
}

// eventually polls cond until it holds.
func (h *harness) eventually(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fence fences the instance's lease as galactic-controller does. The provider
// renews the lease concurrently, so a renewal between the read and the fence
// is a conflict, and the fence is retried on the renewed record.
func (h *harness) fence(ctx context.Context, name string) {
	h.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		l, err := h.p.cfg.Claims.Store.Get(ctx, name)
		if err != nil {
			h.t.Fatal(err)
		}
		err = provider.Fence(ctx, h.c, podNS, l)
		if err == nil {
			return
		}
		if !errors.Is(err, claim.ErrConflict) || time.Now().After(deadline) {
			h.t.Fatal(err)
		}
	}
}

// claims is the instance's lease store, on the harness's clock.
func (h *harness) claims() *claim.Instance {
	return &claim.Instance{ID: "holder", Clock: h.clk.read, Params: params,
		Store: provider.InstanceStore{Client: h.c, Namespace: podNS, Now: func() time.Time { return time.Now() }}}
}

// start creates a tailnet whose first three shards are in use, its
// EdgeService, and a provider in slot 0 of 2, which holds shards 0 and 2.
func start(t *testing.T, opts ...func(*Config)) *harness {
	t.Helper()
	c := startAPI(t)
	ctx := context.Background()
	tn := fixtureTailnet(0)
	tn.UID = ""
	if err := c.Create(ctx, tn); err != nil {
		t.Fatal(err)
	}
	tn.Status.NextDeviceIndex = 2*tailnet.SlotsPerShard + 1
	if err := c.Status().Update(ctx, tn); err != nil {
		t.Fatal(err)
	}
	svc, err := tailnet.DesiredEdgeService(tn, providerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}

	h := &harness{t: t, c: c, clk: &clock{}, tn: tn, svc: svc, done: make(chan error, 1)}
	cfg := Config{
		Client: c, Provider: providerName, Slot: 0, Slots: 2, Claims: h.claims(),
		Pod: Pod{Namespace: podNS, Name: "tailnet-provider-0", UID: testPodUID, Node: nodeName, BootID: "boot"},
		OpenDevice: func(name string) (datapath.PacketDevice, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.devices = append(h.devices, name)
			return &packetDevice{closed: make(chan struct{})}, nil
		},
		StartEngine: func(_ context.Context, p EngineParams) (Engine, error) {
			e := &fakeEngine{params: p, routes: p.Routes}
			h.mu.Lock()
			defer h.mu.Unlock()
			h.engines = append(h.engines, e)
			return e, nil
		},
		Tick: 20 * time.Millisecond, Renew: 20 * time.Millisecond,
		Now: func() time.Time { return now },
		Log: testLog(),
	}
	for _, o := range opts {
		o(&cfg)
	}
	h.launch(cfg)
	return h
}

// launch runs a provider with cfg until the test ends, and waits until it
// holds its lease.
func (h *harness) launch(cfg Config) {
	t, c, ctx := h.t, h.c, context.Background()
	t.Helper()
	var err error
	h.p, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	h.cancel = cancel
	go func() {
		h.done <- h.p.Run(runCtx, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 10*time.Second)
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-h.done
	})

	// The first Acquire creates the lease unheld; the takeover wait then
	// passes on the instance's clock.
	h.eventually("the instance's lease object", func() bool {
		var l coordinationv1.Lease
		return c.Get(ctx, types.NamespacedName{Namespace: podNS, Name: provider.InstanceName(testPodUID)}, &l) == nil
	})
	// The provider timestamps its observation of the new lease after its
	// create returns, which can land after an advance; the wait then never
	// passes on that advance, so the clock advances again each second
	// without the lease. Acquire dates the lease from the clock before its
	// API calls, so on a slow API server an advance can land while a
	// takeover is in flight and the lease arrives already expired. The
	// provider then drops it and waits again, and nothing advances the
	// clock after start returns, so only a lease valid now counts.
	advanced := time.Time{}
	h.eventually("the lease", func() bool {
		if l := h.p.currentLease(); l != nil && l.Valid(h.clk.read()) {
			return true
		}
		if time.Since(advanced) > time.Second {
			h.clk.advance(params.TakeoverWait() + time.Second)
			advanced = time.Now()
		}
		return false
	})
}

func (h *harness) attachmentName() string {
	return provider.AttachmentName(string(h.svc.UID), testPodUID)
}

// program writes the status galactic-controller and galactic-edge write
// once they admit and program the attachment. The provider writes the
// attachment's Ready condition concurrently, so a conflict rereads and
// writes again.
func (h *harness) program() {
	h.t.Helper()
	ctx := context.Background()
	h.eventually("the attachment programmed", func() bool {
		var att galacticv1alpha1.EdgeAttachment
		if h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: h.attachmentName()}, &att) != nil {
			return false
		}
		for _, typ := range []string{galacticv1alpha1.EdgeAttachmentAdmitted,
			galacticv1alpha1.EdgeAttachmentProgrammed} {
			meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: typ,
				Status: metav1.ConditionTrue, Reason: testReason, ObservedGeneration: att.Generation})
		}
		att.Status.NodeName, att.Status.PacketDevice = nodeName, "tnl0"
		att.Status.Address, att.Status.HostLink = "2001:db8:7:0:1:ffff:0:1", "host0"
		err := h.c.Status().Update(ctx, &att)
		if err != nil && !apierrors.IsConflict(err) {
			h.t.Fatal(err)
		}
		return err == nil
	})
}

func (h *harness) route(shard netip.Prefix) (*galacticv1alpha1.EdgeRoute, error) {
	var r galacticv1alpha1.EdgeRoute
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: podNS,
		Name: provider.RouteName(h.tn.Spec.VPCRef.UID, shard)}, &r)
	return &r, err
}

// accept writes the status galactic-controller writes when it accepts the
// route's claim.
func (h *harness) accept(shard netip.Prefix) {
	h.t.Helper()
	r, err := h.route(shard)
	if err != nil {
		h.t.Fatal(err)
	}
	cl := r.Spec.Claim
	r.Status.Accepted = &galacticv1alpha1.EdgeRouteHolder{Epoch: cl.Epoch, Attachment: cl.Attachment,
		AttachmentUID: "att-uid", Instance: cl.HolderInstance, InstanceEpoch: cl.InstanceEpoch}
	meta.SetStatusCondition(&r.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeRouteAccepted,
		Status: metav1.ConditionTrue, Reason: testReason, ObservedGeneration: r.Generation})
	if err := h.c.Status().Update(context.Background(), r); err != nil {
		h.t.Fatal(err)
	}
}

// TestProviderLifecycle: the provider registers its instance, holds its
// lease, requests one PacketAccess attachment for the tailnet's
// EdgeService, starts an engine once the attachment is programmed, claims
// exactly the shards assigned to its slot, and forwards for a device only
// in a shard core accepted. Losing the instance lease stops every shard
// forwarding. Shutdown releases the routes, the attachment and the lease.
func TestProviderLifecycle(t *testing.T) {
	h := start(t)
	ctx := context.Background()

	var inst galacticv1alpha1.EdgeInstance
	if err := h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: provider.InstanceName(testPodUID)},
		&inst); err != nil {
		t.Fatalf("instance: %v", err)
	}

	h.program()
	h.eventually("the engine", func() bool { return h.engine() != nil })
	e := h.engine()
	if e.params.Tailnet != (types.NamespacedName{Namespace: tenantNS, Name: "devices"}) {
		t.Errorf("engine tailnet = %v", e.params.Tailnet)
	}
	if want := destinations(h.tn); !slices.Equal(e.params.Routes, want) {
		t.Errorf("engine routes = %v, want the tailnet's destinations %v", e.params.Routes, want)
	}
	var att galacticv1alpha1.EdgeAttachment
	if err := h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: h.attachmentName()}, &att); err != nil {
		t.Fatal(err)
	}
	caps := make([]string, 0, len(att.Spec.Capabilities))
	for _, c := range att.Spec.Capabilities {
		caps = append(caps, c.Name)
	}
	if !slices.Equal(caps, []string{PacketAccess}) || att.Spec.PacketDevice == nil {
		t.Errorf("attachment capabilities %v, packet device %v", caps, att.Spec.PacketDevice)
	}
	h.eventually("Ready", func() bool {
		var cur galacticv1alpha1.EdgeAttachment
		_ = h.c.Get(ctx, client.ObjectKeyFromObject(&att), &cur)
		return meta.IsStatusConditionTrue(cur.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady)
	})

	shards, _ := tailnet.ShardPrefixes(h.tn)
	for _, s := range []netip.Prefix{shards[0], shards[2]} {
		h.eventually("the claim of "+s.String(), func() bool {
			r, err := h.route(s)
			return err == nil && r.Spec.Claim != nil && r.Spec.Claim.Attachment == h.attachmentName() &&
				r.Spec.Claim.HolderInstance == inst.Name
		})
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := h.route(shards[1]); !apierrors.IsNotFound(err) {
		t.Errorf("shard 1, assigned to slot 1, has a route: %v", err)
	}
	for _, s := range shards[3:] {
		if _, err := h.route(s); !apierrors.IsNotFound(err) {
			t.Fatalf("unused shard %s has a route: %v", s, err)
		}
	}

	// A device in shard 0 forwards once its shard is accepted; one in
	// shard 2 does not until that shard is.
	k0, k2 := key.NewNode().Public(), key.NewNode().Public()
	d0 := fixtureDevice(h.tn, "d0", k0, shards[0], "2001:db8:7:0:1::1", reachable)
	d2 := fixtureDevice(h.tn, "d2", k2, shards[2], "2001:db8:7:0:1:2:0:1", reachable)
	for _, d := range []*galacticv1alpha1.TailnetDevice{&d0, &d2} {
		if err := h.c.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	e.set(datapath.Netmap{Peers: []datapath.Peer{peer(k0, "2001:db8:7:0:1::1"), peer(k2, "2001:db8:7:0:1:2:0:1")}},
		true)
	table := func() *datapath.Table {
		h.p.mu.Lock()
		defer h.p.mu.Unlock()
		for _, a := range h.p.attachments {
			if a.tun != nil {
				return a.tun.Table()
			}
		}
		return nil
	}
	addr0, addr2 := netip.MustParseAddr("2001:db8:7:0:1::1"), netip.MustParseAddr("2001:db8:7:0:1:2:0:1")
	h.accept(shards[0])
	h.eventually("device 0 admitted", func() bool { return table().Has(addr0, k0) })
	if table().Has(addr2, k2) {
		t.Error("a device in a shard core has not accepted is admitted")
	}
	h.accept(shards[2])
	h.eventually("device 2 admitted", func() bool { return table().Has(addr2, k2) })
	if !table().Forwarding() {
		t.Fatal("not forwarding while the lease is held")
	}

	// galactic-controller fences the lease; every shard stops forwarding.
	h.fence(ctx, inst.Name)
	h.eventually("forwarding to stop", func() bool { return !table().Forwarding() })
	if h.p.Ready() {
		t.Error("Ready without the lease")
	}

	// Shutdown with the lease lost leaves the claims to core, deletes the
	// attachment and stops the engine.
	h.cancel()
	if err := <-h.done; err != nil {
		t.Errorf("Run: %v", err)
	}
	h.done <- nil
	if !e.closed {
		t.Error("engine not closed")
	}
	err := h.c.Get(ctx, client.ObjectKeyFromObject(&att), &att)
	if !apierrors.IsNotFound(err) && att.DeletionTimestamp == nil {
		t.Errorf("attachment not deleted: %v", err)
	}
}

// TestShutdownReleasesClaims: a provider shutting down with its lease held
// releases each route claim and then the lease.
func TestShutdownReleasesClaims(t *testing.T) {
	h := start(t)
	ctx := context.Background()
	h.program()
	shards, _ := tailnet.ShardPrefixes(h.tn)
	// Shards 0 and 2 are claimed in one pass, but the test must not cancel
	// between the two claims.
	for _, s := range []netip.Prefix{shards[0], shards[2]} {
		h.eventually("the claim of "+s.String(), func() bool {
			r, err := h.route(s)
			return err == nil && r.Spec.Claim != nil
		})
	}
	h.cancel()
	if err := <-h.done; err != nil {
		t.Errorf("Run: %v", err)
	}
	h.done <- nil
	for _, s := range []netip.Prefix{shards[0], shards[2]} {
		r, err := h.route(s)
		if err != nil {
			t.Fatal(err)
		}
		if r.Spec.Claim == nil || !r.Spec.Claim.Released {
			t.Errorf("route of %s not released: %+v", s, r.Spec.Claim)
		}
	}
	var lease coordinationv1.Lease
	if err := h.c.Get(ctx, types.NamespacedName{Namespace: podNS, Name: provider.InstanceName(testPodUID)},
		&lease); err != nil {
		t.Fatal(err)
	}
	if lease.Annotations[galacticv1alpha1.EdgeLeaseReleasedAnnotation] != "true" {
		t.Errorf("lease not released: %v", lease.Annotations)
	}
}

// TestAttachmentsAreSeparate: two tailnets on one instance get two
// attachments, each with its own engine and table.
func TestAttachmentsAreSeparate(t *testing.T) {
	h := start(t)
	ctx := context.Background()
	second := fixtureTailnet(0)
	second.Name, second.UID = "laptops", ""
	second.Spec.DevicePrefix = "2001:db8:7:0:2::/80"
	if err := h.c.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	svc, err := tailnet.DesiredEdgeService(second, providerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.c.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}
	h.program()
	var att galacticv1alpha1.EdgeAttachment
	name := provider.AttachmentName(string(svc.UID), testPodUID)
	h.eventually("the second attachment", func() bool {
		return h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: name}, &att) == nil
	})
	if att.Spec.ServiceRef.UID != string(svc.UID) {
		t.Errorf("second attachment names service %s", att.Spec.ServiceRef.UID)
	}
	h.eventually("both engines", func() bool {
		h.p.mu.Lock()
		defer h.p.mu.Unlock()
		n := 0
		for _, a := range h.p.attachments {
			if a.engine != nil {
				n++
			}
		}
		return n == 1
	})
	// Program the second attachment too. The provider writes its Ready
	// condition concurrently, so read it fresh and write again on a
	// conflict, as program does.
	h.eventually("the second attachment programmed", func() bool {
		if err := h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: name}, &att); err != nil {
			return false
		}
		for _, typ := range []string{galacticv1alpha1.EdgeAttachmentAdmitted,
			galacticv1alpha1.EdgeAttachmentProgrammed} {
			meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: typ,
				Status: metav1.ConditionTrue, Reason: testReason, ObservedGeneration: att.Generation})
		}
		att.Status.NodeName, att.Status.PacketDevice, att.Status.HostLink = nodeName, "tnl1", "host1"
		err := h.c.Status().Update(ctx, &att)
		if err != nil && !apierrors.IsConflict(err) {
			t.Fatal(err)
		}
		return err == nil
	})
	h.eventually("two engines", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.engines) == 2
	})
	h.mu.Lock()
	e1, e2 := h.engines[0], h.engines[1]
	devices := slices.Clone(h.devices)
	h.mu.Unlock()
	if e1.params.TUN == e2.params.TUN || e1.params.TUN.Table() == e2.params.TUN.Table() {
		t.Error("the attachments share a TUN or table")
	}
	if e1.params.Tailnet == e2.params.Tailnet {
		t.Error("the engines register into the same tailnet")
	}
	slices.Sort(devices)
	if !slices.Equal(devices, []string{"tnl0", "tnl1"}) {
		t.Errorf("packet devices opened %v, want tnl0 and tnl1", devices)
	}
}
