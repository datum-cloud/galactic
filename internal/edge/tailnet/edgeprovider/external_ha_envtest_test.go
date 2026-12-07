// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
)

// secondPrefix is a second gVPC prefix an ExternalTailnet advertises.
var secondPrefix = netip.MustParsePrefix("2001:db8:7:1::/64")

// The HA tests' gVPC and the boot ID of every instance.
const (
	haVPCName = "prod"
	haVPCUID  = "vpc-uid"
	haBootID  = "boot"
)

// haEngine is a fake engine that runs a hook when it logs out.
type haEngine struct {
	*fakeEngine
	onLogout func()
}

func (e *haEngine) Logout(context.Context) error {
	if e.onLogout != nil {
		e.onLogout()
	}
	return nil
}

// flakyClient fails every read of an ExternalTailnet while fail is set,
// and every list of EdgeServices while failList is set, as a blip of the
// API server does.
type flakyClient struct {
	client.Client
	fail, failList *atomic.Bool
}

func (c flakyClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*galacticv1alpha1.EdgeServiceList); ok && c.failList.Load() {
		return apierrors.NewServiceUnavailable("test blip")
	}
	return c.Client.List(ctx, list, opts...)
}

func (c flakyClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object,
	opts ...client.GetOption) error {
	if _, ok := obj.(*galacticv1alpha1.ExternalTailnet); ok && c.fail.Load() {
		return apierrors.NewServiceUnavailable("test blip")
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// haInstance is one provider instance in external mode that the test runs
// pass by pass, with a netmap the test sets.
type haInstance struct {
	p   *Provider
	pod string

	mu       sync.Mutex
	nm       datapath.Netmap
	engine   *fakeEngine
	onLogout func()
}

// setPrimary sets the instance's netmap: a live node, primary for routes.
func (in *haInstance) setPrimary(routes ...netip.Prefix) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.nm = datapath.Netmap{NodeID: "node-" + in.pod, PrimaryRoutes: routes,
		ApprovedRoutes: []netip.Prefix{externalPrefix, secondPrefix}}
	if in.engine != nil {
		in.engine.set(in.nm, true)
	}
}

// dropStream takes the instance's map stream down, keeping its last netmap.
func (in *haInstance) dropStream() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.engine != nil {
		in.engine.set(in.nm, false)
	}
}

// haHarness runs instances of one ExternalTailnet's EdgeService on one API
// server and one fake clock, and stands in for Edge core's route acceptance.
type haHarness struct {
	t     *testing.T
	c     client.Client
	clk   *clock
	et    *galacticv1alpha1.ExternalTailnet
	svc   *galacticv1alpha1.EdgeService
	insts []*haInstance
	// failReads makes the instances' reads of the ExternalTailnet fail,
	// and failLists their lists of EdgeServices.
	failReads, failLists atomic.Bool
}

// startHA creates an ExternalTailnet advertising prefixes, its EdgeService
// and key copy, and n instances, each holding its lease with its attachment
// programmed and its engine running on a netmap with no primary routes.
func startHA(t *testing.T, n int, prefixes ...netip.Prefix) *haHarness {
	t.Helper()
	c := startAPI(t)
	ctx := context.Background()
	et := &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: externalName},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:           galacticv1alpha1.EdgeVPCReference{Name: haVPCName, UID: haVPCUID},
			AuthKeySecretRef: galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: "tskey", Key: "key"},
			Tags:             []string{externalTag},
		},
	}
	for _, p := range prefixes {
		et.Spec.AdvertisedPrefixes = append(et.Spec.AdvertisedPrefixes, p.String())
	}
	if err := c.Create(ctx, et); err != nil {
		t.Fatal(err)
	}
	svc := external.DesiredEdgeService(et, providerName, externalPool, external.TailnetPrefix)
	if err := c.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, external.DesiredKeyCopy(et, podNS, []byte(validKey))); err != nil {
		t.Fatal(err)
	}
	h := &haHarness{t: t, c: c, clk: &clock{}, et: et, svc: svc}
	for i := range n {
		h.insts = append(h.insts, h.newInstance(i, n))
	}

	// The first Acquire creates each lease unheld; the takeover wait then
	// passes on the shared clock and the next takes it.
	for _, in := range h.insts {
		h.stepLease(in)
	}
	h.clk.advance(params.TakeoverWait() + time.Second)
	for _, in := range h.insts {
		h.stepLease(in)
		if in.p.currentLease() == nil {
			t.Fatalf("instance %s holds no lease", in.pod)
		}
	}
	for _, in := range h.insts {
		h.pass(in) // requests the attachment
	}
	for _, in := range h.insts {
		h.program(in)
		h.pass(in) // starts the engine
		if in.engine == nil {
			t.Fatalf("instance %s started no engine", in.pod)
		}
	}
	return h
}

func (h *haHarness) newInstance(slot, slots int) *haInstance {
	h.t.Helper()
	pod := fmt.Sprintf("pod-%c", 'a'+slot)
	in := &haInstance{pod: pod}
	in.nm = datapath.Netmap{NodeID: "node-" + pod}
	p, err := New(Config{
		Client: flakyClient{Client: h.c, fail: &h.failReads, failList: &h.failLists}, Provider: providerName,
		Mode: ModeExternal,
		Slot: slot, Slots: slots,
		Claims: &claim.Instance{ID: pod, Clock: h.clk.read, Params: params,
			Store: provider.InstanceStore{Client: h.c, Namespace: podNS}},
		Pod: Pod{Namespace: podNS, Name: "tailnet-provider-" + pod, UID: pod, Node: nodeName, BootID: haBootID},
		OpenDevice: func(string) (datapath.PacketDevice, error) {
			return &packetDevice{closed: make(chan struct{})}, nil
		},
		StartEngine: func(_ context.Context, ep EngineParams) (Engine, error) {
			in.mu.Lock()
			defer in.mu.Unlock()
			e := &fakeEngine{params: ep, routes: ep.Routes}
			e.set(in.nm, true)
			in.engine = e
			return &haEngine{fakeEngine: e, onLogout: func() {
				in.mu.Lock()
				hook := in.onLogout
				in.mu.Unlock()
				if hook != nil {
					hook()
				}
			}}, nil
		},
		Log: testLog(),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	p.inst, err = provider.CreateInstance(context.Background(), h.c, provider.NewInstance(podNS, providerName,
		"tailnet-provider-"+pod, pod, nodeName, haBootID))
	if err != nil {
		h.t.Fatal(err)
	}
	in.p = p
	return in
}

// stepLease acquires or renews in's lease once.
func (h *haHarness) stepLease(in *haInstance) {
	h.t.Helper()
	if err := in.p.stepLease(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// pass runs one reconcile pass of in, then checks that no two instances
// forward at once.
func (h *haHarness) pass(in *haInstance) {
	h.t.Helper()
	in.p.reconcile(context.Background())
	h.checkOneForwards()
}

// checkOneForwards fails when more than one instance forwards now.
func (h *haHarness) checkOneForwards() {
	h.t.Helper()
	var on []string
	for _, in := range h.insts {
		if h.forwarding(in) {
			on = append(on, in.pod)
		}
	}
	if len(on) > 1 {
		h.t.Fatalf("instances %v forward at once at %v", on, h.clk.read())
	}
}

func (h *haHarness) forwarding(in *haInstance) bool {
	in.p.mu.Lock()
	defer in.p.mu.Unlock()
	a := in.p.attachments[h.svc.UID]
	return a != nil && a.tun != nil && a.tun.Table().Forwarding()
}

func (h *haHarness) attachment(in *haInstance) string {
	return provider.AttachmentName(string(h.svc.UID), in.pod)
}

// program writes the status core and galactic-edge write once they admit
// and program in's attachment.
func (h *haHarness) program(in *haInstance) {
	h.t.Helper()
	ctx := context.Background()
	var att galacticv1alpha1.EdgeAttachment
	if err := h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: h.attachment(in)}, &att); err != nil {
		h.t.Fatal(err)
	}
	for _, typ := range []string{galacticv1alpha1.EdgeAttachmentAdmitted, galacticv1alpha1.EdgeAttachmentProgrammed} {
		meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: typ,
			Status: metav1.ConditionTrue, Reason: testReason, ObservedGeneration: att.Generation})
	}
	att.Status.NodeName, att.Status.PacketDevice = nodeName, "tnl-"+in.pod
	att.Status.Address, att.Status.HostLink = "2001:db8:7:ffff::1", "host-"+in.pod
	if err := h.c.Status().Update(ctx, &att); err != nil {
		h.t.Fatal(err)
	}
}

// route reads the EdgeRoute for the tailnet prefix, or nil when there is none.
func (h *haHarness) route() *galacticv1alpha1.EdgeRoute {
	h.t.Helper()
	var r galacticv1alpha1.EdgeRoute
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: podNS,
		Name: provider.RouteName(h.et.Spec.VPCRef.UID, external.TailnetPrefix)}, &r)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return &r
}

// accept writes the status galactic-controller writes when it accepts the
// route's current claim. The test calls it only once the previous holder
// has released or been fenced, as core does.
func (h *haHarness) accept() {
	h.t.Helper()
	r := h.route()
	if r == nil || r.Spec.Claim == nil || r.Spec.Claim.Released {
		h.t.Fatalf("no claim to accept: %+v", r)
	}
	cl := r.Spec.Claim
	r.Status.Accepted = &galacticv1alpha1.EdgeRouteHolder{Epoch: cl.Epoch, Attachment: cl.Attachment,
		AttachmentUID: "att-uid", Instance: cl.HolderInstance, InstanceEpoch: cl.InstanceEpoch, Node: nodeName}
	meta.SetStatusCondition(&r.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeRouteAccepted,
		Status: metav1.ConditionTrue, Reason: testReason, ObservedGeneration: r.Generation})
	if err := h.c.Status().Update(context.Background(), r); err != nil {
		h.t.Fatal(err)
	}
}

// status is the ExternalTailnet status tailnet-control derives from the
// instances' reports and the route.
func (h *haHarness) status() galacticv1alpha1.ExternalTailnetStatus {
	h.t.Helper()
	var reports galacticv1alpha1.ExternalTailnetReportList
	if err := h.c.List(context.Background(), &reports, client.InNamespace(podNS)); err != nil {
		h.t.Fatal(err)
	}
	return external.Status(h.et, external.Observed{ServiceUID: h.svc.UID, Reports: reports.Items, Route: h.route()})
}

// holdAccepted makes in primary, has it claim the route, accepts the claim
// and runs the pass that opens in's gate. It returns the accepted epoch.
func (h *haHarness) holdAccepted(in *haInstance) int64 {
	h.t.Helper()
	in.setPrimary(externalPrefix)
	h.pass(in)
	r := h.route()
	if r == nil || r.Spec.Claim == nil || r.Spec.Claim.Attachment != h.attachment(in) {
		h.t.Fatalf("instance %s did not claim the route: %+v", in.pod, r)
	}
	if h.forwarding(in) {
		h.t.Fatal("forwarding before core accepted the claim")
	}
	h.accept()
	h.pass(in)
	if !h.forwarding(in) {
		h.t.Fatalf("instance %s does not forward with its claim accepted", in.pod)
	}
	return r.Spec.Claim.Epoch
}

// TestExternalPrimaryClaims: the instance the tailnet makes primary claims
// the tailnet prefix route and forwards once core accepts it, which the
// ExternalTailnet status reports; a standby that is not primary never
// writes a claim. Until an instance is primary, the status says NoPrimary.
func TestExternalPrimaryClaims(t *testing.T) {
	h := startHA(t, 2, externalPrefix)
	a, b := h.insts[0], h.insts[1]
	for range 3 {
		h.pass(a)
		h.pass(b)
	}
	if r := h.route(); r != nil {
		t.Fatalf("a route was claimed with no primary: %+v", r.Spec.Claim)
	}
	if c := meta.FindStatusCondition(h.status().Conditions, galacticv1alpha1.ExternalTailnetRouteAccepted); c == nil ||
		c.Reason != galacticv1alpha1.ExternalTailnetReasonNoPrimary {
		t.Errorf("RouteAccepted with no primary: %+v", c)
	}

	h.holdAccepted(a)
	for range 3 {
		h.pass(b)
		h.pass(a)
		if r := h.route(); r.Spec.Claim.Attachment != h.attachment(a) {
			t.Fatalf("the standby wrote a claim: %+v", r.Spec.Claim)
		}
	}
	if h.forwarding(b) {
		t.Error("the standby forwards")
	}

	st := h.status()
	if c := meta.FindStatusCondition(st.Conditions, galacticv1alpha1.ExternalTailnetRouteAccepted); c == nil ||
		c.Status != metav1.ConditionTrue {
		t.Errorf("RouteAccepted: %+v", c)
	}
	for _, s := range st.Instances {
		if s.RouteHolder != (s.Name == a.p.inst.Name) || s.Primary != (s.Name == a.p.inst.Name) {
			t.Errorf("instance %+v", s)
		}
	}
}

// TestExternalPrimaryMoves: when the netmap moves the primary from A to B,
// A stops forwarding and releases before or as B claims at a higher epoch,
// and no step has both forwarding, whichever instance sees the move first.
func TestExternalPrimaryMoves(t *testing.T) {
	for _, aFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("A first %v", aFirst), func(t *testing.T) {
			h := startHA(t, 2, externalPrefix)
			a, b := h.insts[0], h.insts[1]
			epoch := h.holdAccepted(a)

			a.setPrimary()
			b.setPrimary(externalPrefix)
			if aFirst {
				h.pass(a)
				if h.forwarding(a) {
					t.Fatal("A forwards after it stopped being primary")
				}
				if r := h.route(); !r.Spec.Claim.Released || r.Spec.Claim.Attachment != h.attachment(a) {
					t.Fatalf("A did not release: %+v", r.Spec.Claim)
				}
				h.pass(b)
			} else {
				h.pass(b)
				h.pass(a)
				if h.forwarding(a) {
					t.Fatal("A forwards after it stopped being primary")
				}
			}
			r := h.route()
			if cl := r.Spec.Claim; cl.Attachment != h.attachment(b) || cl.Epoch <= epoch || cl.Released {
				t.Fatalf("B's claim %+v, want one above epoch %d", cl, epoch)
			}
			h.accept()
			for range 3 {
				h.pass(a)
				h.pass(b)
			}
			if !h.forwarding(b) || h.forwarding(a) {
				t.Errorf("forwarding: A %v, B %v; want B only", h.forwarding(a), h.forwarding(b))
			}
		})
	}
}

// TestExternalLeaseLapse: after A's lease lapses while A's netmap still
// shows it primary, A's gate closes at the lease deadline and B's claim can
// be accepted.
func TestExternalLeaseLapse(t *testing.T) {
	h := startHA(t, 2, externalPrefix)
	a, b := h.insts[0], h.insts[1]
	epoch := h.holdAccepted(a)

	// The tailnet moves the primary to B; A, cut off, neither sees it nor
	// renews its lease, and still forwards until its deadline.
	b.setPrimary(externalPrefix)
	h.pass(b)
	if cl := h.route().Spec.Claim; cl.Attachment != h.attachment(b) || cl.Epoch <= epoch {
		t.Fatalf("B's claim %+v, want one above epoch %d", cl, epoch)
	}
	if h.forwarding(b) {
		t.Fatal("B forwards before core accepted its claim")
	}
	for range 4 {
		h.clk.advance(params.Duration / 3)
		h.stepLease(b)
		h.pass(b)
	}
	if h.forwarding(a) {
		t.Fatal("A forwards past its lease deadline")
	}

	// Core fences A's lapsed lease and accepts B's claim.
	l, err := a.p.cfg.Claims.Store.Get(context.Background(), a.p.inst.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Fence(context.Background(), h.c, podNS, l); err != nil {
		t.Fatal(err)
	}
	h.accept()
	h.pass(b)
	if !h.forwarding(b) {
		t.Error("B does not forward with its claim accepted")
	}
}

// TestExternalPartialPrimary: an instance primary for only some advertised
// prefixes writes no claim; once primary for all, it claims.
func TestExternalPartialPrimary(t *testing.T) {
	h := startHA(t, 1, externalPrefix, secondPrefix)
	in := h.insts[0]
	in.setPrimary(externalPrefix)
	for range 3 {
		h.pass(in)
	}
	if r := h.route(); r != nil {
		t.Fatalf("a claim with primary state for one of two prefixes: %+v", r.Spec.Claim)
	}
	in.setPrimary(externalPrefix, secondPrefix)
	h.pass(in)
	if r := h.route(); r == nil || r.Spec.Claim == nil || r.Spec.Claim.Attachment != h.attachment(in) {
		t.Fatalf("no claim once primary for every prefix: %+v", r)
	}
}

// TestExternalShutdownReleasesBeforeLogout: on shutdown the route holder
// stops forwarding and releases its claim before its node logs out.
func TestExternalShutdownReleasesBeforeLogout(t *testing.T) {
	h := startHA(t, 1, externalPrefix)
	in := h.insts[0]
	h.holdAccepted(in)

	var releasedAtLogout []bool
	in.mu.Lock()
	in.onLogout = func() {
		r := h.route()
		releasedAtLogout = append(releasedAtLogout, r != nil && r.Spec.Claim != nil && r.Spec.Claim.Released)
	}
	in.mu.Unlock()
	if err := in.p.shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(releasedAtLogout, []bool{true}) {
		t.Errorf("claim released at logout: %v, want one logout after the release", releasedAtLogout)
	}
}

// TestExternalStreamDownReleases: while the map stream is down the last
// netmap may be stale, so the instance stops forwarding and releases its
// claim, and claims again at the next epoch once the stream is back.
func TestExternalStreamDownReleases(t *testing.T) {
	h := startHA(t, 1, externalPrefix)
	in := h.insts[0]
	epoch := h.holdAccepted(in)

	in.dropStream()
	h.pass(in)
	if h.forwarding(in) {
		t.Error("forwarding with the map stream down")
	}
	if cl := h.route().Spec.Claim; !cl.Released {
		t.Errorf("claim not released: %+v", cl)
	}

	in.setPrimary(externalPrefix)
	h.pass(in)
	if cl := h.route().Spec.Claim; cl.Released || cl.Epoch <= epoch {
		t.Errorf("claim after the stream came back: %+v, want one above epoch %d", cl, epoch)
	}
}

// TestExternalFailedListThenRenewal: while the EdgeServices cannot be
// listed, a lease renewal never extends forwarding for an instance that
// lost primary; it stops forwarding at once and releases its claim, and
// stays off past its old deadline although its lease is renewed. An
// instance still primary keeps forwarding through the blip.
func TestExternalFailedListThenRenewal(t *testing.T) {
	for _, stillPrimary := range []bool{false, true} {
		t.Run(fmt.Sprintf("still primary %v", stillPrimary), func(t *testing.T) {
			h := startHA(t, 1, externalPrefix)
			in := h.insts[0]
			h.holdAccepted(in)

			h.failLists.Store(true)
			if !stillPrimary {
				in.setPrimary()
			}
			h.pass(in)
			h.clk.advance(params.Duration / 2)
			h.stepLease(in)
			if l := in.p.currentLease(); l == nil || !l.Valid(h.clk.read()) {
				t.Fatal("the lease renewal failed; the test needs it to succeed")
			}
			// Past the deadline the lease had before the renewal, inside the
			// renewed one.
			h.clk.advance(params.Duration/2 + time.Second)
			if got := h.forwarding(in); got != stillPrimary {
				t.Fatalf("forwarding %v after a failed list and a renewal, want %v", got, stillPrimary)
			}
			if cl := h.route().Spec.Claim; cl.Released == stillPrimary {
				t.Errorf("claim released %v, want %v", cl.Released, !stillPrimary)
			}
		})
	}
}

// TestExternalPrimaryLossOnFailedPass: a pass that ends early on a failed
// read, with the engine still running, still stops forwarding and releases
// the claim once the instance is no longer primary.
func TestExternalPrimaryLossOnFailedPass(t *testing.T) {
	h := startHA(t, 1, externalPrefix)
	in := h.insts[0]
	h.holdAccepted(in)

	h.failReads.Store(true)
	in.setPrimary()
	h.pass(in)
	if in.engine == nil || in.engine.closed {
		t.Fatal("a failed read stopped the engine")
	}
	if h.forwarding(in) {
		t.Error("forwarding after the instance stopped being primary")
	}
	if cl := h.route().Spec.Claim; !cl.Released {
		t.Errorf("claim not released: %+v", cl)
	}
}
