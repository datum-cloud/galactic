// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/listener"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// fakeVPCs returns one ingress gVPC.
type fakeVPCs struct{ vpc *cloudv1alpha1.VPC }

func (f fakeVPCs) IngressVPC(context.Context, string) (*cloudv1alpha1.VPC, string, error) {
	return f.vpc, "", nil
}

func testIngressVPC(ns string) *cloudv1alpha1.VPC {
	return &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: listener.IngressVPCName(testProvider),
			UID: types.UID(uuid.NewString())},
		Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:ffff:0:7::/64"}},
	}
}

func testSlotConfig(ns string, slots int) tailnet.SlotConfig {
	return tailnet.SlotConfig{
		Provider: testProvider, Namespace: ns, Slots: slots, BasePort: 41641, HealthPort: 9191,
		Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::64"), netip.MustParseAddr("192.0.2.64")},
	}
}

// slotFixture is a slot reconciler on its own gateway namespace.
type slotFixture struct {
	*fixture
	gwNS string
	r    *SlotReconciler
}

func newSlotFixture(t *testing.T, slots int) *slotFixture {
	t.Helper()
	f := newFixture(t)
	gw := "gateway-" + uuid.NewString()[:8]
	f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: gw}})
	return &slotFixture{fixture: f, gwNS: gw, r: &SlotReconciler{
		Client: f.admin, Reader: f.admin, Config: testSlotConfig(gw, slots), ProviderNamespace: f.provNS,
		VPCs: fakeVPCs{vpc: testIngressVPC(gw)},
	}}
}

func (s *slotFixture) reconcile() {
	s.t.Helper()
	if _, err := s.r.Reconcile(s.ctx, slotsRequest); err != nil {
		s.t.Fatal(err)
	}
}

func (s *slotFixture) services() []galacticv1alpha1.EdgeService {
	s.t.Helper()
	var l galacticv1alpha1.EdgeServiceList
	if err := s.admin.List(s.ctx, &l, client.InNamespace(s.gwNS)); err != nil {
		s.t.Fatal(err)
	}
	return l.Items
}

func (s *slotFixture) listeners() []galacticv1alpha1.EdgeListener {
	s.t.Helper()
	var l galacticv1alpha1.EdgeListenerList
	if err := s.admin.List(s.ctx, &l, client.InNamespace(s.gwNS)); err != nil {
		s.t.Fatal(err)
	}
	return l.Items
}

// versions maps each slot object's kind and name to its resourceVersion.
func (s *slotFixture) versions() map[string]string {
	out := map[string]string{}
	for _, o := range s.services() {
		out["svc/"+o.Name] = o.ResourceVersion
	}
	for _, o := range s.listeners() {
		out["lis/"+o.Name] = o.ResourceVersion
	}
	return out
}

func TestSlotObjects(t *testing.T) {
	s := newSlotFixture(t, 3)
	s.reconcile()

	svcs, lis := s.services(), s.listeners()
	if len(svcs) != 3 || len(lis) != 3 {
		t.Fatalf("got %d services and %d listeners, want 3 of each", len(svcs), len(lis))
	}
	pools := make([]netip.Prefix, 0, len(svcs))
	for _, svc := range svcs {
		slot, ok := tailnet.SlotOf(&svc)
		if !ok || svc.Name != tailnet.SlotName(slot) {
			t.Errorf("service %s has no slot label", svc.Name)
		}
		if svc.Spec.VPCRef.Name != listener.IngressVPCName(testProvider) ||
			!slices.Equal(svc.Spec.Capabilities, tailnet.SlotCapabilities) {
			t.Errorf("service %s grants %v on %s", svc.Name, svc.Spec.Capabilities, svc.Spec.VPCRef.Name)
		}
		pool := netip.MustParsePrefix(svc.Spec.ClientPool)
		for _, other := range pools {
			if other.Overlaps(pool) {
				t.Errorf("pools %s and %s overlap", other, pool)
			}
		}
		pools = append(pools, pool)
	}
	ports := map[int32]bool{}
	for _, l := range lis {
		slot, _ := tailnet.SlotOf(&l)
		if len(l.Spec.Ports) != 1 || l.Spec.Ports[0].Protocol != galacticv1alpha1.EdgeListenerProtocolUDP {
			t.Fatalf("listener %s ports %+v", l.Name, l.Spec.Ports)
		}
		p := l.Spec.Ports[0]
		if want := int32(41641 + slot); p.Port != want || p.BackendPort != want {
			t.Errorf("listener %s serves %d on %d, want %d", l.Name, p.Port, p.BackendPort, want)
		}
		ports[p.Port] = true
		if got := slices.Sorted(slices.Values(l.Spec.Addresses)); !slices.Equal(got,
			[]string{"192.0.2.64", "2001:db8::64"}) {
			t.Errorf("listener %s addresses %v", l.Name, got)
		}
		if l.Spec.HealthPort == nil || *l.Spec.HealthPort != 9191 {
			t.Errorf("listener %s healthPort %v", l.Name, l.Spec.HealthPort)
		}
		if l.Spec.ServiceRef.Name != tailnet.SlotName(slot) || l.Spec.ServiceRef.Namespace != s.gwNS {
			t.Errorf("listener %s names service %+v", l.Name, l.Spec.ServiceRef)
		}
	}
	if len(ports) != 3 {
		t.Errorf("ports not distinct: %v", ports)
	}

	before := s.versions()
	s.reconcile()
	if after := s.versions(); !mapsEqual(before, after) {
		t.Errorf("a second pass changed objects: before %v after %v", before, after)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestSlotRetiredAfterRelease checks that scaling from three slots to two
// keeps slot 2's objects while its instance holds a shard, and removes them
// once the shard is released.
func TestSlotRetiredAfterRelease(t *testing.T) {
	s := newSlotFixture(t, 3)
	s.reconcile()

	slot2 := s.newPodNamed(providerSA, "tailnet-provider-2")
	route := provider.NewRoute(s.provNS, testProvider, uuid.NewString(), netip.MustParsePrefix("2001:db8:120:fe::/96"))
	route.Spec.Claim = &galacticv1alpha1.EdgeRouteClaim{
		Attachment: provider.AttachmentName(uuid.NewString(), slot2.uid), HolderPodUID: slot2.uid,
		HolderInstance: slot2.instance, InstanceEpoch: 1, Epoch: 1,
	}
	s.create(route)

	s.r.Config.Slots = 2
	s.reconcile()
	if n, m := len(s.services()), len(s.listeners()); n != 3 || m != 3 {
		t.Fatalf("slot 2 removed while its shard is held: %d services, %d listeners", n, m)
	}

	route.Spec.Claim.Released = true
	if err := s.admin.Update(s.ctx, route); err != nil {
		t.Fatal(err)
	}
	s.reconcile()
	if n := len(s.listeners()); n != 2 {
		t.Fatalf("slot 2's listener kept after its shard was released: %d listeners", n)
	}
	// The service goes on the pass after its listener is gone.
	s.eventually("slot 2's service removed", func() bool {
		s.reconcile()
		for _, svc := range s.services() {
			if svc.Name == tailnet.SlotName(2) && svc.DeletionTimestamp.IsZero() {
				return false
			}
		}
		return true
	})
	for _, l := range s.listeners() {
		if slot, _ := tailnet.SlotOf(&l); slot >= 2 {
			t.Errorf("listener %s kept", l.Name)
		}
	}
}

// TestSlotLeavesForeignObjects checks that an object at a slot's name that
// tailnet-control did not write is never changed or deleted.
func TestSlotLeavesForeignObjects(t *testing.T) {
	s := newSlotFixture(t, 1)
	foreign := tailnet.DesiredSlotListener(s.r.Config, 0)
	foreign.Labels = nil
	foreign.Spec.Addresses = []string{"2001:db8::99"}
	s.create(foreign)
	s.reconcile()
	var got galacticv1alpha1.EdgeListener
	if err := s.admin.Get(s.ctx, client.ObjectKeyFromObject(foreign), &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Spec.Addresses, []string{"2001:db8::99"}) {
		t.Errorf("foreign listener rewritten: %v", got.Spec.Addresses)
	}
}

// TestNetmapSlotEndpoint checks that a device's holder is reached at its
// slot's address and port, which change when the holder changes.
func TestNetmapSlotEndpoint(t *testing.T) {
	f := newFixture(t, withSlots(testSlotConfig("gateway-unused", 3)))
	tn := f.newTailnet("tn")
	pod0 := f.newPodNamed(providerSA, "tailnet-provider-0")
	pod2 := f.newPodNamed(providerSA, "tailnet-provider-2")
	h0 := f.holder(tn, pod0, 0)
	h2 := f.holder(tn, pod2)
	k := f.newAuthKey(tn, true, f.clock.Now().Add(time.Hour))
	d := f.device("dev", k)

	want := func(slot int) []string {
		port := strconv.Itoa(41641 + slot)
		return []string{"192.0.2.64:" + port, "[2001:db8::64]:" + port}
	}
	endpoints := func(nm *netmap.NetworkMap) []string {
		var out []string
		for _, ep := range nm.Peers[0].Endpoints().All() {
			out = append(out, ep.String())
		}
		slices.Sort(out)
		return out
	}
	d.waitMap("slot 0's endpoint", func(nm *netmap.NetworkMap) bool {
		return onlyPeer(nm, h0.nk) && slices.Equal(endpoints(nm), want(0))
	})

	f.setHolder(tn, shard(t, tn, 0), pod2)
	d.waitMap("slot 2's endpoint", func(nm *netmap.NetworkMap) bool {
		return onlyPeer(nm, h2.nk) && slices.Equal(endpoints(nm), want(2))
	})

	// A holder whose pod name carries no ordinal has no slot. Its device
	// gets no endpoint rather than the ones the holder reports.
	noSlot := f.newPodNamed(providerSA, "tailnet-provider")
	hn := f.holder(tn, noSlot)
	f.srv.live.record(&tailcfg.MapRequest{NodeKey: hn.nk,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8:ffff::9]:41641")}})
	f.setHolder(tn, shard(t, tn, 0), noSlot)
	d.waitMap("no endpoint for a holder without a slot", func(nm *netmap.NetworkMap) bool {
		return onlyPeer(nm, hn.nk) && len(endpoints(nm)) == 0
	})
}
