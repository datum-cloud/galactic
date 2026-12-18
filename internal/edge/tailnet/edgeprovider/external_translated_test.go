// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
)

// transNodeA and transNodeB are the stable node IDs of peers A and B.
const (
	transNodeA = "nPEERA"
	transNodeB = "nPEERB"
)

// Synthetic values of a Translated link: its ExternalTailnet, its /96, and
// the gVPC addresses tailnet-control issues peers A and B in it.
var (
	transRef = galacticv1alpha1.ExternalTailnetReference{Namespace: "tenant", Name: "tailnet",
		UID: "00000000-0000-0000-0000-000000000003"}
	transPrefix  = netip.MustParsePrefix("2001:db8:120:ff::/96")
	transMappedA = netip.MustParseAddr("2001:db8:120:ff::1")
	transMappedB = netip.MustParseAddr("2001:db8:120:ff::2")
)

// translatedNetmap is a netmap in which this engine is primary for extGVPC,
// with peer A at addrA and peer B, each with its stable node ID.
func translatedNetmap(addrA netip.Addr, withB bool) datapath.Netmap {
	a := netmapPeer([]netip.Addr{addrA})
	a.NodeID = transNodeA
	nm := datapath.Netmap{NodeID: "nINSTANCE", PrimaryRoutes: []netip.Prefix{extGVPC}, Peers: []datapath.Peer{a}}
	if withB {
		b := netmapPeer([]netip.Addr{extPeerB})
		b.NodeID = transNodeB
		nm.Peers = append(nm.Peers, b)
	}
	return nm
}

// translatedInstance is one provider instance serving the Translated link
// over c, with its own TUN and engine: a fresh one stands for a restart or
// a failover to another instance.
type translatedInstance struct {
	p   *Provider
	a   *attachment
	x   *extTUN
	eng *fakeEngine
}

func newTranslatedInstance(t *testing.T, c client.Client, pod string) *translatedInstance {
	t.Helper()
	x := newExtTUN(t)
	eng := &fakeEngine{}
	a := &attachment{name: "ea-" + pod, engine: eng, tun: x.tun, routes: []netip.Prefix{extGVPC},
		claimed: map[netip.Prefix]bool{}, held: map[netip.Prefix]bool{}}
	a.ext.routePrefix, a.ext.translated, a.ext.ref = transPrefix, true, transRef
	p := &Provider{cfg: Config{Client: c, Mode: ModeExternal, Pod: Pod{Namespace: podNS, UID: pod},
		Now: time.Now}, log: slog.New(slog.DiscardHandler)}
	return &translatedInstance{p: p, a: a, x: x, eng: eng}
}

// pass sets the engine's netmap and runs one peer pass.
func (in *translatedInstance) pass(t *testing.T, nm datapath.Netmap) {
	t.Helper()
	in.eng.set(nm, true)
	if err := in.p.reconcilePeers(context.Background(), in.a); err != nil {
		t.Fatalf("reconcilePeers: %v", err)
	}
}

// sendToGVPC returns the packet from src to dst as it reaches the gVPC, or
// nil when it is dropped.
func (in *translatedInstance) sendToGVPC(t *testing.T, src, dst netip.Addr) []byte {
	t.Helper()
	in.x.dev.out = nil
	if _, err := in.x.tun.Write([][]byte{ipv6(src, dst)}, 0); err != nil {
		t.Fatal(err)
	}
	if len(in.x.dev.out) != 1 {
		return nil
	}
	return in.x.dev.out[0]
}

// sendToTailnet returns the packet from src to dst as the engine reads it,
// or nil when it is dropped.
func (in *translatedInstance) sendToTailnet(src, dst netip.Addr) []byte {
	in.x.dev.in = [][]byte{ipv6(src, dst)}
	buf, sizes := [][]byte{make([]byte, 2048)}, []int{0}
	if n, err := in.x.tun.Read(buf, sizes, 0); err != nil || n != 1 {
		return nil
	}
	return buf[0][:sizes[0]]
}

// checkMapped fails unless peer at tailnet reaches the gVPC from mapped,
// and the gVPC's reply to mapped reaches the peer at tailnet.
func (in *translatedInstance) checkMapped(t *testing.T, what string, tailnet, mapped netip.Addr) {
	t.Helper()
	out := in.sendToGVPC(t, tailnet, extWorkload)
	if out == nil {
		t.Fatalf("%s: the peer's packet was dropped", what)
	}
	if src := netip.AddrFrom16([16]byte(out[8:24])); src != mapped {
		t.Errorf("%s: source in the gVPC = %s, want %s", what, src, mapped)
	}
	back := in.sendToTailnet(extWorkload, mapped)
	if back == nil {
		t.Fatalf("%s: the reply to %s was dropped", what, mapped)
	}
	if dst := netip.AddrFrom16([16]byte(back[24:40])); dst != tailnet {
		t.Errorf("%s: reply destination = %s, want %s", what, dst, tailnet)
	}
}

// issue stands in for tailnet-control: it gives the peer of nodeID addr.
func issue(t *testing.T, c client.Client, nodeID string, addr netip.Addr) {
	t.Helper()
	var p galacticv1alpha1.ExternalTailnetPeer
	key := client.ObjectKey{Namespace: podNS, Name: external.PeerName(types.UID(transRef.UID), nodeID)}
	if err := c.Get(context.Background(), key, &p); err != nil {
		t.Fatalf("peer %s: %v", nodeID, err)
	}
	p.Status.Address = addr.String()
	if err := c.Status().Update(context.Background(), &p); err != nil {
		t.Fatal(err)
	}
}

// TestTranslatedPeersKeepTheirAddress: each netmap peer of a Translated
// link gets an ExternalTailnetPeer and forwards once tailnet-control has
// issued it an address. A restart, a failover to another instance, and a
// new tailnet address keep the peer's gVPC address, and a peer that leaves
// the netmap stops at once.
func TestTranslatedPeersKeepTheirAddress(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&galacticv1alpha1.ExternalTailnetPeer{}).Build()

	first := newTranslatedInstance(t, c, "pod-1")
	first.pass(t, translatedNetmap(extPeerA, true))
	var peers galacticv1alpha1.ExternalTailnetPeerList
	if err := c.List(context.Background(), &peers); err != nil {
		t.Fatal(err)
	}
	if len(peers.Items) != 2 {
		t.Fatalf("%d ExternalTailnetPeers written, want 2", len(peers.Items))
	}
	for _, p := range peers.Items {
		if p.Spec.ExternalTailnetRef != transRef || p.Labels[external.LabelUID] != transRef.UID {
			t.Errorf("peer %s names %+v, labels %v", p.Name, p.Spec.ExternalTailnetRef, p.Labels)
		}
	}
	if first.sendToGVPC(t, extPeerA, extWorkload) != nil {
		t.Fatal("a peer with no gVPC address forwarded")
	}

	issue(t, c, transNodeA, transMappedA)
	issue(t, c, transNodeB, transMappedB)
	first.pass(t, translatedNetmap(extPeerA, true))
	first.checkMapped(t, "first instance, peer A", extPeerA, transMappedA)
	first.checkMapped(t, "first instance, peer B", extPeerB, transMappedB)

	// A restart, or a failover to another instance: a provider with no
	// state reads the same addresses.
	for _, pod := range []string{"pod-1-restarted", "pod-2"} {
		next := newTranslatedInstance(t, c, pod)
		next.pass(t, translatedNetmap(extPeerA, true))
		next.checkMapped(t, pod+", peer A", extPeerA, transMappedA)
		next.checkMapped(t, pod+", peer B", extPeerB, transMappedB)
	}

	// The tailnet gives peer A a new address: its gVPC address stays, and
	// its peer records the new one.
	moved := netip.MustParseAddr("fd7a:115c:a1e0::aa")
	first.pass(t, translatedNetmap(moved, true))
	first.checkMapped(t, "new tailnet address", moved, transMappedA)
	if first.sendToGVPC(t, extPeerA, extWorkload) != nil {
		t.Error("peer A's old tailnet address still forwards")
	}
	var a galacticv1alpha1.ExternalTailnetPeer
	key := client.ObjectKey{Namespace: podNS, Name: external.PeerName(types.UID(transRef.UID), transNodeA)}
	if err := c.Get(context.Background(), key, &a); err != nil {
		t.Fatal(err)
	}
	if a.Spec.TailnetAddress != moved.String() || a.Status.Address != transMappedA.String() {
		t.Errorf("peer A = %s -> %s, want %s -> %s", a.Spec.TailnetAddress, a.Status.Address, moved, transMappedA)
	}

	// Peer B leaves the netmap: it stops at once both ways.
	first.pass(t, translatedNetmap(moved, false))
	if first.sendToGVPC(t, extPeerB, extWorkload) != nil || first.sendToTailnet(extWorkload, transMappedB) != nil {
		t.Error("a peer that left the netmap still forwards")
	}
	first.checkMapped(t, "peer A after B left", moved, transMappedA)
}

// TestTranslatedPeersLastSeen: an instance stamps a peer's lastSeen when it
// writes the peer, and refreshes it only once it is
// external.PeerSeenRefresh old, not on every pass. A peer that one
// instance sees stays fresh while another instance's netmap lacks it, and
// no instance deletes a peer it does not see: tailnet-control alone
// expires peers.
func TestTranslatedPeersLastSeen(t *testing.T) {
	scheme := runtime.NewScheme()
	utilruntime.Must(galacticv1alpha1.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&galacticv1alpha1.ExternalTailnetPeer{}).Build()
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := start
	clock := func() time.Time { return now }
	peer := func(nodeID string) galacticv1alpha1.ExternalTailnetPeer {
		t.Helper()
		var p galacticv1alpha1.ExternalTailnetPeer
		key := client.ObjectKey{Namespace: podNS, Name: external.PeerName(types.UID(transRef.UID), nodeID)}
		if err := c.Get(context.Background(), key, &p); err != nil {
			t.Fatalf("peer %s: %v", nodeID, err)
		}
		return p
	}
	seen := func(nodeID string) time.Time {
		t.Helper()
		p := peer(nodeID)
		if p.Spec.LastSeen == nil {
			t.Fatalf("peer %s has no lastSeen", nodeID)
		}
		return p.Spec.LastSeen.Time
	}

	withB, withoutB := newTranslatedInstance(t, c, "pod-1"), newTranslatedInstance(t, c, "pod-2")
	withB.p.cfg.Now, withoutB.p.cfg.Now = clock, clock
	withB.pass(t, translatedNetmap(extPeerA, true))
	for _, id := range []string{transNodeA, transNodeB} {
		if got := seen(id); !got.Equal(start) {
			t.Errorf("peer %s lastSeen = %s, want %s", id, got, start)
		}
	}

	// Within the refresh interval, passes write nothing.
	rv := peer(transNodeB).ResourceVersion
	now = start.Add(external.PeerSeenRefresh - time.Minute)
	withB.pass(t, translatedNetmap(extPeerA, true))
	withoutB.pass(t, translatedNetmap(extPeerA, false))
	if got := peer(transNodeB).ResourceVersion; got != rv {
		t.Errorf("peer B was written within the refresh interval: resourceVersion %s -> %s", rv, got)
	}

	// Past it, the instance that sees B refreshes it, whatever the other
	// instance's netmap lacks.
	now = start.Add(external.PeerSeenRefresh + time.Minute)
	withoutB.pass(t, translatedNetmap(extPeerA, false))
	if got := seen(transNodeB); !got.Equal(start) {
		t.Errorf("an instance that does not see B refreshed it to %s", got)
	}
	withB.pass(t, translatedNetmap(extPeerA, true))
	for _, id := range []string{transNodeA, transNodeB} {
		if got := seen(id); !got.Equal(now) {
			t.Errorf("peer %s lastSeen = %s, want %s", id, got, now)
		}
	}

	// B leaves every netmap: its lastSeen stops moving, and it stays for
	// tailnet-control to expire.
	last := now
	now = now.Add(3 * external.PeerSeenRefresh)
	withB.pass(t, translatedNetmap(extPeerA, false))
	withoutB.pass(t, translatedNetmap(extPeerA, false))
	if got := seen(transNodeB); !got.Equal(last) {
		t.Errorf("absent peer B lastSeen = %s, want %s", got, last)
	}
	if got := seen(transNodeA); !got.Equal(now) {
		t.Errorf("peer A lastSeen = %s, want %s", got, now)
	}
}
