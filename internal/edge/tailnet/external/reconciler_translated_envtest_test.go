// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"net/netip"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// translatedAdvertised is the gVPC prefix a Translated test link advertises.
const translatedAdvertised = "2001:db8:120:1::/64"

// newTranslated creates a Translated ExternalTailnet named name on vpc.
func (f *fixture) newTranslated(name string, vpc *cloudv1alpha1.VPC) *galacticv1alpha1.ExternalTailnet {
	f.t.Helper()
	et := &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: name},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: vpc.Name, UID: string(vpc.UID)},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: keySecret, Key: keyName},
			Tags:               []string{"tag:datum-test"},
			AdvertisedPrefixes: []string{translatedAdvertised},
			AddressMode:        galacticv1alpha1.ExternalTailnetTranslated,
		},
	}
	f.create(et)
	return et
}

// newPeer writes the ExternalTailnetPeer of nodeID in et, as a provider
// instance does, and returns its name.
func (f *fixture) newPeer(et *galacticv1alpha1.ExternalTailnet, nodeID string) string {
	f.t.Helper()
	et = f.tailnet(et)
	p := &galacticv1alpha1.ExternalTailnetPeer{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.provNS, Name: PeerName(et.UID, nodeID),
			Labels: map[string]string{LabelUID: string(et.UID)}},
		Spec: galacticv1alpha1.ExternalTailnetPeerSpec{
			ExternalTailnetRef: galacticv1alpha1.ExternalTailnetReference{Namespace: et.Namespace, Name: et.Name,
				UID: string(et.UID)},
			NodeID:         nodeID,
			TailnetAddress: "fd7a:115c:a1e0::a",
		},
	}
	f.create(p)
	return p.Name
}

// peerAddress returns the gVPC address the peer named name was issued.
func (f *fixture) peerAddress(name string) string {
	f.t.Helper()
	var p galacticv1alpha1.ExternalTailnetPeer
	if !f.get(types.NamespacedName{Namespace: f.provNS, Name: name}, &p) {
		f.t.Fatalf("peer %s is gone", name)
	}
	return p.Status.Address
}

// TestTranslatedPrefixAndPeers: a Translated link gets a /96 of its gVPC,
// fixed once set, which its EdgeService grants, with the client pool
// outside it. Each peer gets the next address of the /96, an address is
// never issued twice, and the status lists the mapping.
func TestTranslatedPrefixAndPeers(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	et := f.newTranslated("translated", f.vpc)
	f.reconcile(et)

	got := f.tailnet(et)
	prefix, ok := RoutePrefix(got)
	if !ok {
		t.Fatalf("translatedPrefix = %q, want a /96", got.Status.TranslatedPrefix)
	}
	if network := netip.MustParsePrefix("2001:db8:120::/48"); !network.Contains(prefix.Addr()) {
		t.Errorf("translated prefix %s is outside the gVPC network %s", prefix, network)
	}
	svc, ok := f.service(et)
	if !ok {
		t.Fatal("no EdgeService issued")
	}
	if len(svc.Spec.Prefixes) != 1 || svc.Spec.Prefixes[0] != prefix.String() {
		t.Errorf("EdgeService grants %v, want [%s]", svc.Spec.Prefixes, prefix)
	}
	if pool := netip.MustParsePrefix(svc.Spec.ClientPool); pool.Overlaps(prefix) {
		t.Errorf("client pool %s overlaps the translated prefix %s", pool, prefix)
	}

	a, b := f.newPeer(et, "nPEERA"), f.newPeer(et, "nPEERB")
	// A peer named for another node, or of another tailnet, gets nothing.
	stray := &galacticv1alpha1.ExternalTailnetPeer{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.provNS, Name: "etp-stray",
			Labels: map[string]string{LabelUID: string(got.UID)}},
		Spec: galacticv1alpha1.ExternalTailnetPeerSpec{
			ExternalTailnetRef: galacticv1alpha1.ExternalTailnetReference{Namespace: got.Namespace, Name: got.Name,
				UID: string(got.UID)},
			NodeID: "nSTRAY",
		},
	}
	f.create(stray)
	f.reconcile(et)
	for name, want := range map[string]netip.Addr{a: PeerAddress(prefix, 1), b: PeerAddress(prefix, 2)} {
		if got := f.peerAddress(name); got != want.String() {
			t.Errorf("peer %s address = %q, want %s", name, got, want)
		}
	}
	if got := f.peerAddress(stray.Name); got != "" {
		t.Errorf("a peer named for another node was issued %s", got)
	}

	// Peer B is gone for good; a new peer gets the next address, never B's.
	if err := f.c.Delete(f.ctx, &galacticv1alpha1.ExternalTailnetPeer{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.provNS, Name: b}}); err != nil {
		t.Fatal(err)
	}
	c := f.newPeer(et, "nPEERC")
	f.reconcile(et)
	f.reconcile(et)
	if got, want := f.peerAddress(c), PeerAddress(prefix, 3).String(); got != want {
		t.Errorf("new peer address = %q, want %s, not the departed peer's", got, want)
	}
	if got := f.peerAddress(a); got != PeerAddress(prefix, 1).String() {
		t.Errorf("peer A moved to %s", got)
	}
	st := f.tailnet(et).Status
	if st.TranslatedPrefix != prefix.String() || st.NextPeerIndex != 3 || st.PeerCount != 2 || len(st.Peers) != 2 {
		t.Errorf("status = prefix %s, next %d, count %d, %d listed; want %s, 3, 2, 2",
			st.TranslatedPrefix, st.NextPeerIndex, st.PeerCount, len(st.Peers), prefix)
	}
	if len(st.Peers) == 2 && (st.Peers[0].NodeID != "nPEERA" || st.Peers[0].Address != PeerAddress(prefix, 1).String() ||
		st.Peers[0].TailnetAddress != "fd7a:115c:a1e0::a") {
		t.Errorf("first listed mapping = %+v", st.Peers[0])
	}

	// Deletion removes the peers with the service and the key copy.
	if err := f.c.Delete(f.ctx, f.tailnet(et)); err != nil {
		t.Fatal(err)
	}
	f.reconcile(et)
	var left galacticv1alpha1.ExternalTailnetPeerList
	if err := f.c.List(f.ctx, &left, client.InNamespace(f.provNS),
		client.MatchingLabels{LabelUID: string(got.UID)}); err != nil {
		t.Fatal(err)
	}
	if len(left.Items) != 0 {
		t.Errorf("%d peers left after deletion, want 0", len(left.Items))
	}
}

// TestTranslatedAlongsideRouted: a Routed link and two Translated links
// share one gVPC. Each is served, and no two grants or pools overlap.
func TestTranslatedAlongsideRouted(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	links := []*galacticv1alpha1.ExternalTailnet{
		f.newTailnet("routed"), f.newTranslated("translated-a", f.vpc), f.newTranslated("translated-b", f.vpc),
	}
	var used []netip.Prefix
	for _, et := range links {
		f.reconcile(et)
		svc, ok := f.service(et)
		if !ok {
			t.Fatalf("%s: no EdgeService issued; Ready = %+v", et.Name,
				f.condition(et, galacticv1alpha1.ExternalTailnetReady))
		}
		for _, s := range append([]string{svc.Spec.ClientPool}, svc.Spec.Prefixes...) {
			p := netip.MustParsePrefix(s)
			for _, u := range used {
				if p.Overlaps(u) {
					t.Errorf("%s: %s overlaps %s, held by another link", et.Name, p, u)
				}
			}
			used = append(used, p)
		}
	}
	if svc, _ := f.service(links[0]); len(svc.Spec.Prefixes) != 1 || svc.Spec.Prefixes[0] != TailnetPrefix.String() {
		t.Errorf("the Routed link grants %v, want [%s]", svc.Spec.Prefixes, TailnetPrefix)
	}
}

// TestTranslatedRefusesTailnetSubnet: a Translated link on a gVPC with a
// network inside the tailnet prefix is refused with AddressOverlap and
// gets no EdgeService.
func TestTranslatedRefusesTailnetSubnet(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	vpc := &cloudv1alpha1.VPC{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: "overlapping"},
		Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{
			"2001:db8:120::/48", "fd7a:115c:a1e0:5::/64",
		}},
	}
	f.create(vpc)
	et := f.newTranslated("translated", vpc)
	f.reconcile(et)
	if c := f.condition(et, galacticv1alpha1.ExternalTailnetReady); c.Reason !=
		galacticv1alpha1.ExternalTailnetReasonAddressOverlap {
		t.Errorf("Ready = %s/%s (%s), want %s", c.Status, c.Reason, c.Message,
			galacticv1alpha1.ExternalTailnetReasonAddressOverlap)
	}
	if _, ok := f.service(et); ok {
		t.Error("an EdgeService was issued for a gVPC with a subnet inside the tailnet prefix")
	}
}

// TestTranslatedRecoversFromWorkloadSubnet: a Translated link refused for a
// workload subnet inside the tailnet prefix is served once the subnet's
// VPCAttachment goes. The manager runs the reconciler; no test code calls
// Reconcile, so the attachment's deletion itself must reach the link.
func TestTranslatedRecoversFromWorkloadSubnet(t *testing.T) {
	f := newFixture(t)
	f.startManager()
	f.newKey()
	va := &cloudv1alpha1.VPCAttachment{
		ObjectMeta: metav1.ObjectMeta{Namespace: f.ns, Name: "workload"},
		Spec: cloudv1alpha1.VPCAttachmentSpec{
			VPC:       cloudv1alpha1.VPCRef{Name: f.vpc.Name},
			Interface: cloudv1alpha1.VPCAttachmentInterface{Name: "eth0"},
		},
	}
	f.create(va)
	va.Status.PodSubnet = "fd7a:115c:a1e0:5::/64"
	if err := f.c.Status().Update(f.ctx, va); err != nil {
		t.Fatal(err)
	}
	et := f.newTranslated("translated", f.vpc)
	eventually(t, "AddressOverlap refusal", func() bool {
		c := meta.FindStatusCondition(f.tailnet(et).Status.Conditions, galacticv1alpha1.ExternalTailnetReady)
		return c != nil && c.Reason == galacticv1alpha1.ExternalTailnetReasonAddressOverlap
	})
	if _, ok := f.service(et); ok {
		t.Fatal("an EdgeService was issued while a workload subnet is inside the tailnet prefix")
	}
	if err := f.c.Delete(f.ctx, va); err != nil {
		t.Fatal(err)
	}
	eventually(t, "EdgeService after the workload subnet went", func() bool {
		_, ok := f.service(et)
		return ok
	})
}
