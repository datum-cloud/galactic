// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// seePeer writes the peer of nodeID in et as a provider instance that sees
// it in its netmap at at does: it creates the peer, or refreshes its
// lastSeen. It returns the peer's name.
func (f *fixture) seePeer(et *galacticv1alpha1.ExternalTailnet, nodeID string, at time.Time) string {
	f.t.Helper()
	key := types.NamespacedName{Namespace: f.provNS, Name: PeerName(f.tailnet(et).UID, nodeID)}
	var p galacticv1alpha1.ExternalTailnetPeer
	if !f.get(key, &p) {
		f.newPeer(et, nodeID)
		f.get(key, &p)
	}
	p.Spec.LastSeen = &metav1.Time{Time: at}
	if err := f.c.Update(f.ctx, &p); err != nil {
		f.t.Fatalf("refresh peer %s: %v", p.Name, err)
	}
	return p.Name
}

// hasPeer reports whether the peer named name exists.
func (f *fixture) hasPeer(name string) bool {
	f.t.Helper()
	var p galacticv1alpha1.ExternalTailnetPeer
	return f.get(types.NamespacedName{Namespace: f.provNS, Name: name}, &p)
}

// reconcileResult reconciles et and returns the result.
func (f *fixture) reconcileResult(et *galacticv1alpha1.ExternalTailnet) ctrl.Result {
	f.t.Helper()
	res, err := f.r.Reconcile(f.ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(et)})
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

// TestTranslatedPeerExpiry: a peer no instance has seen for PeerRetention
// is deleted, and one seen within it is kept. The deleted peer's address
// stays spent: the node that returns gets a new peer at the next index.
// The reconciler comes back when the next peer expires.
func TestTranslatedPeerExpiry(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	start := time.Now().Truncate(time.Second)
	now := start
	f.r.Now = func() time.Time { return now }
	f.r.KeyInterval = 2 * PeerRetention
	et := f.newTranslated("expiry", f.vpc)
	f.reconcile(et)
	prefix, ok := RoutePrefix(f.tailnet(et))
	if !ok {
		t.Fatal("no translated prefix")
	}
	a, b := f.seePeer(et, "nPEERA", now), f.seePeer(et, "nPEERB", now)
	f.reconcile(et)
	if got, want := f.peerAddress(b), PeerAddress(prefix, 2).String(); got != want {
		t.Fatalf("peer B address = %q, want %s", got, want)
	}

	// 23 hours on, an instance still sees A, and no netmap shows B: B is
	// within the retention, and is kept until it ends in an hour.
	now = start.Add(23 * time.Hour)
	f.seePeer(et, "nPEERA", now)
	if res := f.reconcileResult(et); res.RequeueAfter != time.Hour {
		t.Errorf("RequeueAfter = %s, want B's expiry in 1h", res.RequeueAfter)
	}
	if !f.hasPeer(b) {
		t.Fatal("peer B was deleted within the retention")
	}

	// Past the retention, B goes; A, seen 90 minutes ago, stays.
	now = start.Add(24*time.Hour + 30*time.Minute)
	if res, want := f.reconcileResult(et), PeerRetention-90*time.Minute; res.RequeueAfter != want {
		t.Errorf("RequeueAfter = %s, want A's expiry in %s", res.RequeueAfter, want)
	}
	if f.hasPeer(b) {
		t.Fatal("peer B survived the retention")
	}
	if got := f.peerAddress(a); got != PeerAddress(prefix, 1).String() {
		t.Errorf("peer A moved to %s", got)
	}
	st := f.tailnet(et).Status
	if st.NextPeerIndex != 2 || st.PeerCount != 1 || len(st.Peers) != 1 || st.Peers[0].NodeID != "nPEERA" {
		t.Errorf("status = next %d, count %d, peers %+v; want 2, 1, only nPEERA",
			st.NextPeerIndex, st.PeerCount, st.Peers)
	}

	// B's node returns: it gets the next address, never its old one.
	f.seePeer(et, "nPEERB", now)
	f.reconcile(et)
	f.reconcile(et)
	if got, want := f.peerAddress(b), PeerAddress(prefix, 3).String(); got != want {
		t.Errorf("returning peer B address = %q, want %s, not its old %s", got, want, PeerAddress(prefix, 2))
	}
	if st := f.tailnet(et).Status; st.NextPeerIndex != 3 || st.PeerCount != 2 {
		t.Errorf("status = next %d, count %d; want 3, 2", st.NextPeerIndex, st.PeerCount)
	}
}

// TestTranslatedPeerExpiryWaitsForSyncingInstance: while no instance has
// refreshed any peer recently, as when every map stream is down or only
// older providers run, absence says nothing and no peer is deleted. Once
// an instance syncs again, a peer an older provider wrote without lastSeen
// expires by its creation time.
func TestTranslatedPeerExpiryWaitsForSyncingInstance(t *testing.T) {
	f := newFixture(t)
	f.newKey()
	start := time.Now().Truncate(time.Second)
	now := start
	f.r.Now = func() time.Time { return now }
	f.r.KeyInterval = 2 * PeerRetention
	et := f.newTranslated("outage", f.vpc)
	f.reconcile(et)
	a := f.seePeer(et, "nPEERA", now)
	legacy := f.newPeer(et, "nLEGACY")
	f.reconcile(et)

	now = start.Add(48 * time.Hour)
	if res := f.reconcileResult(et); res.RequeueAfter != f.r.KeyInterval {
		t.Errorf("RequeueAfter = %s with no instance syncing, want only the auth key's %s", res.RequeueAfter,
			f.r.KeyInterval)
	}
	if !f.hasPeer(a) || !f.hasPeer(legacy) {
		t.Fatal("a peer was deleted while no instance synced")
	}
	if st := f.tailnet(et).Status; st.PeerCount != 2 {
		t.Errorf("peerCount = %d while no instance synced, want 2", st.PeerCount)
	}

	f.seePeer(et, "nPEERA", now)
	f.reconcile(et)
	if !f.hasPeer(a) {
		t.Error("peer A, seen now, was deleted")
	}
	if f.hasPeer(legacy) {
		t.Error("a peer with no lastSeen, created 48h ago, survived")
	}
}
