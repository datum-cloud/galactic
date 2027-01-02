// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// ErrPeersExhausted is returned once a Translated link has issued every
// address of its /96.
var ErrPeersExhausted = errors.New("translated prefix exhausted")

const (
	// PeerSeenRefresh is how old a peer's lastSeen grows before a provider
	// instance that sees the peer writes it again.
	PeerSeenRefresh = time.Hour

	// PeerRetention is how long a peer goes unseen before the reconciler
	// deletes it.
	PeerRetention = 24 * time.Hour

	// peersLiveWindow is how recently at least one of a link's peers must
	// have been seen for the reconciler to delete any: an instance that
	// syncs refreshes every peer it sees within PeerSeenRefresh, so an older
	// newest lastSeen means no instance syncs, and absence says nothing.
	peersLiveWindow = 2 * PeerSeenRefresh
)

// PeerSeen returns when p was last seen in a netmap: its lastSeen, or its
// creation time when an older provider wrote it without one.
func PeerSeen(p *galacticv1alpha1.ExternalTailnetPeer) time.Time {
	if p.Spec.LastSeen != nil {
		return p.Spec.LastSeen.Time
	}
	return p.CreationTimestamp.Time
}

// expirePeers deletes et's peers not seen for PeerRetention, while some
// provider instance syncs. It returns the peers it kept, and how long until
// the first of them expires, or zero when none will. A deleted peer's
// address stays spent: status.nextPeerIndex never goes back, so a node that
// returns gets a new peer and a new address.
func (r *Reconciler) expirePeers(ctx context.Context,
	et *galacticv1alpha1.ExternalTailnet) ([]galacticv1alpha1.ExternalTailnetPeer, time.Duration, error) {
	peers, err := r.listPeers(ctx, r.Reader, et)
	if err != nil {
		return nil, 0, err
	}
	now := r.now()
	// Only a lastSeen an instance wrote shows that instances sync: a peer
	// an older provider wrote has none, however new it is.
	live := slices.ContainsFunc(peers, func(p galacticv1alpha1.ExternalTailnetPeer) bool {
		return p.Spec.LastSeen != nil && now.Sub(p.Spec.LastSeen.Time) < peersLiveWindow
	})
	if !live {
		return peers, 0, nil
	}
	var next time.Duration
	var errs []error
	kept := make([]galacticv1alpha1.ExternalTailnetPeer, 0, len(peers))
	for i := range peers {
		p := &peers[i]
		if left := PeerSeen(p).Add(PeerRetention).Sub(now); left > 0 {
			kept = append(kept, *p)
			if next == 0 || left < next {
				next = left
			}
			continue
		}
		// The preconditions keep a peer an instance refreshed since the
		// read: its delete fails with a conflict, and the refresh's watch
		// event reconciles et again.
		uid, rv := p.UID, p.ResourceVersion
		err := r.Client.Delete(ctx, p, client.Preconditions{UID: &uid, ResourceVersion: &rv})
		switch {
		case err == nil, apierrors.IsNotFound(err):
		case apierrors.IsConflict(err):
			kept = append(kept, *p)
		default:
			errs = append(errs, fmt.Errorf("delete peer %s: %w", p.Name, err))
			kept = append(kept, *p)
		}
	}
	return kept, next, errors.Join(errs...)
}

// now returns the reconciler's clock.
func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// ownsPeer reports whether p is a peer of et: it names et and its node,
// and carries et's UID label.
func ownsPeer(et *galacticv1alpha1.ExternalTailnet, p *galacticv1alpha1.ExternalTailnetPeer) bool {
	ref := p.Spec.ExternalTailnetRef
	return ref.UID == string(et.UID) && ref.Namespace == et.Namespace && ref.Name == et.Name &&
		p.Labels[LabelUID] == string(et.UID) && p.Name == PeerName(et.UID, p.Spec.NodeID)
}

// listPeers returns the ExternalTailnetPeers of et in the provider
// namespace, read through reader.
func (r *Reconciler) listPeers(ctx context.Context, reader client.Reader,
	et *galacticv1alpha1.ExternalTailnet) ([]galacticv1alpha1.ExternalTailnetPeer, error) {
	var l galacticv1alpha1.ExternalTailnetPeerList
	if err := reader.List(ctx, &l, client.InNamespace(r.ProviderNamespace),
		client.MatchingLabels{LabelUID: string(et.UID)}); err != nil {
		return nil, err
	}
	out := slices.DeleteFunc(l.Items, func(p galacticv1alpha1.ExternalTailnetPeer) bool { return !ownsPeer(et, &p) })
	return out, nil
}

// allocatePeers issues an address in prefix to each of et's peers, cached,
// that has none. It first moves et's counter on by the number it issues, under an
// optimistic lock, then writes each peer's status. An index whose peer
// write fails is skipped for good, so no address is ever issued twice. It
// returns the peers with their addresses.
func (r *Reconciler) allocatePeers(ctx context.Context, et *galacticv1alpha1.ExternalTailnet,
	prefix netip.Prefix, cached []galacticv1alpha1.ExternalTailnetPeer) ([]galacticv1alpha1.ExternalTailnetPeer, error) {
	var pending []*galacticv1alpha1.ExternalTailnetPeer
	for i := range cached {
		if cached[i].Status.Address != "" {
			continue
		}
		// The cache may lag a status written by an earlier pass: read the
		// peer again before issuing it an address.
		if err := r.Client.Get(ctx, client.ObjectKeyFromObject(&cached[i]), &cached[i]); err != nil {
			if client.IgnoreNotFound(err) == nil {
				continue
			}
			return nil, err
		}
		if cached[i].Status.Address == "" && ownsPeer(et, &cached[i]) {
			pending = append(pending, &cached[i])
		}
	}
	if len(pending) == 0 {
		return cached, nil
	}
	first := et.Status.NextPeerIndex + 1
	last := et.Status.NextPeerIndex + int64(len(pending))
	if last > MaxPeerIndex {
		return nil, fmt.Errorf("%w: %s has issued %d addresses", ErrPeersExhausted, prefix, et.Status.NextPeerIndex)
	}
	et.Status.NextPeerIndex = last
	if err := r.Client.Status().Update(ctx, et); err != nil {
		return nil, err
	}
	for i, p := range pending {
		addr := PeerAddress(prefix, first+int64(i))
		p.Status.Address = addr.String()
		if err := r.Client.Status().Update(ctx, p); err != nil {
			return nil, fmt.Errorf("issue %s to peer %s: %w", addr, p.Name, err)
		}
	}
	return cached, nil
}

// peerStatus returns the mappings ExternalTailnet.status lists, by gVPC
// address, and how many peers have one.
func peerStatus(peers []galacticv1alpha1.ExternalTailnetPeer) ([]galacticv1alpha1.ExternalTailnetPeerMapping, int32) {
	type mapped struct {
		addr netip.Addr
		m    galacticv1alpha1.ExternalTailnetPeerMapping
	}
	var all []mapped
	for i := range peers {
		p := &peers[i]
		addr, err := netip.ParseAddr(p.Status.Address)
		if err != nil {
			continue
		}
		all = append(all, mapped{addr: addr, m: galacticv1alpha1.ExternalTailnetPeerMapping{
			NodeID: p.Spec.NodeID, TailnetAddress: p.Spec.TailnetAddress, Address: p.Status.Address,
		}})
	}
	slices.SortFunc(all, func(a, b mapped) int { return a.addr.Compare(b.addr) })
	n := int32(len(all))
	all = all[:min(len(all), galacticv1alpha1.ExternalTailnetMaxListedPeers)]
	if len(all) == 0 {
		return nil, n
	}
	out := make([]galacticv1alpha1.ExternalTailnetPeerMapping, len(all))
	for i := range all {
		out[i] = all[i].m
	}
	return out, n
}

// deletePeers deletes et's ExternalTailnetPeers in the provider namespace.
func (r *Reconciler) deletePeers(ctx context.Context, et *galacticv1alpha1.ExternalTailnet) error {
	return client.IgnoreNotFound(r.Client.DeleteAllOf(ctx, &galacticv1alpha1.ExternalTailnetPeer{},
		client.InNamespace(r.ProviderNamespace), client.MatchingLabels{LabelUID: string(et.UID)}))
}
